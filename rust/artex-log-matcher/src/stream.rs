//! 실시간 JSONL 스트리밍 탐지 서브커맨드 `stream` (순수 Rust std 전용).
//!
//! - 입력: `--stdin` NDJSON 또는 `--listen 127.0.0.1:PORT` 루프백 HTTP(`POST /ingest`).
//! - 탐지: 기존 `Detector::evaluate_events` 를 유한 슬라이딩 윈도우에 재평가(인터페이스 재사용).
//! - 방어: 유한 키 상한(BoundedState) · 미래 타임스탬프 스큐 차단 · 라인 길이 상한 · 비신뢰 입력 기본.
//! - 경보: 4-튜플 쿨다운, HIGH/CRITICAL 우선 출력, 제어문자 제거·HTML 이스케이프.
//! - 증거: HIGH/CRITICAL 시 SHA-256 해시체인 DFIR 번들 + `artex.stream_to_leakledger.v1` 초안.
//! - HITL: 탐지·경보·증거 기록만 수행하며 차단·격리 등 파괴적 조치는 하지 않는다.

use crate::crypto::{constant_time_eq, hmac_sha256_hex, sha256_hex};
use crate::json::{self, Json};
use crate::matcher::{Alert, Detector};
use crate::state_store::{self, LoadOutcome, PersistentState};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const SNIPPET_MAX_BYTES: usize = 256;
const RING_MAX_EVENTS: usize = 20_000;
const RING_MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_HTTP_BODY: usize = 8 * 1024 * 1024;
const MAX_HTTP_HEADER: usize = 16 * 1024;
/// P1-3: 동시 연결 상한(스레드 폭증 방지). 초과 시 가장 오래 요청을 읽는 중인 연결을 종료하고, 불가하면 503.
pub const MAX_CONCURRENT_CONNS: usize = 64;
/// P1-3: 무전송 유휴 읽기 타임아웃(초).
const IDLE_READ_TIMEOUT: Duration = Duration::from_secs(3);
/// P2-1: 헤더 수신 절대 기한 / 전체 요청 절대 기한(1B/s drip Slowloris 차단).
const HEADER_DEADLINE: Duration = Duration::from_secs(5);
const REQUEST_DEADLINE: Duration = Duration::from_secs(10);
/// P0: HMAC 리플레이 캐시 상한 및 TTL(±300초 창의 2배).
const REPLAY_CACHE_MAX: usize = 10_000;
const REPLAY_TTL_SECS: i64 = 600;
/// P1-3: Per-IP 토큰 버킷 기본값(Python serve 와 동일).
const RATE_LIMIT_RPS: f64 = 100.0;
const RATE_LIMIT_BURST: f64 = 200.0;
const RATE_LIMIT_MAX_IPS: usize = 4096;
const META_COOLDOWN_SECS: i64 = 300;
static SALT_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn generate_ephemeral_salt() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = SALT_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    sha256_hex(format!("artex-ephemeral-salt|{}|{}|{}", nanos, pid, seq).as_bytes())
}

/// --persist-anon-salt 실행 시 stderr 안내(RT-P3-04 법무 가드레일).
/// P1-1: --state-file 단독 지정(솔트 영속화 없음) 시 기동 stderr 경고.
pub const STATE_FILE_ALONE_WARNING: &str = "[경고][state-store] --state-file 단독 사용 시 재시작마다 임시 솔트가 바뀌어 동일 출발지 누적 복원이 이어지지 않습니다. 재시작 연속성이 필요하면 --anon-salt-env(권장) 또는 --persist-anon-salt(분리 .salt 0600·3일 순환)를 함께 지정하세요.";
pub const PERSIST_ANON_SALT_NOTICE: &str = "[안내][anon-salt] --persist-anon-salt 활성화: 익명화 솔트는 상태 파일과 분리된 파일(<state-file>.salt, 0600)에 저장되며 3일(259,200초)마다 자동 순환됩니다. 솔트 보관 기간 동안 해시 ID의 개인정보 재식별 리스크 검토가 필요합니다. 솔트 파일 접근통제·만료 후 파기 및 외부 알림 전송 시 기본 마스킹을 준수하세요. [외부 변호사 최종 확인 필요]";

pub const HITL_NOTICE: &str = "[NOTICE] Detection, alerting & local SHA-256 snapshot only (HITL). No auto-blocking or hack-back. Alerts are masked by default; operator is responsible for authorization, PII/cross-border compliance, and statutory reporting.";

// ───────────────────────────── 설정 ─────────────────────────────

#[derive(Debug, Clone)]
pub struct StreamConfig {
    pub max_keys: usize,
    pub short_window_secs: i64,
    pub long_window_secs: i64,
    pub max_line_bytes: usize,
    pub untrusted_input: bool,
    pub max_future_skew_secs: i64,
    pub critical_cooldown_secs: i64,
    pub high_cooldown_secs: i64,
    pub snapshot_dir: Option<PathBuf>,
    pub leakledger_dir: Option<PathBuf>,
    pub out_path: Option<PathBuf>,
    pub rules_dir: PathBuf,
    pub thresholds: Option<PathBuf>,
    /// 평가 주기: 이 건수마다(또는 flush 시) 슬라이딩 윈도우 재평가.
    pub eval_every: usize,
    /// 평가 주기 상한(밀리초).
    pub eval_interval_ms: u64,
    /// Phase 3 opt-in 장기 영속 상태 파일 경로.
    pub state_file: Option<PathBuf>,
    /// Phase 3 상태 파일 크기 상한(기본 64MiB, KC-P3-1).
    pub max_state_bytes: usize,
    /// Phase 3 opt-in 익명화 솔트 영속화(기본 false — 법무·프라이버시 검토 반영).
    pub persist_anon_salt: bool,
    /// Phase 3 환경변수 기반 익명화 솔트 이름(지정 시 미설정이면 fail-closed).
    pub anon_salt_env: Option<String>,
}

impl Default for StreamConfig {
    fn default() -> Self {
        StreamConfig {
            max_keys: 100_000,
            short_window_secs: 900,
            long_window_secs: 72_000,
            max_line_bytes: 65_536,
            untrusted_input: true,
            max_future_skew_secs: 300,
            critical_cooldown_secs: 300,
            high_cooldown_secs: 900,
            snapshot_dir: None,
            leakledger_dir: None,
            out_path: None,
            rules_dir: PathBuf::from("../../artex-shield/rules/sigma"),
            thresholds: None,
            eval_every: 32,
            eval_interval_ms: 250,
            state_file: None,
            max_state_bytes: state_store::DEFAULT_MAX_STATE_BYTES,
            persist_anon_salt: false,
            anon_salt_env: None,
        }
    }
}

// ───────────────────────────── 시각 유틸 ─────────────────────────────

pub fn now_epoch() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn format_utc(epoch: i64) -> String {
    let days = epoch.div_euclid(86_400);
    let secs = epoch.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, d, secs / 3600, (secs % 3600) / 60, secs % 60)
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub fn parse_iso_epoch(ts: &str) -> Option<i64> {
    let s = ts.trim();
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b't' && b[10] != b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    if !b[..19].iter().enumerate().all(|(i, c)| matches!(i, 4 | 7 | 10 | 13 | 16) || c.is_ascii_digit()) {
        return None;
    }
    let y: i64 = s[0..4].parse().ok()?;
    let mo: i64 = s[5..7].parse().ok()?;
    let d: i64 = s[8..10].parse().ok()?;
    let h: i64 = s[11..13].parse().ok()?;
    let mi: i64 = s[14..16].parse().ok()?;
    let se: i64 = s[17..19].parse().ok()?;
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    let mut rest = &s[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits = after_dot.bytes().take_while(|c| c.is_ascii_digit()).count();
        rest = &after_dot[digits..];
    }
    let off: i64 = if rest.is_empty() || rest == "Z" || rest == "z" {
        0
    } else if rest.len() >= 6 && (rest.starts_with('+') || rest.starts_with('-')) && rest.as_bytes()[3] == b':' {
        let sign = if rest.starts_with('-') { -1 } else { 1 };
        let tzh: i64 = rest[1..3].parse().ok()?;
        let tzm: i64 = rest[4..6].parse().ok()?;
        if rest.len() != 6 || tzh > 23 || tzm > 59 {
            return None;
        }
        sign * (tzh * 3600 + tzm * 60)
    } else {
        return None;
    };
    Some(days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se - off)
}

fn event_epoch(ev: &Json) -> Option<i64> {
    for key in ["timestamp", "@timestamp", "time", "event_time"] {
        if let Some(v) = ev.get(key) {
            match v {
                Json::Str(s) => {
                    if let Some(e) = parse_iso_epoch(s) {
                        return Some(e);
                    }
                    if let Ok(n) = s.trim().parse::<f64>() {
                        return Some(normalize_epoch_number(n));
                    }
                }
                Json::Int(i) => return Some(normalize_epoch_number(*i as f64)),
                Json::Float(f) => return Some(normalize_epoch_number(*f)),
                _ => {}
            }
        }
    }
    None
}

fn normalize_epoch_number(n: f64) -> i64 {
    // 밀리초 단위 epoch 보정
    if n.abs() > 1.0e11 {
        (n / 1000.0) as i64
    } else {
        n as i64
    }
}

// ───────────────────────────── 출력 살균 ─────────────────────────────

/// 제어문자·ANSI 이스케이프 제거 후 `<`, `>`, `&` 이스케이프, 최대 256바이트로 절단.
pub fn sanitize_text(input: &str, max_bytes: usize) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut cleaned = String::with_capacity(input.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\u{1b}' {
            // CSI: ESC [ ... 최종 바이트(0x40~0x7E)
            if i + 1 < chars.len() && chars[i + 1] == '[' {
                i += 2;
                while i < chars.len() && !matches!(chars[i], '@'..='~') {
                    i += 1;
                }
                i += 1;
            } else if i + 1 < chars.len() && chars[i + 1] == ']' {
                // OSC: ESC ] ... BEL 또는 ESC \
                i += 2;
                while i < chars.len() && chars[i] != '\u{7}' && chars[i] != '\u{1b}' {
                    i += 1;
                }
                i += 1;
            } else {
                i += 2;
            }
            continue;
        }
        if c == '\n' || c == '\r' || c.is_control() || ('\u{80}'..='\u{9f}').contains(&c) {
            cleaned.push(' ');
        } else {
            cleaned.push(c);
        }
        i += 1;
    }
    let escaped = cleaned.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    if escaped.len() <= max_bytes {
        return escaped;
    }
    let mut end = max_bytes;
    while end > 0 && !escaped.is_char_boundary(end) {
        end -= 1;
    }
    let mut cut = escaped[..end].to_string();
    // 엔티티 중간 절단 방지
    if let Some(amp) = cut.rfind('&') {
        if !cut[amp..].contains(';') {
            cut.truncate(amp);
        }
    }
    cut
}

fn sanitize_json(v: &Json) -> Json {
    match v {
        Json::Str(s) => Json::Str(sanitize_text(s, SNIPPET_MAX_BYTES)),
        Json::Array(a) => Json::Array(a.iter().map(sanitize_json).collect()),
        Json::Object(o) => Json::Object(o.iter().map(|(k, x)| (sanitize_text(k, 128), sanitize_json(x))).collect()),
        other => other.clone(),
    }
}

/// IPv4 → /24 절단. 그 외(IPv6·익명화 값)는 원문 유지가 아닌 축약 표기.
pub fn mask_ip_24(ip: &str) -> String {
    let parts: Vec<&str> = ip.split('.').collect();
    if parts.len() == 4 && parts.iter().all(|p| !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit())) {
        return format!("{}.{}.{}.0/24", parts[0], parts[1], parts[2]);
    }
    if ip.contains(':') && ip.matches(':').count() >= 2 {
        let groups: Vec<&str> = ip.split(':').collect();
        let keep: Vec<&str> = groups.iter().take(3).copied().collect();
        return format!("{}::/48", keep.join(":"));
    }
    ip.to_string()
}

// ───────────────────────────── 유한 상태 ─────────────────────────────

/// 키 개수 상한이 있는 O(1) 분할상환 LRU 맵(VecDeque 지연 무효화 큐).
/// 상한 초과 시 가장 오래 사용되지 않은 키를 O(1)로 축출하고 eviction_count 증가.
pub struct BoundedState<V> {
    map: HashMap<String, (V, u64)>,
    order: VecDeque<(String, u64)>,
    max_keys: usize,
    tick: u64,
    pub eviction_count: u64,
}

impl<V> BoundedState<V> {
    pub fn new(max_keys: usize) -> Self {
        BoundedState {
            map: HashMap::new(),
            order: VecDeque::new(),
            max_keys: max_keys.max(1),
            tick: 0,
            eviction_count: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn get(&self, key: &str) -> Option<&V> {
        self.map.get(key).map(|(v, _)| v)
    }

    pub fn contains(&self, key: &str) -> bool {
        self.map.contains_key(key)
    }

    fn compact_order_if_needed(&mut self) {
        let cap = self.max_keys.saturating_mul(3).max(256);
        if self.order.len() > cap {
            let map = &self.map;
            self.order.retain(|(k, t)| map.get(k).map_or(false, |(_, cur)| *cur == *t));
        }
    }

    fn evict_one(&mut self) -> bool {
        while let Some((k, t)) = self.order.pop_front() {
            if let Some((_, cur)) = self.map.get(&k) {
                if *cur == t {
                    self.map.remove(&k);
                    self.eviction_count += 1;
                    return true;
                }
            }
        }
        // 방어적 폴백: 큐가 비었는데 맵이 차 있으면 1건 제거
        if let Some(k) = self.map.keys().next().cloned() {
            self.map.remove(&k);
            self.eviction_count += 1;
            return true;
        }
        false
    }

    /// 삽입/갱신. 상한 초과로 축출이 발생하면 true.
    pub fn insert(&mut self, key: String, value: V) -> bool {
        self.tick += 1;
        let tick = self.tick;
        if let Some(slot) = self.map.get_mut(&key) {
            *slot = (value, tick);
            self.order.push_back((key, tick));
            self.compact_order_if_needed();
            return false;
        }
        let mut evicted = false;
        if self.map.len() >= self.max_keys {
            evicted = self.evict_one();
        }
        self.order.push_back((key.clone(), tick));
        self.map.insert(key, (value, tick));
        self.compact_order_if_needed();
        evicted
    }

    pub fn touch(&mut self, key: &str) {
        self.tick += 1;
        let tick = self.tick;
        if let Some(slot) = self.map.get_mut(key) {
            slot.1 = tick;
            self.order.push_back((key.to_string(), tick));
            self.compact_order_if_needed();
        }
    }
}

// ───────────────────────────── 링버퍼 ─────────────────────────────

#[derive(Clone)]
struct RingEntry {
    captured_at: i64,
    raw: String,
}

struct Ring {
    entries: VecDeque<RingEntry>,
    bytes: usize,
}

impl Ring {
    fn new() -> Self {
        Ring { entries: VecDeque::new(), bytes: 0 }
    }
    fn push(&mut self, e: RingEntry, long_window: i64) {
        self.bytes += e.raw.len();
        let newest = e.captured_at;
        self.entries.push_back(e);
        while let Some(front) = self.entries.front() {
            let too_old = newest - front.captured_at > long_window;
            if too_old || self.entries.len() > RING_MAX_EVENTS || self.bytes > RING_MAX_BYTES {
                let f = self.entries.pop_front().unwrap();
                self.bytes -= f.raw.len();
            } else {
                break;
            }
        }
    }
}

// ───────────────────────────── 통계 ─────────────────────────────

#[derive(Default, Clone)]
pub struct Stats {
    pub processed: u64,
    pub dropped: u64,
    pub parse_errors: u64,
    pub skewed: u64,
    pub oversized: u64,
    pub suppressed: u64,
    pub alerts_by_level: BTreeMap<String, u64>,
    pub log_gaps: u64,
    pub snapshots: u64,
    pub unrecognized_falco: u64,
    pub unrecognized_auditd: u64,
    pub unrecognized_railway: u64,
    pub unrecognized_other: u64,
}

// ───────────────────────────── 출력 싱크 ─────────────────────────────

pub trait AlertSink: Send {
    fn emit(&mut self, line: &str, priority: bool);
    fn flush_low(&mut self) {}
}

/// stdout 또는 `--out` 파일. HIGH/CRITICAL 은 즉시 기록·flush, LOW/MEDIUM 은 별도 버퍼에 모아 나중에 기록.
pub struct LineSink {
    priority_out: Box<dyn Write + Send>,
    low_buffer: Vec<String>,
    low_buffer_cap: usize,
    pub low_dropped: u64,
}

impl LineSink {
    pub fn new(out_path: Option<&Path>) -> Result<Self, String> {
        let w: Box<dyn Write + Send> = match out_path {
            Some(p) => {
                if let Some(parent) = p.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).map_err(|e| format!("{}: {}", parent.display(), e))?;
                    }
                }
                Box::new(OpenOptions::new().create(true).append(true).open(p).map_err(|e| format!("출력 파일 열기 실패 {}: {}", p.display(), e))?)
            }
            None => Box::new(std::io::stdout()),
        };
        Ok(LineSink { priority_out: w, low_buffer: Vec::new(), low_buffer_cap: 10_000, low_dropped: 0 })
    }
}

impl AlertSink for LineSink {
    fn emit(&mut self, line: &str, priority: bool) {
        if priority {
            let _ = writeln!(self.priority_out, "{}", line);
            let _ = self.priority_out.flush();
        } else if self.low_buffer.len() < self.low_buffer_cap {
            self.low_buffer.push(line.to_string());
        } else {
            self.low_dropped += 1;
        }
    }
    fn flush_low(&mut self) {
        for l in self.low_buffer.drain(..) {
            let _ = writeln!(self.priority_out, "{}", l);
        }
        let _ = self.priority_out.flush();
    }
}

// ───────────────────────────── 엔진 ─────────────────────────────

#[derive(Clone)]
struct EmittedAlert {
    id: String,
    json_line: String,
    level: String,
    rule_id: String,
    title: String,
    host: String,
    src_ip: String,
    matched_count: i128,
    correlated_rules: Vec<String>,
    event_time: i64,
    captured_at: i64,
}

pub struct StreamEngine {
    cfg: StreamConfig,
    detector: Detector,
    window: VecDeque<(u64, i64, Json, crate::matcher::PreparedEvent)>,
    next_seq: u64,
    window_out_of_order: bool,
    window_last_ts: Option<i64>,
    ring: Ring,
    keys: BoundedState<()>,
    cooldowns: BoundedState<(i64, String, u64)>,
    watermark: Option<i64>,
    meta_last_emit: Option<i64>,
    last_evictions_seen: u64,
    pub stats: Stats,
    since_eval: usize,
    window_dirty: bool,
    last_eval: Instant,
    pending_gaps: VecDeque<Json>,
    alert_seq: u64,
    prev_bundle_hash: String,
    started: Instant,
    recent_alerts: VecDeque<String>,
    persistent: PersistentState,
    dirty_buckets: BTreeSet<String>,
    anon_salt: String,
    anon_to_src: HashMap<String, String>,
    /// P0-2: 증분 슬라이딩 윈도우 인덱스 — 유경보 구간 O(N²) 전체 재스캔 제거.
    win_group_seqs: Vec<HashMap<(String, String), VecDeque<(u64, i64)>>>,
    win_r03_host_seqs: HashMap<String, VecDeque<(u64, i64)>>,
    win_rule_seqs: Vec<VecDeque<u64>>,
    win_r06_seqs: VecDeque<u64>,
    win_deception_seqs: VecDeque<u64>,
    win_g04_groups: HashMap<String, (usize, usize, VecDeque<u64>)>,
    dirty_groups: Vec<HashSet<(String, String)>>,
    dirty_r03_hosts: HashSet<String>,
    dirty_special_rules: HashSet<usize>,
    dirty_single_seqs: Vec<u64>,
    dirty_g04_keys: HashSet<String>,
    dirty_deception: bool,
    state_corrupted_recovered: bool,
}

impl StreamEngine {
    pub fn new(cfg: StreamConfig) -> Result<Self, String> {
        let env_salt = match cfg.anon_salt_env.as_deref() {
            Some(env_name) => {
                let trimmed = env_name.trim();
                let val = std::env::var(trimmed).unwrap_or_default();
                if val.is_empty() {
                    return Err(format!(
                        "환경변수 '{}'가 비어 있거나 설정되지 않았습니다(--anon-salt-env fail-closed).",
                        trimmed
                    ));
                }
                Some(val)
            }
            None => None,
        };

        let mut detector = Detector::new(&cfg.rules_dir, cfg.thresholds.as_deref())?;
        detector.trust_approved = !cfg.untrusted_input;
        let keys = BoundedState::new(cfg.max_keys);
        let mut cooldowns = BoundedState::new(cfg.max_keys);

        let mut persistent = PersistentState::default();
        let mut state_corrupted_recovered = false;
        let mut corrupt_warning: Option<String> = None;
        if let Some(path) = cfg.state_file.as_deref() {
            match state_store::load_or_recover(path) {
                LoadOutcome::Fresh => {}
                LoadOutcome::Loaded(loaded) => {
                    for (k, v) in &loaded.cooldowns {
                        cooldowns.insert(k.clone(), v.clone());
                    }
                    persistent = loaded;
                }
                LoadOutcome::Corrupted { warning } => {
                    eprintln!("[경고][state-store] {}", warning);
                    state_corrupted_recovered = true;
                    corrupt_warning = Some(warning);
                }
            }
        }

        // RT-P3-04: 익명화 솔트는 상태 파일에 절대 저장하지 않는다.
        // --anon-salt-env 우선(분리 솔트 파일 미생성) → --persist-anon-salt(+--state-file) 시 분리 파일
        // `<state-file>.salt`(Unix 0o600)에서 로드·3일 자동 순환 → 그 외 프로세스별 임시 솔트.
        let mut salt_notices: Vec<String> = Vec::new();
        let anon_salt = if let Some(s) = env_salt {
            s
        } else if cfg.persist_anon_salt {
            salt_notices.push(PERSIST_ANON_SALT_NOTICE.to_string());
            match cfg.state_file.as_deref() {
                Some(state_path) => {
                    let salt_path = state_store::salt_file_path(state_path);
                    let fresh = generate_ephemeral_salt();
                    match state_store::load_or_rotate_salt(
                        &salt_path,
                        now_epoch(),
                        state_store::DEFAULT_MAX_SALT_AGE_SECS,
                        &fresh,
                    ) {
                        Ok(res) => {
                            if let Some(w) = res.rotation_warning(&salt_path) {
                                salt_notices.push(format!("[경고][anon-salt] {}", w));
                            }
                            res.salt
                        }
                        Err(e) => {
                            salt_notices.push(format!(
                                "[경고][anon-salt] 분리 솔트 파일({}) 처리 실패: {} — 이번 실행은 임시 솔트를 사용합니다(재시작 연속성 없음).",
                                salt_path.display(),
                                e
                            ));
                            fresh
                        }
                    }
                }
                None => {
                    salt_notices.push(
                        "[경고][anon-salt] --persist-anon-salt 는 --state-file 이 함께 지정되어야 분리 솔트 파일(<state-file>.salt)을 사용합니다. 이번 실행은 임시 솔트를 사용합니다(재시작 연속성 없음).".to_string(),
                    );
                    generate_ephemeral_salt()
                }
            }
        } else {
            generate_ephemeral_salt()
        };

        // P1-1: --state-file 단독 사용 시 임시 솔트가 재시작마다 바뀌어 누적 복원이 끊긴다(사일런트 실패 방지 경고).
        // 기본은 비영속 솔트를 유지한다(법무 RT-P3-04: 솔트 영속화는 명시적 opt-in).
        if cfg.state_file.is_some() && !cfg.persist_anon_salt && cfg.anon_salt_env.is_none() {
            salt_notices.push(STATE_FILE_ALONE_WARNING.to_string());
        }

        let watermark = persistent.watermark;
        let alert_seq = persistent.alert_seq;
        let prev_bundle_hash = persistent.prev_bundle_hash.clone();

        let mut engine = StreamEngine {
            cfg,
            detector,
            window: VecDeque::new(),
            next_seq: 0,
            window_out_of_order: false,
            window_last_ts: None,
            ring: Ring::new(),
            keys,
            cooldowns,
            watermark,
            meta_last_emit: None,
            last_evictions_seen: 0,
            stats: Stats::default(),
            since_eval: 0,
            window_dirty: false,
            last_eval: Instant::now(),
            pending_gaps: VecDeque::new(),
            alert_seq,
            prev_bundle_hash,
            started: Instant::now(),
            recent_alerts: VecDeque::new(),
            persistent,
            dirty_buckets: BTreeSet::new(),
            anon_salt,
            anon_to_src: HashMap::new(),
            state_corrupted_recovered,
            win_group_seqs: Vec::new(),
            win_r03_host_seqs: HashMap::new(),
            win_rule_seqs: Vec::new(),
            win_r06_seqs: VecDeque::new(),
            win_deception_seqs: VecDeque::new(),
            win_g04_groups: HashMap::new(),
            dirty_groups: Vec::new(),
            dirty_r03_hosts: HashSet::new(),
            dirty_special_rules: HashSet::new(),
            dirty_single_seqs: Vec::new(),
            dirty_g04_keys: HashSet::new(),
            dirty_deception: false,
        };
        for n in &salt_notices {
            eprintln!("{}", n);
        }
        if let Some(w) = corrupt_warning {
            engine.record_gap("state_store_corrupted", now_epoch(), vec![("detail", Json::Str(w))]);
        }
        Ok(engine)
    }

    /// 원본 IP 를 상태 파일·상관용 익명 ID(`anon:<16hex>`)로 변환한다.
    /// 이미 `anon:` 접두어가 있으면 그대로 유지하며, 원본 IP 평문은 상태 파일에 절대 저장하지 않는다.
    pub fn anon_key(&self, src_ip: &str) -> String {
        if src_ip.starts_with("anon:") {
            return src_ip.to_string();
        }
        let mac = hmac_sha256_hex(self.anon_salt.as_bytes(), src_ip.as_bytes());
        format!("anon:{}", &mac[..16])
    }

    pub fn state_evictions(&self) -> u64 {
        self.persistent.state_evictions
    }

    pub fn state_recovered_from_corruption(&self) -> bool {
        self.state_corrupted_recovered
    }

    /// 현재 장기 영속 상태를 원자적으로 저장한다(--state-file 미지정 시 Ok(None)).
    pub fn save_state(&mut self) -> Result<Option<usize>, String> {
        let Some(path) = self.cfg.state_file.clone() else {
            return Ok(None);
        };
        let retention = self.cfg.long_window_secs.max(state_store::MAX_RETENTION_SECS);
        if let Some(w) = self.watermark {
            self.persistent.prune_expired(w, retention);
        }
        self.persistent.watermark = self.watermark;
        self.persistent.alert_seq = self.alert_seq;
        self.persistent.prev_bundle_hash = self.prev_bundle_hash.clone();
        self.persistent.cooldowns.clear();
        for (k, (v, _gen)) in &self.cooldowns.map {
            self.persistent.cooldowns.insert(k.clone(), v.clone());
        }
        // 솔트는 상태 파일에 기록하지 않는다(분리 파일 `<state-file>.salt` 전용, RT-P3-04).
        let written = self.persistent.save_atomic(&path, self.cfg.max_state_bytes, &format_utc(now_epoch()))?;
        Ok(Some(written))
    }

    pub fn rules_loaded(&self) -> usize {
        self.detector.rules.len()
    }

    pub fn eviction_count(&self) -> u64 {
        self.keys.eviction_count + self.cooldowns.eviction_count
    }


    fn record_gap(&mut self, reason: &str, at: i64, extra: Vec<(&str, Json)>) {
        let mut pairs: Vec<(&str, Json)> = vec![
            ("event_type", Json::Str("log_gap".into())),
            ("log_gap", Json::Bool(true)),
            ("gap_reason", Json::Str(reason.into())),
            ("gap_start_utc", Json::Str(format_utc(at))),
            ("gap_end_utc", Json::Str(format_utc(at))),
            ("synthetic", Json::Bool(true)),
        ];
        pairs.extend(extra);
        let gap = json::obj(pairs);
        let raw = json::dumps(&gap);
        self.ring.push(RingEntry { captured_at: at, raw }, self.cfg.long_window_secs);
        if self.pending_gaps.len() >= 1_000 {
            self.pending_gaps.pop_front();
        }
        self.pending_gaps.push_back(gap);
        self.stats.log_gaps += 1;
    }

    /// 원시 라인(개행 제외)을 처리한다. `now` 는 수신 시각(ingest_time, epoch 초).
    pub fn ingest_line(&mut self, raw: &[u8], now: i64, sink: &mut dyn AlertSink) {
        if raw.len() > self.cfg.max_line_bytes {
            self.stats.oversized += 1;
            self.stats.parse_errors += 1;
            self.record_gap("oversized_line", now, vec![("line_bytes", Json::Int(raw.len() as i128))]);
            return;
        }
        let text = match std::str::from_utf8(raw) {
            Ok(t) => t.trim(),
            Err(_) => {
                self.stats.parse_errors += 1;
                self.record_gap("parse_error", now, vec![("detail", Json::Str("invalid utf-8".into()))]);
                return;
            }
        };
        if text.is_empty() {
            return;
        }
        match json::parse(text) {
            Ok(ev @ Json::Object(_)) => {
                self.ingest_event(ev, text, now, sink);
            }
            Ok(Json::Array(items)) => {
                for item in items {
                    let line = json::dumps(&item);
                    self.ingest_event(item, &line, now, sink);
                }
            }
            Ok(_) => {
                self.stats.parse_errors += 1;
                self.record_gap("parse_error", now, vec![("detail", Json::Str("not a JSON object".into()))]);
            }
            Err(e) => {
                if text.contains("type=SYSCALL") || text.contains("type=EXECVE") || text.contains("type=PATH") || text.contains("msg=audit(") {
                    self.stats.unrecognized_auditd += 1;
                }
                self.stats.parse_errors += 1;
                self.record_gap("parse_error", now, vec![("detail", Json::Str(sanitize_text(&e, 128)))]);
            }
        }
    }

    pub fn ingest_event(&mut self, ev: Json, raw: &str, now: i64, sink: &mut dyn AlertSink) {
        if !matches!(ev, Json::Object(_)) {
            self.stats.parse_errors += 1;
            self.record_gap("parse_error", now, vec![("detail", Json::Str("not a JSON object".into()))]);
            return;
        }
        let ev = crate::matcher::normalize_event_for_ingest(&ev);
        self.stats.processed += 1;
        self.ring.push(RingEntry { captured_at: now, raw: raw.to_string() }, self.cfg.long_window_secs);

        // 시각 검증: event_time 과 ingest_time 분리
        let mut et = now;
        let mut skewed = false;
        if let Some(parsed) = event_epoch(&ev) {
            if parsed > now + self.cfg.max_future_skew_secs {
                skewed = true;
                self.stats.skewed += 1;
                self.record_gap(
                    "clock_skew",
                    now,
                    vec![
                        ("event_time_utc", Json::Str(format_utc(parsed))),
                        ("ingest_time_utc", Json::Str(format_utc(now))),
                        ("max_future_skew_secs", Json::Int(self.cfg.max_future_skew_secs as i128)),
                    ],
                );
            } else {
                et = parsed;
            }
        }
        if !skewed {
            // 워터마크가 크게 전진해 기존 dirty 윈도우 이벤트가 잘려나가기 전에 먼저 평가
            if self.window_dirty {
                if let Some((_, front_t, _, _)) = self.window.front() {
                    if et - *front_t > self.cfg.short_window_secs {
                        self.evaluate(now, sink);
                    }
                }
            }
            self.watermark = Some(self.watermark.map_or(et, |w| w.max(et)));
        }

        // 미정규화 원본 스키마 감지(Falco/Railway) — 단독 stream 실행 시 사용자 안내용
        if ev.get("event_type").is_none() {
            if ev.get("output_fields").is_some() && (ev.get("rule").is_some() || ev.get("priority").is_some()) {
                self.stats.unrecognized_falco += 1;
            } else if ev.get("httpStatus").is_some()
                || ev.get("http_status").is_some()
                || ((ev.get("requestId").is_some() || ev.get("request_id").is_some()) && ev.get("path").is_some())
                || ((ev.get("deploymentId").is_some() || ev.get("deployment_id").is_some()) && ev.get("message").is_some())
            {
                self.stats.unrecognized_railway += 1;
            } else {
                self.stats.unrecognized_other += 1;
            }
        }

        // 유한 키 상태: (host, src_ip) 추적
        let host = field(&ev, "host", "unknown");
        let src = field(&ev, "src_ip", "unknown");
        let key = format!("{}|{}", host, src);
        if self.keys.contains(&key) {
            self.keys.touch(&key);
        } else {
            self.keys.insert(key, ());
        }
        self.maybe_meta_cardinality(now, sink);

        // Phase 3 장기 영속 버킷 기록 (원본 IP 대신 익명 ID만 기록)
        if !skewed {
            let anon_src = self.anon_key(&src);
            if self.anon_to_src.len() >= self.cfg.max_keys.max(1024) {
                self.anon_to_src.clear();
            }
            self.anon_to_src.insert(anon_src.clone(), src.clone());
            let et_low = field(&ev, "event_type", "").trim().to_ascii_lowercase();
            if et_low == "auth_failed" {
                let bkey = self.persistent.record_bucket("R02", &host, &anon_src, et, self.cfg.max_keys);
                self.dirty_buckets.insert(bkey);
            } else if et_low == "cloud_api" {
                let act = field(&ev, "action_name", "");
                if matches!(act.as_str(), "CreateUser" | "CreateAccessKey" | "CreateLoginProfile" | "CreateOpenIDConnectProvider" | "SendSSHPublicKey" | "CreateKeyPair" | "ImportKeyPair") {
                    let bkey = self.persistent.record_bucket("R12", &host, &anon_src, et, self.cfg.max_keys);
                    self.dirty_buckets.insert(bkey);
                }
            }
        }

        if self.detector.is_relevant_event(&ev) {
            let seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1);
            if self.window_last_ts.map_or(false, |prev| et < prev) {
                self.window_out_of_order = true;
            }
            self.window_last_ts = Some(et);
            let prepared = self.detector.prepare_stream_event(&ev);
            self.win_account(seq, et, &prepared, true);
            self.window.push_back((seq, et, ev, prepared));
            self.window_dirty = true;
            self.prune_window_fast();
            self.since_eval += 1;
            if self.since_eval >= self.cfg.eval_every.max(1) || self.last_eval.elapsed() >= Duration::from_millis(self.cfg.eval_interval_ms) {
                self.evaluate(now, sink);
            }
        }
    }


    /// P0-2: 룰 분류.
    /// 0=일반 임계치 그룹(src,host), 1=R03(그룹+대상호스트), 2=다건 특수(R08/R11/R18/R21), 3=단건 즉시 매칭
    fn rule_kind(rule: &crate::matcher::Rule, detector: &Detector) -> u8 {
        if matches!(rule.id.as_str(), "R11" | "R18" | "R21" | "R08" | "AGENT-01" | "AGENT-03") {
            return 2;
        }
        if let Some(tk) = rule.threshold_key.as_ref() {
            if let Some(min_c) = detector.threshold_of(tk) {
                if min_c > 1 {
                    return if rule.id == "R03" { 1 } else { 0 };
                }
            }
        }
        3
    }

    /// CORR-G04 증분 분류: (gkey, is_denied, is_sensitive_success)
    fn g04_classify(ev: &Json) -> Option<(String, bool, bool)> {
        let et = crate::matcher::field_str_pub(ev, "event_type", "").trim().to_ascii_lowercase();
        if et != "cloud_api" && et != "cloudtrail" {
            return None;
        }
        let src = crate::matcher::field_str_pub(ev, "src_ip", "").trim().to_string();
        let acct = {
            let a = crate::matcher::field_str_pub(ev, "account", "").trim().to_string();
            if !a.is_empty() {
                a
            } else {
                let p = crate::matcher::field_str_pub(ev, "principal", "").trim().to_string();
                if !p.is_empty() { p } else { crate::matcher::field_str_pub(ev, "access_key_id", "").trim().to_string() }
            }
        };
        let gkey = if !src.is_empty() && src != "unknown" {
            format!("ip:{}", src)
        } else if !acct.is_empty() && acct != "unknown" {
            format!("acct:{}", acct)
        } else {
            return None;
        };
        let action_low = {
            let a = crate::matcher::field_str_pub(ev, "action", "").trim().to_ascii_lowercase();
            if !a.is_empty() { a } else { crate::matcher::field_str_pub(ev, "event_name", "").trim().to_ascii_lowercase() }
        };
        let err_low = {
            let e1 = crate::matcher::field_str_pub(ev, "error_code", "").trim().to_ascii_lowercase();
            if !e1.is_empty() { e1 } else { crate::matcher::field_str_pub(ev, "error", "").trim().to_ascii_lowercase() }
        };
        let res_low = {
            let r1 = crate::matcher::field_str_pub(ev, "result", "").trim().to_ascii_lowercase();
            if !r1.is_empty() {
                r1
            } else {
                let r2 = crate::matcher::field_str_pub(ev, "status", "").trim().to_ascii_lowercase();
                if !r2.is_empty() { r2 } else { crate::matcher::field_str_pub(ev, "outcome", "").trim().to_ascii_lowercase() }
            }
        };
        let is_denied = err_low.contains("accessdenied")
            || err_low.contains("unauthorized")
            || err_low.contains("forbidden")
            || matches!(res_low.as_str(), "denied" | "access_denied" | "accessdenied" | "failed" | "failure" | "error" | "unauthorized");
        let is_sens = !is_denied
            && matches!(
                action_low.as_str(),
                "getsecretvalue" | "batchgetsecretvalue" | "copyobject" | "deleteobject" | "deleteobjects" | "getobject"
            );
        if !is_denied && !is_sens {
            return None;
        }
        Some((gkey, is_denied, is_sens))
    }

    fn dq_remove_seq(dq: &mut VecDeque<u64>, seq: u64) {
        if dq.front().copied() == Some(seq) {
            dq.pop_front();
        } else {
            dq.retain(|&s| s != seq);
        }
    }

    fn dq_remove_pair(dq: &mut VecDeque<(u64, i64)>, seq: u64) {
        if dq.front().map(|(s, _)| *s) == Some(seq) {
            dq.pop_front();
        } else {
            dq.retain(|(s, _)| *s != seq);
        }
    }

    fn win_account(&mut self, seq: u64, et: i64, p: &crate::matcher::PreparedEvent, add: bool) {
        let n = self.detector.rules_slice().len();
        if self.win_group_seqs.len() != n {
            self.win_group_seqs = (0..n).map(|_| HashMap::new()).collect();
            self.win_rule_seqs = (0..n).map(|_| VecDeque::new()).collect();
            self.dirty_groups = (0..n).map(|_| HashSet::new()).collect();
        }
        let et_str = crate::matcher::field_str_pub(&p.ev, "event_type", "").trim().to_ascii_lowercase();
        if et_str == "deception_hit" {
            if add {
                self.win_deception_seqs.push_back(seq);
                self.dirty_single_seqs.push(seq);
                self.dirty_deception = true;
            } else {
                Self::dq_remove_seq(&mut self.win_deception_seqs, seq);
            }
        }
        if let Some((gkey, is_denied, is_sens)) = Self::g04_classify(&p.ev) {
            if add {
                let entry = self.win_g04_groups.entry(gkey.clone()).or_insert_with(|| (0, 0, VecDeque::new()));
                if is_denied { entry.0 += 1; }
                if is_sens { entry.1 += 1; }
                entry.2.push_back(seq);
                self.dirty_g04_keys.insert(gkey);
            } else if let Some(entry) = self.win_g04_groups.get_mut(&gkey) {
                if is_denied { entry.0 = entry.0.saturating_sub(1); }
                if is_sens { entry.1 = entry.1.saturating_sub(1); }
                Self::dq_remove_seq(&mut entry.2, seq);
                if entry.2.is_empty() {
                    self.win_g04_groups.remove(&gkey);
                }
            }
        }
        let mut pushed_single = false;
        for idx in 0..n {
            if !self.detector.prepared_matches_rule(p, idx) {
                continue;
            }
            let rule = &self.detector.rules_slice()[idx];
            let kind = Self::rule_kind(rule, &self.detector);
            if kind == 3 {
                if add {
                    if !pushed_single {
                        self.dirty_single_seqs.push(seq);
                        pushed_single = true;
                    }
                    if rule.id == "R06" {
                        self.win_r06_seqs.push_back(seq);
                    }
                } else if rule.id == "R06" {
                    Self::dq_remove_seq(&mut self.win_r06_seqs, seq);
                }
                continue;
            }
            if kind == 2 {
                if add {
                    self.win_rule_seqs[idx].push_back(seq);
                    self.dirty_special_rules.insert(idx);
                } else {
                    Self::dq_remove_seq(&mut self.win_rule_seqs[idx], seq);
                }
                continue;
            }
            if kind == 1 {
                let th = crate::matcher::target_host_of_pub(&p.ev);
                if add {
                    self.win_r03_host_seqs.entry(th.clone()).or_default().push_back((seq, et));
                    self.dirty_r03_hosts.insert(th);
                } else if let Some(dq) = self.win_r03_host_seqs.get_mut(&th) {
                    Self::dq_remove_pair(dq, seq);
                    if dq.is_empty() {
                        self.win_r03_host_seqs.remove(&th);
                    }
                }
            }
            let key = (
                crate::matcher::field_str_pub(&p.ev, "src_ip", "unknown"),
                crate::matcher::field_str_pub(&p.ev, "host", "unknown"),
            );
            let m = &mut self.win_group_seqs[idx];
            if add {
                m.entry(key.clone()).or_default().push_back((seq, et));
                self.dirty_groups[idx].insert(key);
            } else if let Some(dq) = m.get_mut(&key) {
                Self::dq_remove_pair(dq, seq);
                if dq.is_empty() {
                    m.remove(&key);
                }
            }
        }
    }

    /// P0-2: 변경된(dirty) 후보 그룹·룰의 이벤트만 선별해 O(1) 분할 상환으로 평가한다.
    fn collect_dirty_eval_seqs(&mut self) -> BTreeSet<u64> {
        let mut selected: BTreeSet<u64> = BTreeSet::new();
        for seq in self.dirty_single_seqs.drain(..) {
            selected.insert(seq);
        }
        let dirty_special: Vec<usize> = self.dirty_special_rules.drain().collect();
        for idx in dirty_special {
            if let Some(dq) = self.win_rule_seqs.get(idx) {
                for &seq in dq {
                    selected.insert(seq);
                }
            }
        }
        let has_deception = !self.win_deception_seqs.is_empty();
        let n = self.detector.rules_slice().len();
        for idx in 0..n {
            if idx >= self.dirty_groups.len() || self.dirty_groups[idx].is_empty() {
                continue;
            }
            let dirty_keys: Vec<(String, String)> = self.dirty_groups[idx].drain().collect();
            let (rule_id, rule_level, min_count, win_secs, kind) = {
                let rule = &self.detector.rules_slice()[idx];
                let mc = rule.threshold_key.as_ref().and_then(|tk| self.detector.threshold_of(tk)).unwrap_or(1).max(1);
                let ws = self.detector.window_seconds(rule);
                let k = Self::rule_kind(rule, &self.detector);
                (rule.id.clone(), rule.level.to_lowercase(), mc, ws, k)
            };
            let cooldown = match rule_level.as_str() {
                "critical" => self.cfg.critical_cooldown_secs,
                _ => self.cfg.high_cooldown_secs,
            };
            for key in dirty_keys {
                let Some(dq) = self.win_group_seqs[idx].get(&key) else {
                    continue;
                };
                if (dq.len() as i64) < min_count {
                    continue;
                }
                let latest_et = dq.back().map(|(_, t)| *t).unwrap_or(0);
                // 쿨다운 중인 일반 임계치 그룹(kind 0)은 재평가 생략(CORR-R16 비활성 시)
                if kind == 0 && !has_deception {
                    let anon_src = self.anon_key(&key.0);
                    let cd_key = format!("{}|{}|{}|", rule_id, key.1, anon_src);
                    if let Some((last_ep, last_ts, sup)) = self.cooldowns.get(&cd_key).cloned() {
                        let within = latest_et <= last_ep || (latest_et >= last_ep && latest_et - last_ep < cooldown);
                        if within {
                            self.cooldowns.insert(cd_key, (last_ep, last_ts, sup + 1));
                            self.stats.suppressed += 1;
                            continue;
                        }
                    }
                }
                let cutoff = if win_secs > 0 { latest_et - win_secs } else { i64::MIN };
                for &(seq, t) in dq.iter().rev() {
                    if t >= cutoff {
                        selected.insert(seq);
                    } else if !self.window_out_of_order {
                        break;
                    }
                }
            }
        }
        if !self.dirty_r03_hosts.is_empty() {
            let dirty_hosts: Vec<String> = self.dirty_r03_hosts.drain().collect();
            let (r03_min, r03_win) = self
                .detector
                .rules_slice()
                .iter()
                .find(|r| r.id == "R03")
                .map(|r| {
                    let mc = r.threshold_key.as_ref().and_then(|tk| self.detector.threshold_of(tk)).unwrap_or(5).max(1);
                    (mc, self.detector.window_seconds(r))
                })
                .unwrap_or((5, 3600));
            for th in dirty_hosts {
                if let Some(dq) = self.win_r03_host_seqs.get(&th) {
                    if (dq.len() as i64) >= r03_min {
                        let latest_et = dq.back().map(|(_, t)| *t).unwrap_or(0);
                        let cutoff = if r03_win > 0 { latest_et - r03_win } else { i64::MIN };
                        for &(seq, t) in dq.iter().rev() {
                            if t >= cutoff {
                                selected.insert(seq);
                            } else if !self.window_out_of_order {
                                break;
                            }
                        }
                    }
                }
            }
        }
        if !self.dirty_g04_keys.is_empty() {
            let g04_denied_threshold = (*self.detector.thresholds.get("g04_denied_threshold").unwrap_or(&3)).max(1) as usize;
            let dirty_g04: Vec<String> = self.dirty_g04_keys.drain().collect();
            for gkey in dirty_g04 {
                if let Some((denied_cnt, sens_cnt, dq)) = self.win_g04_groups.get(&gkey) {
                    if *denied_cnt >= g04_denied_threshold && *sens_cnt > 0 {
                        for &seq in dq {
                            selected.insert(seq);
                        }
                    }
                }
            }
        }
        let had_dirty_dec = self.dirty_deception;
        self.dirty_deception = false;
        if has_deception && (had_dirty_dec || !selected.is_empty()) {
            for &seq in &self.win_deception_seqs {
                selected.insert(seq);
            }
            for &seq in &self.win_r06_seqs {
                selected.insert(seq);
            }
            for (idx, rule) in self.detector.rules_slice().iter().enumerate() {
                if rule.id == "R03" {
                    if let Some(m) = self.win_group_seqs.get(idx) {
                        for dq in m.values() {
                            for &(seq, _) in dq {
                                selected.insert(seq);
                            }
                        }
                    }
                } else if rule.id == "R21" {
                    if let Some(dq) = self.win_rule_seqs.get(idx) {
                        for &seq in dq {
                            selected.insert(seq);
                        }
                    }
                }
            }
        }
        selected
    }

    fn win_pop_front(&mut self) {
        if let Some((seq, et, _, p)) = self.window.pop_front() {
            self.win_account(seq, et, &p, false);
        }
    }

    fn prune_window_fast(&mut self) {
        if let Some(w) = self.watermark {
            let cutoff = w - self.cfg.long_window_secs;
            while let Some((_, t, _, _)) = self.window.front() {
                if *t < cutoff {
                    self.win_pop_front();
                } else {
                    break;
                }
            }
        }
        let cap = self.cfg.max_keys.min(RING_MAX_EVENTS);
        while self.window.len() > cap {
            self.win_pop_front();
            self.stats.dropped += 1;
        }
    }

    fn prune_window_full(&mut self) {
        if let Some(w) = self.watermark {
            let cutoff = w - self.cfg.long_window_secs;
            let mut kept = VecDeque::with_capacity(self.window.len());
            while let Some(item) = self.window.pop_front() {
                if item.1 >= cutoff {
                    kept.push_back(item);
                } else {
                    self.win_account(item.0, item.1, &item.3, false);
                }
            }
            self.window = kept;
        }
        let cap = self.cfg.max_keys.min(RING_MAX_EVENTS);
        while self.window.len() > cap {
            self.win_pop_front();
            self.stats.dropped += 1;
        }
    }



    fn maybe_meta_cardinality(&mut self, now: i64, sink: &mut dyn AlertSink) {
        let total = self.eviction_count();
        if total <= self.last_evictions_seen {
            return;
        }
        let due = self.meta_last_emit.map_or(true, |t| now - t >= META_COOLDOWN_SECS || now < t);
        if !due {
            return;
        }
        self.last_evictions_seen = total;
        self.meta_last_emit = Some(now);
        self.alert_seq += 1;
        let doc = json::obj(vec![
            ("alert_id", Json::Str(format!("meta-{}", self.alert_seq))),
            ("rule_id", Json::Str("META-CARDINALITY-CAP".into())),
            ("title", Json::Str("Bounded state key cap reached — LRU eviction active".into())),
            ("level", Json::Str("high".into())),
            ("eviction_count", Json::Int(total as i128)),
            ("max_keys", Json::Int(self.cfg.max_keys as i128)),
            ("tracked_keys", Json::Int(self.keys.len() as i128)),
            ("emitted_at_utc", Json::Str(format_utc(now))),
            ("requires_hitl", Json::Bool(true)),
            ("hitl_required", Json::Bool(true)),
            ("note", Json::Str("Key cardinality exceeded cap; oldest keys evicted (possible cardinality flood). Not silently dropped.".into())),
        ]);
        let line = sanitize_line_json(&doc);
        sink.emit(&line, true);
        self.push_recent(line);
        *self.stats.alerts_by_level.entry("high".into()).or_insert(0) += 1;
    }

    fn push_recent(&mut self, line: String) {
        self.recent_alerts.push_back(line);
        while self.recent_alerts.len() > 500 {
            self.recent_alerts.pop_front();
        }
    }

    #[allow(dead_code)]
    pub fn note_drop(&mut self, count: u64, now: i64) {
        if count == 0 {
            return;
        }
        self.stats.dropped += count;
        self.record_gap("queue_drop", now, vec![("dropped_count", Json::Int(count as i128))]);
    }

    /// 슬라이딩 윈도우 재평가 및 경보 방출.
    pub fn evaluate(&mut self, now: i64, sink: &mut dyn AlertSink) {
        self.since_eval = 0;
        self.last_eval = Instant::now();
        if (!self.window_dirty || self.window.is_empty()) && self.dirty_buckets.is_empty() {
            return;
        }
        self.window_dirty = false;
        if self.window_out_of_order {
            self.prune_window_full();
            self.window_out_of_order = false;
        } else {
            self.prune_window_fast();
        }
        let selected_seqs = self.collect_dirty_eval_seqs();
        let mut alerts = if selected_seqs.is_empty() || self.window.is_empty() {
            Vec::new()
        } else {
            let mut prepared: Vec<&crate::matcher::PreparedEvent> = Vec::with_capacity(selected_seqs.len());
            for seq in selected_seqs {
                if let Ok(pos) = self.window.binary_search_by_key(&seq, |item| item.0) {
                    prepared.push(&self.window[pos].3);
                }
            }
            if prepared.is_empty() {
                Vec::new()
            } else {
                match self.detector.evaluate_prepared(&prepared) {
                    Ok(a) => a,
                    Err(_) => return,
                }
            }
        };

        // Phase 3: R03/R06/R21/R16 히트를 장기 영속 버킷에 기록(CORR-R16 재시작 연속성)
        let eval_clock = self.watermark.unwrap_or(now);
        for a in &alerts {
            if matches!(a.rule_id.as_str(), "R03" | "R06" | "R21" | "R16") {
                let anon = self.anon_key(&a.src_ip);
                let ep = parse_iso_epoch(&a.timestamp).unwrap_or(eval_clock);
                let fam = format!("HIT:{}", a.rule_id);
                self.persistent.record_bucket(&fam, &a.host, &anon, ep, self.cfg.max_keys);
            }
        }

        // Phase 3: 장기 영속 R02 (20h+ 저속 분산, RT-P3-01) 및 R12 (3일/7일 분산+재시작, RT-P3-02)
        let touched: Vec<String> = self.dirty_buckets.iter().cloned().collect();
        self.dirty_buckets.clear();
        let r02_win = self.cfg.long_window_secs;
        let r02_min = (*self.detector.thresholds.get("r02_failed_logon_count").unwrap_or(&5)).max(1) as usize;
        let r12_win = self.cfg.long_window_secs.max(state_store::MAX_RETENTION_SECS);
        let r12_min = (*self.detector.thresholds.get("r12_cloud_identity_create_count").unwrap_or(&3)).max(1) as usize;
        for bkey in touched {
            let parts: Vec<&str> = bkey.splitn(3, '|').collect();
            if parts.len() != 3 {
                continue;
            }
            let (fam, host, anon) = (parts[0], parts[1], parts[2]);
            let Some(ts_list) = self.persistent.buckets.get(&bkey) else {
                continue;
            };
            let Some(&last_ts) = ts_list.last() else {
                continue;
            };
            let display_src = self.anon_to_src.get(anon).cloned().unwrap_or_else(|| anon.to_string());
            if fam == "R02" {
                let cnt = state_store::count_in_window(ts_list, last_ts, r02_win);
                if cnt >= r02_min && !alerts.iter().any(|a| a.rule_id == "R02" && a.host == host && a.src_ip == display_src) {
                    alerts.push(Alert {
                        rule_id: "R02".into(),
                        title: "ARTEX-R02 Failed Logon Burst and Password Spraying".into(),
                        level: "medium".into(),
                        src_ip: display_src,
                        host: host.to_string(),
                        timestamp: format_utc(last_ts),
                        matched_count: cnt as i128,
                        evidence_summary: format!("장기 윈도우({}초) 저속 분산 로그인 실패 {}건 누적 탐지", r02_win, cnt),
                        recommended_action: "비파괴 증거 수집 후 계정 보호·차단 승인 요청(HITL 필수)".into(),
                        requires_hitl: true,
                        correlated_rules: vec![],
                    });
                }
            } else if fam == "R12" {
                let cnt = state_store::count_in_window(ts_list, last_ts, r12_win);
                if cnt >= r12_min && !alerts.iter().any(|a| a.rule_id == "R12" && a.host == host && a.src_ip == display_src) {
                    alerts.push(Alert {
                        rule_id: "R12".into(),
                        title: "ARTEX-R12 Cloud Identity or Credential Creation Burst".into(),
                        level: "high".into(),
                        src_ip: display_src,
                        host: host.to_string(),
                        timestamp: format_utc(last_ts),
                        matched_count: cnt as i128,
                        evidence_summary: format!("장기 영속 윈도우({}초) 클라우드 자격증명 생성 {}건 누적 탐지", r12_win, cnt),
                        recommended_action: "신규 발급 키·계정 감사 및 비활성화 승인 요청(HITL 필수)".into(),
                        requires_hitl: true,
                        correlated_rules: vec![],
                    });
                }
            }
        }

        // Phase 3: 재시작 경계 CORR-R16 익명 ID 연속성 상관 (RT-P3-04)
        let corr_win = self.cfg.long_window_secs.max(3600);
        let mut extra_corr: Vec<Alert> = Vec::new();
        for a in &alerts {
            if a.rule_id == "R16" {
                let anon = self.anon_key(&a.src_ip);
                let already = alerts.iter().any(|x| x.rule_id == "CORR-R16" && x.level.eq_ignore_ascii_case("critical") && x.src_ip == a.src_ip)
                    || extra_corr.iter().any(|x| x.src_ip == a.src_ip);
                if already {
                    continue;
                }
                let r16_ep = parse_iso_epoch(&a.timestamp).unwrap_or(eval_clock);
                let mut matched_recon: Vec<String> = Vec::new();
                for recon in ["R03", "R06", "R21"] {
                    let prefix = format!("HIT:{}|", recon);
                    let suffix = format!("|{}", anon);
                    let hit = self.persistent.buckets.iter().any(|(k, ts_list)| {
                        k.starts_with(&prefix) && k.ends_with(&suffix) && state_store::has_within_window(ts_list, r16_ep, corr_win)
                    });
                    if hit {
                        matched_recon.push(recon.to_string());
                    }
                }
                if !matched_recon.is_empty() {
                    let mut corr = vec!["R16".to_string()];
                    corr.extend(matched_recon.iter().cloned());
                    extra_corr.push(Alert {
                        rule_id: "CORR-R16".into(),
                        title: "ARTEX-CORR High-Confidence Deception + Recon Correlation".into(),
                        level: "critical".into(),
                        src_ip: a.src_ip.clone(),
                        host: a.host.clone(),
                        timestamp: a.timestamp.clone(),
                        matched_count: corr.len() as i128,
                        evidence_summary: format!("영속 상태 기반 동일 익명 출발지({}) R16 디셉션 적중과 {} 상관 탐지", anon, matched_recon.join(", ")),
                        recommended_action: "최우선 침해 대응 착수 및 출발지 차단 승인 요청(HITL 필수)".into(),
                        requires_hitl: true,
                        correlated_rules: corr,
                    });
                }
            } else if matches!(a.rule_id.as_str(), "R03" | "R06" | "R21") {
                let anon = self.anon_key(&a.src_ip);
                let already = alerts.iter().any(|x| x.rule_id == "CORR-R16" && x.level.eq_ignore_ascii_case("critical") && x.src_ip == a.src_ip)
                    || extra_corr.iter().any(|x| x.src_ip == a.src_ip);
                if already {
                    continue;
                }
                let ev_ep = parse_iso_epoch(&a.timestamp).unwrap_or(eval_clock);
                let suffix = format!("|{}", anon);
                let has_r16 = self.persistent.buckets.iter().any(|(k, ts_list)| {
                    k.starts_with("HIT:R16|") && k.ends_with(&suffix) && state_store::has_within_window(ts_list, ev_ep, corr_win)
                });
                if has_r16 {
                    extra_corr.push(Alert {
                        rule_id: "CORR-R16".into(),
                        title: "ARTEX-CORR High-Confidence Deception + Recon Correlation".into(),
                        level: "critical".into(),
                        src_ip: a.src_ip.clone(),
                        host: a.host.clone(),
                        timestamp: a.timestamp.clone(),
                        matched_count: 2,
                        evidence_summary: format!("영속 상태 기반 동일 익명 출발지({}) R16 디셉션 적중과 {} 상관 탐지", anon, a.rule_id),
                        recommended_action: "최우선 침해 대응 착수 및 출발지 차단 승인 요청(HITL 필수)".into(),
                        requires_hitl: true,
                        correlated_rules: vec!["R16".into(), a.rule_id.clone()],
                    });
                }
            }
        }
        alerts.extend(extra_corr);
        // 우선순위: HIGH/CRITICAL 먼저 처리·출력, 이후 LOW/MEDIUM
        let mut ordered: Vec<&Alert> = alerts.iter().collect();
        ordered.sort_by_key(|a| if is_priority(&a.level) { 0 } else { 1 });
                for a in ordered {
            let level = a.level.to_lowercase();
            let target_key = target_key_for(a);
            let anon_cd_src = self.anon_key(&a.src_ip);
            let key = format!("{}|{}|{}|{}", a.rule_id, a.host, anon_cd_src, target_key);
            let cooldown = match level.as_str() {
                "critical" => self.cfg.critical_cooldown_secs,
                "high" => self.cfg.high_cooldown_secs,
                _ => self.cfg.high_cooldown_secs,
            };
            // 쿨다운 기준 시각: 경보 자체의 이벤트 시각(동일·과거 버스트 재방출 방지)
            let clock = self.watermark.unwrap_or(now);
            let alert_epoch = parse_iso_epoch(&a.timestamp).unwrap_or(clock);
            if let Some((last_ep, last_ts, suppressed)) = self.cooldowns.get(&key).cloned() {
                let same_or_older = (!a.timestamp.is_empty() && a.timestamp == last_ts)
                    || (!a.timestamp.is_empty() && alert_epoch <= last_ep);
                let within_cooldown = alert_epoch >= last_ep && alert_epoch - last_ep < cooldown;
                if same_or_older || within_cooldown {
                    let s = suppressed + 1;
                    self.cooldowns.insert(key, (last_ep, last_ts, s));
                    self.stats.suppressed += 1;
                    continue;
                }
            }
            let suppressed_prev = self.cooldowns.get(&key).map(|(_, _, s)| *s).unwrap_or(0);
            self.cooldowns.insert(key.clone(), (alert_epoch, a.timestamp.clone(), 0));
            self.alert_seq += 1;
            let id = format!("al-{:06}-{}", self.alert_seq, &sha256_hex(format!("{}|{}|{}", key, clock, self.alert_seq).as_bytes())[..8]);
            let priority = is_priority(&level);
            let hitl = a.requires_hitl || priority;
            let src_ip_anon = mask_ip_24(&a.src_ip);
            let dedup_key = format!("{}|{}|{}|{}", a.rule_id, a.host, src_ip_anon, target_key_for(&a));
            let emitted_utc = format_utc(now);
            let timestamp_utc = if a.timestamp.is_empty() { emitted_utc.clone() } else { a.timestamp.clone() };
            let (session_id_val, event_id_val) = self.find_context_ids(&a.host, &a.src_ip);
            let (bundle_id_json, chain_head_json) = if priority && self.cfg.snapshot_dir.is_some() {
                let bid = Self::snapshot_bundle_id(&a.host, now, &id);
                let head = self.preview_chain_head_hash(now);
                (Json::Str(bid), Json::Str(head))
            } else {
                (Json::Null, Json::Null)
            };
            let doc = json::obj(vec![
                ("alert_id", Json::Str(id.clone())),
                ("rule_id", Json::Str(a.rule_id.clone())),
                ("title", Json::Str(a.title.clone())),
                ("level", Json::Str(level.clone())),
                ("severity", Json::Str(level.clone())),
                ("src_ip", Json::Str(a.src_ip.clone())),
                ("src_ip_anon", Json::Str(src_ip_anon)),
                ("host", Json::Str(a.host.clone())),
                ("timestamp", Json::Str(a.timestamp.clone())),
                ("timestamp_utc", Json::Str(timestamp_utc)),
                ("dedup_key", Json::Str(dedup_key)),
                ("bundle_id", bundle_id_json),
                ("chain_head_hash", chain_head_json),
                ("session_id", session_id_val.map(Json::Str).unwrap_or(Json::Null)),
                ("event_id", event_id_val.map(Json::Str).unwrap_or(Json::Null)),
                ("matched_count", Json::Int(a.matched_count)),
                ("evidence_summary", Json::Str(a.evidence_summary.clone())),
                ("recommended_action", Json::Str(a.recommended_action.clone())),
                ("requires_hitl", Json::Bool(hitl)),
                ("hitl_required", Json::Bool(true)),
                ("correlated_rules", json::arr_str(&a.correlated_rules)),
                ("suppressed_since_last", Json::Int(suppressed_prev as i128)),
                ("emitted_at_utc", Json::Str(emitted_utc)),
                ("engine", Json::Str("artex-log-matcher/stream".into())),
            ]);
            let line = sanitize_line_json(&doc);
            sink.emit(&line, priority);
            self.push_recent(line.clone());
            *self.stats.alerts_by_level.entry(level.clone()).or_insert(0) += 1;
            if priority {
                let e = EmittedAlert {
                    id,
                    json_line: line,
                    level,
                    rule_id: a.rule_id.clone(),
                    title: a.title.clone(),
                    host: a.host.clone(),
                    src_ip: a.src_ip.clone(),
                    matched_count: a.matched_count,
                    correlated_rules: a.correlated_rules.clone(),
                    event_time: parse_iso_epoch(&a.timestamp).unwrap_or(clock),
                    captured_at: now,
                };
                if let Some(dir) = self.cfg.snapshot_dir.clone() {
                    if let Err(err) = self.write_snapshot(&dir, &e) {
                        eprintln!("경고: 스냅샷 기록 실패: {}", err);
                    }
                }
                if let Some(dir) = self.cfg.leakledger_dir.clone() {
                    if let Err(err) = self.write_leakledger(&dir, &e) {
                        eprintln!("경고: LeakLedger 초안 기록 실패: {}", err);
                    }
                }
            }
        }
        sink.flush_low();
    }

    fn preview_chain_head_hash(&self, captured_at: i64) -> String {
        let mut prev = self.prev_bundle_hash.clone();
        let captured = format_utc(captured_at);
        for (i, r) in self.ring.entries.iter().enumerate() {
            let seq = i + 1;
            let payload_sha = sha256_hex(r.raw.as_bytes());
            prev = sha256_hex(format!("{}|{}|{}|{}", seq, captured, prev, payload_sha).as_bytes());
        }
        prev
    }

    fn find_context_ids(&self, host: &str, src_ip: &str) -> (Option<String>, Option<String>) {
        let mut session_id: Option<String> = None;
        let mut event_id: Option<String> = None;
        for (_, _, ev, _) in self.window.iter().rev() {
            let ev_host = field(ev, "host", "");
            let ev_src = field(ev, "src_ip", "");
            if (!host.is_empty() && ev_host == host) || (!src_ip.is_empty() && ev_src == src_ip) {
                if session_id.is_none() {
                    if let Some(Json::Str(s)) = ev.get("session_id") {
                        if !s.trim().is_empty() {
                            session_id = Some(s.clone());
                        }
                    }
                }
                if event_id.is_none() {
                    if let Some(Json::Str(s)) = ev.get("event_id") {
                        if !s.trim().is_empty() {
                            event_id = Some(s.clone());
                        }
                    }
                }
                if session_id.is_some() && event_id.is_some() {
                    break;
                }
            }
        }
        (session_id, event_id)
    }

/// DFIR 번들 ID 단일 표기: 번들 디렉터리명 = chain_of_custody.bundle_id = LeakLedger 초안 evidence_ref.bundle_id.
fn snapshot_bundle_id(host: &str, captured_at: i64, alert_id: &str) -> String {
    let host_safe: String = host.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '_' }).collect();
    let stamp = format_utc(captured_at).replace(['-', ':'], "");
    format!("snapshot_{}_{}_{}", if host_safe.is_empty() { "unknown".to_string() } else { host_safe }, stamp, alert_id)
}

    fn write_snapshot(&mut self, dir: &Path, e: &EmittedAlert) -> Result<PathBuf, String> {
        let host_safe: String = e.host.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '_' }).collect();
        let stamp = format_utc(e.captured_at).replace(['-', ':'], "");
        let bundle_id = Self::snapshot_bundle_id(&e.host, e.captured_at, &e.id);
        let _ = (&host_safe, &stamp);
        let bundle = dir.join(&bundle_id);
        fs::create_dir_all(&bundle).map_err(|x| x.to_string())?;
        set_mode(&bundle, 0o700);

        // 1) raw_window.jsonl (링버퍼 원본 + 합성 log_gap 포함)
        let mut raw = String::new();
        let mut payloads: Vec<String> = Vec::new();
        for r in &self.ring.entries {
            raw.push_str(&r.raw);
            raw.push('\n');
            payloads.push(r.raw.clone());
        }
        write_private(&bundle.join("raw_window.jsonl"), raw.as_bytes())?;

        // 2) alert.json
        write_private(&bundle.join("alert.json"), format!("{}\n", e.json_line).as_bytes())?;

        // 3) chain.jsonl — seq|captured_at_utc|prev_hash|payload_sha256
        let mut chain = String::new();
        let mut prev = self.prev_bundle_hash.clone();
        let captured = format_utc(e.captured_at);
        for (i, p) in payloads.iter().enumerate() {
            let seq = i + 1;
            let payload_sha = sha256_hex(p.as_bytes());
            let entry_hash = sha256_hex(format!("{}|{}|{}|{}", seq, captured, prev, payload_sha).as_bytes());
            let rec = json::obj(vec![
                ("seq", Json::Int(seq as i128)),
                ("captured_at_utc", Json::Str(captured.clone())),
                ("prev_hash", Json::Str(prev.clone())),
                ("payload_sha256", Json::Str(payload_sha)),
                ("entry_hash", Json::Str(entry_hash.clone())),
            ]);
            chain.push_str(&json::dumps(&rec));
            chain.push('\n');
            prev = entry_hash;
        }
        let bundle_root = prev.clone();
        write_private(&bundle.join("chain.jsonl"), chain.as_bytes())?;

        // 4) chain_of_custody.json
        let gap_count = self.ring.entries.iter().filter(|r| r.raw.contains("\"event_type\": \"log_gap\"")).count();
        let custody = json::obj(vec![
            ("bundle_id", Json::Str(bundle_id.clone())),
            ("host", Json::Str(e.host.clone())),
            ("daemon_version", Json::Str(VERSION.into())),
            ("window_pre_sec", Json::Int(self.cfg.short_window_secs as i128)),
            ("window_post_sec", Json::Int(0)),
            ("captured_at_utc", Json::Str(captured.clone())),
            ("prev_bundle_hash", Json::Str(self.prev_bundle_hash.clone())),
            ("bundle_root_hash", Json::Str(bundle_root.clone())),
            ("chain_entries", Json::Int(payloads.len() as i128)),
            ("dropped_events_count", Json::Int(self.stats.dropped as i128)),
            ("parse_error_count", Json::Int(self.stats.parse_errors as i128)),
            ("log_gap_records_in_window", Json::Int(gap_count as i128)),
            ("trigger_rule_id", Json::Str(e.rule_id.clone())),
            ("trigger_level", Json::Str(e.level.clone())),
            ("mode", Json::Str("read_only_non_destructive".into())),
            ("legal_notice", Json::Str("[외부 변호사 최종 확인 필요] 법률·손해사정 자문 아님 / 공식 포렌식 증거 아님. 로컬 SHA-256 스냅샷은 자체 무결성 참고용이며 공식 포렌식 증거능력을 보장하지 않습니다.".into())),
        ]);
        write_private(&bundle.join("chain_of_custody.json"), format!("{}\n", json::dumps_pretty(&custody)).as_bytes())?;

        // 5) manifest.sha256
        let mut manifest = String::new();
        for name in ["raw_window.jsonl", "alert.json", "chain.jsonl", "chain_of_custody.json"] {
            let bytes = fs::read(bundle.join(name)).map_err(|x| x.to_string())?;
            manifest.push_str(&format!("{}  {}\n", sha256_hex(&bytes), name));
        }
        manifest.push_str(&format!("# bundle_root_hash {}\n# prev_bundle_hash {}\n", bundle_root, self.prev_bundle_hash));
        write_private(&bundle.join("manifest.sha256"), manifest.as_bytes())?;

        self.prev_bundle_hash = bundle_root;
        self.stats.snapshots += 1;
        Ok(bundle)
    }

    fn write_leakledger(&mut self, dir: &Path, e: &EmittedAlert) -> Result<(), String> {
        fs::create_dir_all(dir).map_err(|x| x.to_string())?;
        let has_gap = !self.pending_gaps.is_empty() || self.ring.entries.iter().any(|r| r.raw.contains("\"event_type\": \"log_gap\""));
        let evidence_level = if has_gap { "추정" } else { "미확인" };
        let mut warnings: Vec<String> = Vec::new();
        if has_gap {
            warnings.push("사건 구간에 log_gap 이 있어 evidence_level 을 '추정' 이하로 강등했습니다. 원본 로그 재수집·해시 검증 전 승격 불가.".into());
        }
        let earliest = self.window.front().map(|(_, t, _, _)| *t).unwrap_or(e.event_time);
        let bundle_root = if self.cfg.snapshot_dir.is_some() { self.prev_bundle_hash.clone() } else { String::new() };
        let doc = json::obj(vec![
            ("schema_version", Json::Str("artex.stream_to_leakledger.v1".into())),
            ("draft_id", Json::Str(format!("draft-{}", e.id))),
            ("target_track", Json::Str("ops_incident_draft".into())),
            ("status", Json::Str("draft_unverified".into())),
            ("source_engine", Json::Str("artex-log-matcher/stream".into())),
            ("source_version", Json::Str(VERSION.into())),
            ("created_at_utc", Json::Str(format_utc(e.captured_at))),
            (
                "timeline",
                json::obj(vec![
                    ("earliest_compromise_at_utc", Json::Str(format_utc(earliest))),
                    ("alert_triggered_at_utc", Json::Str(format_utc(e.captured_at))),
                    ("snapshot_window_start_utc", Json::Str(format_utc(self.window.iter().map(|(_, t, _, _)| *t).min().unwrap_or(earliest)))),
                    ("snapshot_window_end_utc", Json::Str(format_utc(e.captured_at))),
                ]),
            ),
            (
                "trigger_alerts",
                Json::Array(vec![json::obj(vec![
                    ("rule_id", Json::Str(sanitize_text(&e.rule_id, 64))),
                    ("title", Json::Str(sanitize_text(&e.title, SNIPPET_MAX_BYTES))),
                    ("level", Json::Str(e.level.clone())),
                    ("matched_count", Json::Int(e.matched_count)),
                    ("correlated_rules", json::arr_str(&e.correlated_rules)),
                    ("requires_hitl", Json::Bool(true)),
                ])]),
            ),
            (
                "affected_assets",
                json::obj(vec![
                    ("hosts", json::arr_str(&[sanitize_text(&e.host, 128)])),
                    ("src_ips_masked", json::arr_str(&[mask_ip_24(&e.src_ip)])),
                    ("accounts_masked", Json::Array(vec![])),
                    ("tables", Json::Object(vec![])),
                ]),
            ),
            (
                "damage_estimate",
                json::obj(vec![
                    ("evidence_level", Json::Str(evidence_level.into())),
                    ("confirmed_rows_exposed", Json::Null),
                    ("estimated_rows_upper_bound", Json::Null),
                    ("stage", Json::Str("T+1h".into())),
                    ("has_log_gap", Json::Bool(has_gap)),
                    ("dropped_events_count", Json::Int(self.stats.dropped as i128)),
                    ("log_continuity_warnings", json::arr_str(&warnings)),
                ]),
            ),
            (
                "evidence_ref",
                json::obj(vec![
                    ("bundle_id", Json::Str(Self::snapshot_bundle_id(&e.host, e.captured_at, &e.id))),
                    ("bundle_root_hash", Json::Str(bundle_root)),
                    ("manifest_path", Json::Str("manifest.sha256".into())),
                    ("worm_transferred", Json::Bool(false)),
                ]),
            ),
            (
                "legal_review_items",
                Json::Array(vec![
                    json::obj(vec![("item", Json::Str("개인정보 보호법 제34조 유출 통지 해당 여부".into())), ("status", Json::Str("검토 필요 [법무 확인 필요]".into()))]),
                    json::obj(vec![("item", Json::Str("정보통신망법 침해사고 신고·이용자 통지 해당 여부".into())), ("status", Json::Str("검토 필요 [법무 확인 필요]".into()))]),
                ]),
            ),
            ("disclaimer", Json::Str("법률·손해사정 자문 아님 / 공식 포렌식 증거 아님. [외부 변호사 최종 확인 필요] [법무 확인 필요] 실시간 기술 로그 기반 잠정 추정치이며, 금전 피해·과징금·법적 신고 의무 판단을 대체하지 않습니다.".into())),
        ]);
        let path = dir.join(format!("leakledger_draft_{}.json", e.id));
        write_private(&path, format!("{}\n", json::dumps_pretty(&doc)).as_bytes())
    }

    pub fn metrics_json(&self) -> Json {
        let elapsed = self.started.elapsed().as_secs_f64();
        let eps = if elapsed > 0.0 { self.stats.processed as f64 / elapsed } else { 0.0 };
        json::obj(vec![
            ("eps", Json::Float((eps * 100.0).round() / 100.0)),
            ("processed", Json::Int(self.stats.processed as i128)),
            ("dropped", Json::Int(self.stats.dropped as i128)),
            ("evicted", Json::Int(self.eviction_count() as i128)),
            ("state_evictions", Json::Int(self.state_evictions() as i128)),
            ("state_recovered_from_corruption", Json::Bool(self.state_recovered_from_corruption())),
            ("parse_errors", Json::Int(self.stats.parse_errors as i128)),
            ("oversized_lines", Json::Int(self.stats.oversized as i128)),
            ("clock_skew_events", Json::Int(self.stats.skewed as i128)),
            ("log_gaps", Json::Int(self.stats.log_gaps as i128)),
            ("suppressed_alerts", Json::Int(self.stats.suppressed as i128)),
            ("snapshots", Json::Int(self.stats.snapshots as i128)),
            ("state_evictions", Json::Int(self.state_evictions() as i128)),
            ("state_recovered_from_corruption", Json::Bool(self.state_recovered_from_corruption())),
            ("tracked_keys", Json::Int(self.keys.len() as i128)),
            ("window_events", Json::Int(self.window.len() as i128)),
            ("watermark_utc", self.watermark.map(|w| Json::Str(format_utc(w))).unwrap_or(Json::Null)),
            ("alerts_by_level", Json::Object(self.stats.alerts_by_level.iter().map(|(k, v)| (k.clone(), Json::Int(*v as i128))).collect())),
            ("schema_warnings", json::arr_str(&self.schema_warnings())),
        ])
    }

    pub fn schema_warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.stats.unrecognized_falco > 0 {
            out.push(format!(
                "미정규화 Falco 원본 이벤트 {}건 감지: 단독 stream 대신 'python3 -m artex_shield watch --preset falco --stdin'을 사용하세요.",
                self.stats.unrecognized_falco
            ));
        }
        if self.stats.unrecognized_auditd > 0 {
            out.push(format!(
                "미정규화 Linux auditd 원본 라인 {}건 감지: 단독 stream 대신 'python3 -m artex_shield watch --preset auditd --stdin'을 사용하세요.",
                self.stats.unrecognized_auditd
            ));
        }
        if self.stats.unrecognized_railway > 0 {
            out.push(format!(
                "미정규화 Railway 원본 이벤트 {}건 감지: 단독 stream 대신 'python3 -m artex_shield watch --preset railway --stdin'을 사용하세요.",
                self.stats.unrecognized_railway
            ));
        }
        let non_auditd_parse_errors = self.stats.parse_errors.saturating_sub(self.stats.unrecognized_auditd);
        if self.stats.unrecognized_other > 0 || non_auditd_parse_errors > 0 || self.stats.oversized > 0 {
            out.push(format!(
                "비정규/손상 스키마 입력 감지(미분류 event_type 누락 {}건, 파싱 오류 {}건, 크기 초과 {}건): log_gap 기록 후 안전 건너뜀.",
                self.stats.unrecognized_other,
                non_auditd_parse_errors,
                self.stats.oversized
            ));
        }
        out
    }

    pub fn summary_json(&self) -> Json {
        let mut m = self.metrics_json();
        if let Json::Object(o) = &mut m {
            o.insert(0, ("engine".into(), Json::Str("artex-log-matcher/stream".into())));
            o.insert(1, ("version".into(), Json::Str(VERSION.into())));
            o.insert(2, ("rules_loaded".into(), Json::Int(self.rules_loaded() as i128)));
            o.insert(3, ("mode".into(), Json::Str(if self.cfg.untrusted_input { "untrusted-input".into() } else { "trusted-input".into() })));
        }
        m
    }
}

fn sanitize_line_json(doc: &Json) -> String {
    json::dumps(&sanitize_json(doc))
}

fn is_priority(level: &str) -> bool {
    matches!(level.to_lowercase().as_str(), "high" | "critical")
}

fn field(ev: &Json, key: &str, default: &str) -> String {
    match ev.get(key) {
        Some(v) => v.py_str(),
        None => default.to_string(),
    }
}

fn target_key_for(a: &Alert) -> String {
    // evidence_summary 에서 경로 유사 토큰을 추출해 정규화(숫자 → :id)
    let token = a
        .evidence_summary
        .split_whitespace()
        .find(|t| t.starts_with('/'))
        .map(|t| t.trim_end_matches([',', '.', ':', ';']))
        .unwrap_or("");
    let mut norm = String::new();
    for seg in token.split('/') {
        norm.push('/');
        if !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()) {
            norm.push_str(":id");
        } else {
            norm.push_str(seg);
        }
    }
    if token.is_empty() {
        String::new()
    } else {
        norm
    }
}

fn set_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    f.write_all(bytes).map_err(|e| format!("{}: {}", path.display(), e))?;
    set_mode(path, 0o600);
    Ok(())
}

/// DFIR 번들 검증: manifest 파일 해시 + chain.jsonl 재계산. 변조 시 Err.
#[allow(dead_code)]
pub fn verify_bundle(bundle: &Path) -> Result<String, String> {
    let manifest = fs::read_to_string(bundle.join("manifest.sha256")).map_err(|e| e.to_string())?;
    let mut prev_bundle = GENESIS.to_string();
    let mut root_expected = String::new();
    for line in manifest.lines() {
        if let Some(r) = line.strip_prefix("# bundle_root_hash ") {
            root_expected = r.trim().to_string();
            continue;
        }
        if let Some(r) = line.strip_prefix("# prev_bundle_hash ") {
            prev_bundle = r.trim().to_string();
            continue;
        }
        let mut it = line.splitn(2, "  ");
        let (h, name) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
        let bytes = fs::read(bundle.join(name)).map_err(|e| format!("{}: {}", name, e))?;
        if sha256_hex(&bytes) != h {
            return Err(format!("manifest mismatch: {}", name));
        }
    }
    let raw = fs::read_to_string(bundle.join("raw_window.jsonl")).map_err(|e| e.to_string())?;
    let raw_lines: Vec<&str> = raw.lines().collect();
    let chain = fs::read_to_string(bundle.join("chain.jsonl")).map_err(|e| e.to_string())?;
    let mut prev = prev_bundle;
    let mut count = 0usize;
    for (i, line) in chain.lines().enumerate() {
        let rec = json::parse(line).map_err(|e| e.to_string())?;
        let g = |k: &str| rec.get(k).map(|v| v.py_str()).unwrap_or_default();
        let seq = g("seq");
        let captured = g("captured_at_utc");
        if g("prev_hash") != prev {
            return Err(format!("chain break at seq {}", seq));
        }
        let payload = raw_lines.get(i).ok_or_else(|| format!("raw line missing at seq {}", seq))?;
        let payload_sha = sha256_hex(payload.as_bytes());
        if g("payload_sha256") != payload_sha {
            return Err(format!("payload tampered at seq {}", seq));
        }
        let entry = sha256_hex(format!("{}|{}|{}|{}", seq, captured, prev, payload_sha).as_bytes());
        if g("entry_hash") != entry {
            return Err(format!("entry hash mismatch at seq {}", seq));
        }
        prev = entry;
        count += 1;
    }
    if count != raw_lines.len() {
        return Err("chain length differs from raw_window".into());
    }
    if !root_expected.is_empty() && root_expected != prev {
        return Err("bundle root mismatch".into());
    }
    let custody = fs::read_to_string(bundle.join("chain_of_custody.json")).map_err(|e| e.to_string())?;
    let c = json::parse(&custody).map_err(|e| e.to_string())?;
    if c.get("bundle_root_hash").map(|v| v.py_str()).unwrap_or_default() != prev {
        return Err("custody root mismatch".into());
    }
    Ok(prev)
}

// ───────────────────────────── stdin 모드 ─────────────────────────────

/// 개행까지 읽되 `limit+1` 바이트를 넘으면 초과로 표시하고 나머지는 버린다(메모리 유계).
fn read_limited_line<R: BufRead>(r: &mut R, limit: usize, buf: &mut Vec<u8>) -> std::io::Result<(bool, bool)> {
    buf.clear();
    let mut overflow = false;
    loop {
        let available = match r.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            return Ok((false, overflow));
        }
        match available.iter().position(|&b| b == b'\n') {
            Some(pos) => {
                if !overflow {
                    if buf.len() + pos > limit {
                        overflow = true;
                    } else {
                        buf.extend_from_slice(&available[..pos]);
                    }
                }
                r.consume(pos + 1);
                return Ok((true, overflow));
            }
            None => {
                let n = available.len();
                if !overflow {
                    if buf.len() + n > limit {
                        overflow = true;
                    } else {
                        buf.extend_from_slice(available);
                    }
                }
                r.consume(n);
            }
        }
    }
}

pub fn run_stdin(engine: &mut StreamEngine, sink: &mut dyn AlertSink) -> Result<(), String> {
    let stdin = std::io::stdin();
    let mut reader = BufReader::with_capacity(128 * 1024, stdin.lock());
    let mut buf = Vec::new();
    let limit = engine.cfg.max_line_bytes;
    loop {
        let (got, overflow) = read_limited_line(&mut reader, limit, &mut buf).map_err(|e| format!("stdin 읽기 실패: {}", e))?;
        let now = now_epoch();
        if overflow {
            engine.stats.oversized += 1;
            engine.stats.parse_errors += 1;
            engine.record_gap("oversized_line", now, vec![]);
        } else if !buf.is_empty() || got {
            let line = std::mem::take(&mut buf);
            engine.ingest_line(&line, now, sink);
            buf = line;
        }
        if !got {
            break;
        }
    }
    engine.evaluate(now_epoch(), sink);
    sink.flush_low();
    if let Err(err) = engine.save_state() {
        eprintln!("[경고][state-store] 상태 파일 저장 실패: {}", err);
    }
    Ok(())
}

// ───────────────────────────── HTTP 서버 ─────────────────────────────

#[derive(Clone, Default)]
pub struct HttpAuth {
    pub token: Option<String>,
    pub hmac_secret: Option<String>,
}

/// P0: 유한 크기 TTL 리플레이 캐시. 동일 (timestamp, signature) 또는 동일 X-Nonce 재전송을 거부한다.
struct ReplayNonceCache {
    entries: HashMap<String, i64>,
    order: VecDeque<(i64, String)>,
    max_entries: usize,
    ttl_secs: i64,
}

impl ReplayNonceCache {
    fn new() -> Self {
        ReplayNonceCache { entries: HashMap::new(), order: VecDeque::new(), max_entries: REPLAY_CACHE_MAX, ttl_secs: REPLAY_TTL_SECS }
    }

    /// 최초 수신이면 기록 후 true, 이미 본 키(리플레이)면 false.
    fn check_and_record(&mut self, key: &str, now: i64) -> bool {
        let cutoff = now - self.ttl_secs;
        while let Some((t, k)) = self.order.front().map(|(t, k)| (*t, k.clone())) {
            if t < cutoff {
                self.order.pop_front();
                if self.entries.get(&k) == Some(&t) {
                    self.entries.remove(&k);
                }
            } else {
                break;
            }
        }
        if let Some(t) = self.entries.get(key) {
            if *t >= cutoff {
                return false;
            }
        }
        while self.entries.len() >= self.max_entries {
            match self.order.pop_front() {
                Some((t, k)) => {
                    if self.entries.get(&k) == Some(&t) {
                        self.entries.remove(&k);
                    }
                }
                None => break,
            }
        }
        self.entries.insert(key.to_string(), now);
        self.order.push_back((now, key.to_string()));
        true
    }
}

/// P1-3: Per-IP 토큰 버킷(유한 IP 테이블, LRU 축출).
struct PerIpRateLimiter {
    buckets: HashMap<String, (f64, Instant)>,
    order: VecDeque<String>,
    rps: f64,
    burst: f64,
    max_ips: usize,
}

impl PerIpRateLimiter {
    fn new() -> Self {
        PerIpRateLimiter { buckets: HashMap::new(), order: VecDeque::new(), rps: RATE_LIMIT_RPS, burst: RATE_LIMIT_BURST, max_ips: RATE_LIMIT_MAX_IPS }
    }

    fn allow(&mut self, ip: &str, now: Instant) -> bool {
        let tokens = match self.buckets.get(ip) {
            Some((prev, ts)) => {
                let elapsed = now.saturating_duration_since(*ts).as_secs_f64();
                (prev + elapsed * self.rps).min(self.burst)
            }
            None => {
                while self.buckets.len() >= self.max_ips {
                    match self.order.pop_front() {
                        Some(k) => {
                            self.buckets.remove(&k);
                        }
                        None => break,
                    }
                }
                self.burst
            }
        };
        self.order.retain(|k| k != ip);
        self.order.push_back(ip.to_string());
        if tokens < 1.0 {
            self.buckets.insert(ip.to_string(), (tokens, now));
            false
        } else {
            self.buckets.insert(ip.to_string(), (tokens - 1.0, now));
            true
        }
    }
}

/// P1-3: 활성 연결 슬롯(상한 초과 시 가장 오래된 요청 수신 중 연결을 종료하기 위한 핸들).
struct ConnSlot {
    id: u64,
    stream: TcpStream,
    reading: AtomicBool,
}

struct ConnRegistry {
    slots: Mutex<Vec<Arc<ConnSlot>>>,
    next_id: AtomicU64,
    active: AtomicUsize,
}

struct Shared {
    engine: Mutex<StreamEngine>,
    subs: Mutex<Vec<mpsc::SyncSender<String>>>,
    auth: HttpAuth,
    shutdown: AtomicBool,
    replay: Mutex<ReplayNonceCache>,
    limiter: Mutex<PerIpRateLimiter>,
    conns: ConnRegistry,
}

struct HttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn deadline_read(stream: &mut TcpStream, chunk: &mut [u8], deadline: Instant, reading: &AtomicBool) -> std::io::Result<usize> {
    let eff_deadline = deadline.min(Instant::now() + IDLE_READ_TIMEOUT);
    loop {
        if !reading.load(Ordering::SeqCst) {
            return Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "connection evicted"));
        }
        let now = Instant::now();
        if now >= eff_deadline {
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "read deadline exceeded"));
        }
        let slice = (eff_deadline - now).min(Duration::from_millis(50));
        stream.set_read_timeout(Some(slice.max(Duration::from_millis(1))))?;
        match stream.read(chunk) {
            Ok(n) => return Ok(n),
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                if !reading.load(Ordering::SeqCst) || Instant::now() >= eff_deadline {
                    return Err(e);
                }
                continue;
            }
            Err(e) => return Err(e),
        }
    }
}

fn read_http_request(stream: &mut TcpStream, started: Instant, reading: &AtomicBool) -> Result<HttpRequest, (u16, String)> {
    let header_deadline = started + HEADER_DEADLINE;
    let request_deadline = started + REQUEST_DEADLINE;
    let mut data: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    let header_end;
    loop {
        if let Some(pos) = find_subslice(&data, b"\r\n\r\n") {
            header_end = pos;
            break;
        }
        if data.len() > MAX_HTTP_HEADER {
            return Err((431, "header too large".into()));
        }
        match deadline_read(stream, &mut chunk, header_deadline, reading) {
            Ok(0) => return Err((400, "connection closed".into())),
            Ok(n) => data.extend_from_slice(&chunk[..n]),
            Err(_) => return Err((408, "read timeout".into())),
        }
    }
    if Instant::now() > header_deadline {
        return Err((408, "header deadline exceeded".into()));
    }
    let head = String::from_utf8_lossy(&data[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    if method.is_empty() || path.is_empty() {
        return Err((400, "bad request line".into()));
    }
    let mut headers = HashMap::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    if headers.get("transfer-encoding").map(|v| v.to_ascii_lowercase().contains("chunked")).unwrap_or(false) {
        return Err((411, "chunked transfer not supported; use Content-Length".into()));
    }
    let len: usize = match headers.get("content-length") {
        Some(v) => v.parse().map_err(|_| (400, "bad content-length".to_string()))?,
        None => 0,
    };
    if len > MAX_HTTP_BODY {
        return Err((413, "body too large".into()));
    }
    let mut body = data[header_end + 4..].to_vec();
    while body.len() < len {
        match deadline_read(stream, &mut chunk, request_deadline, reading) {
            Ok(0) => return Err((400, "incomplete body".into())),
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(_) => return Err((408, "read timeout".into())),
        }
    }
    if Instant::now() > request_deadline {
        return Err((408, "request deadline exceeded".into()));
    }
    body.truncate(len);
    Ok(HttpRequest { method, path, headers, body })
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn respond_with_headers(stream: &mut TcpStream, status: u16, ctype: &str, body: &str, extra: &str) {
    let reason = match status {
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{}",
        status, reason, ctype, body.len(), extra, body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Write);
}

fn respond(stream: &mut TcpStream, status: u16, ctype: &str, body: &str) {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        403 => "Forbidden",
        408 => "Request Timeout",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{}",
        status,
        reason,
        ctype,
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Write);
}

fn header_any<'a>(req: &'a HttpRequest, names: &[&str]) -> Option<&'a String> {
    names.iter().find_map(|n| req.headers.get(*n))
}

/// 인증 검사. 실패 시 (HTTP 상태, 사유). 리플레이는 409, 그 외 인증 실패는 401.
fn check_auth(req: &HttpRequest, auth: &HttpAuth, now: i64, replay: &Mutex<ReplayNonceCache>) -> Result<(), (u16, String)> {
    if let Some(token) = &auth.token {
        let got = req.headers.get("authorization").cloned().unwrap_or_default();
        let expected = format!("Bearer {}", token);
        if !constant_time_eq(got.as_bytes(), expected.as_bytes()) {
            return Err((401, "invalid bearer token".into()));
        }
    }
    if let Some(secret) = &auth.hmac_secret {
        // P2-2: 표준 X-Timestamp/X-Signature-256 우선, 하위 호환 X-Artex-* 수용.
        let ts = header_any(req, &["x-timestamp", "x-artex-timestamp"]).ok_or((401, "missing X-Timestamp".to_string()))?;
        let t: i64 = ts.trim().parse().map_err(|_| (401, "bad X-Timestamp".to_string()))?;
        if (now - t).abs() > 300 {
            return Err((401, "X-Timestamp outside ±300s replay window".into()));
        }
        let sig = header_any(req, &["x-signature-256", "x-artex-signature"]).ok_or((401, "missing X-Signature-256".to_string()))?;
        let sig_hex = sig.trim().strip_prefix("sha256=").unwrap_or(sig.trim()).to_ascii_lowercase();
        let nonce = header_any(req, &["x-nonce", "x-artex-nonce"]).map(|n| n.trim().to_string()).filter(|n| !n.is_empty());
        let mut msg = ts.trim().as_bytes().to_vec();
        msg.push(b'.');
        let replay_key;
        if let Some(n) = &nonce {
            if n.len() > 128 || !n.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
                return Err((401, "invalid X-Nonce".into()));
            }
            msg.extend_from_slice(n.as_bytes());
            msg.push(b'.');
            replay_key = format!("nonce:{}", n);
        } else {
            replay_key = format!("sig:{}:{}", ts.trim(), sig_hex);
        }
        msg.extend_from_slice(&req.body);
        let expected = hmac_sha256_hex(secret.as_bytes(), &msg);
        if !constant_time_eq(sig_hex.as_bytes(), expected.as_bytes()) {
            return Err((401, "invalid HMAC signature".into()));
        }
        // P0: 서명이 유효한 요청만 리플레이 캐시에 기록한다(캐시 오염 방지).
        let fresh = replay.lock().map(|mut c| c.check_and_record(&replay_key, now)).unwrap_or(false);
        if !fresh {
            return Err((409, "HMAC replay detected".into()));
        }
    }
    Ok(())
}

/// 본문: 단건 JSON 객체 / JSON 배열 / NDJSON → 라인 목록.
fn split_body(body: &[u8], max_line: usize) -> (Vec<Vec<u8>>, u64) {
    let mut out = Vec::new();
    let mut oversized = 0;
    let text_start = body.iter().position(|b| !b.is_ascii_whitespace());
    if let Some(s) = text_start {
        if body[s] == b'[' {
            if let Ok(Json::Array(items)) = json::parse(&String::from_utf8_lossy(body)) {
                for it in items {
                    let l = json::dumps(&it).into_bytes();
                    if l.len() > max_line {
                        oversized += 1;
                    } else {
                        out.push(l);
                    }
                }
                return (out, oversized);
            }
        }
    }
    for line in body.split(|&b| b == b'\n') {
        let line = if line.last() == Some(&b'\r') { &line[..line.len() - 1] } else { line };
        if line.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        if line.len() > max_line {
            oversized += 1;
        } else {
            out.push(line.to_vec());
        }
    }
    (out, oversized)
}

fn handle_sse(mut stream: TcpStream, shared: Arc<Shared>) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\nX-Accel-Buffering: no\r\n\r\n";
    if stream.write_all(head.as_bytes()).is_err() {
        return;
    }
    let (tx, rx) = mpsc::sync_channel::<String>(1000);
    {
        let engine = shared.engine.lock().unwrap();
        for l in &engine.recent_alerts {
            let _ = tx.try_send(format!("event: alert\ndata: {}\n\n", l));
        }
    }
    shared.subs.lock().unwrap().push(tx);
    let mut last_hb = Instant::now() - Duration::from_secs(2);
    loop {
        if shared.shutdown.load(Ordering::Relaxed) {
            break;
        }
        match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(msg) => {
                if stream.write_all(msg.as_bytes()).is_err() {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        if last_hb.elapsed() >= Duration::from_secs(1) {
            let hb = {
                let e = shared.engine.lock().unwrap();
                format!("event: heartbeat\ndata: {}\n\n", json::dumps(&e.metrics_json()))
            };
            if stream.write_all(hb.as_bytes()).is_err() {
                break;
            }
            last_hb = Instant::now();
        }
        // 클라이언트 종료 감지
        let mut b = [0u8; 64];
        match stream.read(&mut b) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(_) => break,
        }
    }
}

fn broadcast(shared: &Shared, lines: &[String]) {
    let mut subs = shared.subs.lock().unwrap();
    subs.retain(|tx| {
        let mut alive = true;
        for l in lines {
            match tx.try_send(l.clone()) {
                Ok(()) => {}
                Err(mpsc::TrySendError::Full(_)) => {}
                Err(mpsc::TrySendError::Disconnected(_)) => {
                    alive = false;
                    break;
                }
            }
        }
        alive
    });
}

struct CollectSink {
    priority: Vec<String>,
    low: Vec<String>,
}

impl AlertSink for CollectSink {
    fn emit(&mut self, line: &str, priority: bool) {
        if priority {
            self.priority.push(line.to_string());
        } else {
            self.low.push(line.to_string());
        }
    }
}

fn handle_conn(mut stream: TcpStream, shared: Arc<Shared>, out: Arc<Mutex<Box<dyn AlertSink>>>, slot: Arc<ConnSlot>, client_ip: String) {
    let started = Instant::now();
    let _ = stream.set_read_timeout(Some(IDLE_READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let req = match read_http_request(&mut stream, started, &slot.reading) {
        Ok(r) => r,
        Err((code, msg)) => {
            respond(&mut stream, code, "application/json", &format!("{{\"error\": \"{}\"}}", msg));
            return;
        }
    };
    // 요청 수신 완료: 상한 초과 시 축출 대상에서 제외(SSE 장기 연결 보호).
    slot.reading.store(false, Ordering::SeqCst);
    let path = req.path.split('?').next().unwrap_or("").to_string();
    if !shared.limiter.lock().map(|mut l| l.allow(&client_ip, Instant::now())).unwrap_or(false) {
        respond_with_headers(&mut stream, 429, "application/json", "{\"error\": \"rate limit exceeded\"}", "Retry-After: 1\r\n");
        return;
    }
    match (req.method.as_str(), path.as_str()) {
        ("GET", "/health") => {
            let body = json::dumps(&json::obj(vec![
                ("status", Json::Str("ok".into())),
                ("engine", Json::Str("artex-log-matcher/stream".into())),
                ("version", Json::Str(VERSION.into())),
                ("hitl", Json::Bool(true)),
            ]));
            respond(&mut stream, 200, "application/json", &body);
        }
        ("GET", "/metrics") => {
            let body = {
                let e = shared.engine.lock().unwrap();
                json::dumps(&e.metrics_json())
            };
            respond(&mut stream, 200, "application/json", &body);
        }
        ("GET", "/events") => handle_sse(stream, shared),
        ("POST", "/ingest") => {
            let now = now_epoch();
            if let Err((code, why)) = check_auth(&req, &shared.auth, now, &shared.replay) {
                let label = if code == 409 { "replay rejected" } else { "unauthorized" };
                respond(&mut stream, code, "application/json", &format!("{{\"error\": \"{}\", \"reason\": \"{}\"}}", label, why));
                return;
            }
            let (lines, oversized, max_line) = {
                let e = shared.engine.lock().unwrap();
                let ml = e.cfg.max_line_bytes;
                let (l, o) = split_body(&req.body, ml);
                (l, o, ml)
            };
            let _ = max_line;
            // 즉시 202 응답 후 처리(비동기 큐 대신 응답 우선)
            let body = json::dumps(&json::obj(vec![("accepted", Json::Int(lines.len() as i128)), ("rejected_oversized", Json::Int(oversized as i128))]));
            respond(&mut stream, 202, "application/json", &body);
            let mut collected = CollectSink { priority: Vec::new(), low: Vec::new() };
            {
                let mut e = shared.engine.lock().unwrap();
                for _ in 0..oversized {
                    e.stats.oversized += 1;
                    e.stats.parse_errors += 1;
                    e.record_gap("oversized_line", now, vec![]);
                }
                for l in &lines {
                    e.ingest_line(l, now, &mut collected);
                }
            }
            let mut o = out.lock().unwrap();
            for l in &collected.priority {
                o.emit(l, true);
            }
            for l in &collected.low {
                o.emit(l, false);
            }
            o.flush_low();
            drop(o);
            let mut sse: Vec<String> = Vec::new();
            for l in collected.priority.iter().chain(collected.low.iter()) {
                sse.push(format!("event: alert\ndata: {}\n\n", l));
            }
            if !sse.is_empty() {
                broadcast(&shared, &sse);
            }
        }
        ("GET", "/ingest") | ("POST", "/health") | ("POST", "/metrics") | ("POST", "/events") => {
            respond(&mut stream, 405, "application/json", "{\"error\": \"method not allowed\"}");
        }
        _ => respond(&mut stream, 404, "application/json", "{\"error\": \"not found\"}"),
    }
}

/// 루프백 전용 HTTP 수신 서버. `shutdown` 이 true 가 되면 종료한다.
pub fn run_listen(addr: &str, engine: StreamEngine, auth: HttpAuth, out: Box<dyn AlertSink>, shutdown: Arc<AtomicBool>) -> Result<(), String> {
    let host = addr.rsplit_once(':').map(|(h, _)| h.trim_matches(|c| c == '[' || c == ']')).unwrap_or(addr);
    if !(host == "127.0.0.1" || host == "localhost" || host == "::1") {
        return Err(format!(
            "--listen 은 루프백 주소(127.0.0.1/localhost/::1)만 허용합니다: {} — Zero-Dep Rust 리스너는 평문 HTTP 전용이며 TLS/mTLS 종단은 Python 'artex_shield serve --tls-cert/--mtls-ca' 또는 앞단 리버스 프록시에서 수행하고 Rust 리스너는 루프백 뒤에 두십시오(fail-closed).",
            addr
        ));
    }
    let listener = TcpListener::bind(addr).map_err(|e| format!("바인드 실패 {}: {}", addr, e))?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let local = listener.local_addr().map_err(|e| e.to_string())?;
    let eval_interval = engine.cfg.eval_interval_ms;
    let shared = Arc::new(Shared {
        engine: Mutex::new(engine),
        subs: Mutex::new(Vec::new()),
        auth,
        shutdown: AtomicBool::new(false),
        replay: Mutex::new(ReplayNonceCache::new()),
        limiter: Mutex::new(PerIpRateLimiter::new()),
        conns: ConnRegistry { slots: Mutex::new(Vec::new()), next_id: AtomicU64::new(1), active: AtomicUsize::new(0) },
    });
    let out = Arc::new(Mutex::new(out));
    eprintln!(
        "artex-log-matcher stream: listening on http://{}  (POST /ingest · GET /health · GET /metrics · GET /events) [평문·루프백 전용: TLS/mTLS 는 Python serve 또는 앞단 리버스 프록시에서 종단]",
        local
    );
    eprintln!("{}", HITL_NOTICE);

    // 주기 평가 스레드: 입력이 멈춰도 마지막 배치를 평가
    {
        let shared = Arc::clone(&shared);
        let out = Arc::clone(&out);
        let shutdown = Arc::clone(&shutdown);
        std::thread::spawn(move || {
            let mut idle_ticks = 0u32;
            while !shutdown.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(eval_interval.max(50)));
                let mut collected = CollectSink { priority: Vec::new(), low: Vec::new() };
                {
                    let mut e = shared.engine.lock().unwrap();
                    if e.since_eval > 0 {
                        e.evaluate(now_epoch(), &mut collected);
                        idle_ticks = 0;
                    } else {
                        idle_ticks += 1;
                        if idle_ticks == 1 {
                            e.evaluate(now_epoch(), &mut collected);
                        }
                    }
                }
                if !collected.priority.is_empty() || !collected.low.is_empty() {
                    let mut o = out.lock().unwrap();
                    for l in &collected.priority {
                        o.emit(l, true);
                    }
                    for l in &collected.low {
                        o.emit(l, false);
                    }
                    o.flush_low();
                    drop(o);
                    let sse: Vec<String> = collected.priority.iter().chain(collected.low.iter()).map(|l| format!("event: alert\ndata: {}\n\n", l)).collect();
                    broadcast(&shared, &sse);
                }
            }
        });
    }

    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut stream, peer)) => {
                let _ = stream.set_nonblocking(false);
                let client_ip = peer.ip().to_string();
                if shared.conns.active.load(Ordering::SeqCst) >= MAX_CONCURRENT_CONNS {
                    // 상한 도달: 가장 오래된 '요청 수신 중' 연결을 종료해 슬롯을 확보한다.
                    let victim = shared.conns.slots.lock().ok().and_then(|slots| {
                        slots.iter().find(|s| s.reading.load(Ordering::SeqCst)).cloned()
                    });
                    match victim {
                        Some(v) => {
                            v.reading.store(false, Ordering::SeqCst);
                            let _ = v.stream.shutdown(Shutdown::Both);
                            let t0 = Instant::now();
                            while shared.conns.active.load(Ordering::SeqCst) >= MAX_CONCURRENT_CONNS
                                && t0.elapsed() < Duration::from_millis(500)
                            {
                                std::thread::sleep(Duration::from_millis(2));
                            }
                        }
                        None => {}
                    }
                    if shared.conns.active.load(Ordering::SeqCst) >= MAX_CONCURRENT_CONNS {
                        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                        respond(&mut stream, 503, "application/json", "{\"error\": \"too many connections\"}");
                        let _ = stream.shutdown(Shutdown::Both);
                        continue;
                    }
                }
                let slot = match stream.try_clone() {
                    Ok(c) => Arc::new(ConnSlot { id: shared.conns.next_id.fetch_add(1, Ordering::SeqCst), stream: c, reading: AtomicBool::new(true) }),
                    Err(_) => continue,
                };
                shared.conns.active.fetch_add(1, Ordering::SeqCst);
                if let Ok(mut slots) = shared.conns.slots.lock() {
                    slots.push(Arc::clone(&slot));
                }
                let shared2 = Arc::clone(&shared);
                let out = Arc::clone(&out);
                std::thread::spawn(move || {
                    handle_conn(stream, Arc::clone(&shared2), out, Arc::clone(&slot), client_ip);
                    if let Ok(mut slots) = shared2.conns.slots.lock() {
                        slots.retain(|s| s.id != slot.id);
                    }
                    shared2.conns.active.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(20)),
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
    shared.shutdown.store(true, Ordering::Relaxed);
    let mut e = shared.engine.lock().unwrap();
    let mut o = out.lock().unwrap();
    let mut c = CollectSink { priority: Vec::new(), low: Vec::new() };
    e.evaluate(now_epoch(), &mut c);
    for l in &c.priority {
        o.emit(l, true);
    }
    for l in &c.low {
        o.emit(l, false);
    }
    o.flush_low();
    if let Err(err) = e.save_state() {
        eprintln!("[경고][state-store] 상태 파일 저장 실패: {}", err);
    }
    Ok(())
}

// ───────────────────────────── CLI ─────────────────────────────

pub const STREAM_USAGE: &str = "  artex-log-matcher stream --rules <dir> (--stdin | --listen 127.0.0.1:PORT)\n      note: --listen 은 평문 HTTP·루프백(127.0.0.1/localhost/::1) 전용(비루프백은 fail-closed 종료). TLS/mTLS 종단은 Python 'artex_shield serve' 또는 앞단 리버스 프록시에서 수행. HMAC 헤더: X-Timestamp/X-Signature-256(하위 호환 X-Artex-*), 선택 X-Nonce, 리플레이 409, Per-IP 레이트 리밋 429, 동시 연결 상한 64. [--thresholds <yaml>] [--out <jsonl>]\n      [--token <bearer>] [--hmac-secret <secret>] [--trusted-input] [--max-keys <N>] [--max-line-bytes <N>]\n      [--max-future-skew-secs <N>] [--short-window-secs <N>] [--long-window-secs <N>]\n      [--critical-cooldown-secs <N>] [--high-cooldown-secs <N>] [--eval-every <N>]\n      [--snapshot-dir <dir>] [--leakledger-dir <dir>] [--state-file <path>] [--max-state-bytes <N>]\n      [--persist-anon-salt] [--anon-salt-env <VAR>] [--summary]\n      note: --state-file 단독 사용 시 재시작마다 임시 솔트가 바뀌어 동일 출발지 누적 복원이 이어지지 않습니다. 재시작 연속성이 필요하면 --anon-salt-env(권장) 또는 --persist-anon-salt(분리 .salt 0600·3일 순환)를 함께 지정하세요.\n";

pub fn run_stream_cli(rest: &[String]) -> Result<(), String> {
    let mut cfg = StreamConfig::default();
    let mut stdin_mode = false;
    let mut listen: Option<String> = None;
    let mut auth = HttpAuth::default();
    let mut summary = false;
    let mut rules: Option<PathBuf> = None;
    let mut i = 0;
    while i < rest.len() {
        let key = rest[i].as_str();
        let val = || -> Result<String, String> { rest.get(i + 1).cloned().ok_or_else(|| format!("{} 값이 필요합니다.", key)) };
        let num = |s: String| -> Result<i64, String> { s.parse::<i64>().map_err(|_| format!("{} 는 정수여야 합니다.", key)) };
        match key {
            "--stdin" => {
                stdin_mode = true;
                i += 1;
                continue;
            }
            "--trusted-input" => {
                cfg.untrusted_input = false;
                i += 1;
                continue;
            }
            "--untrusted-input" => {
                cfg.untrusted_input = true;
                i += 1;
                continue;
            }
            "--summary" => {
                summary = true;
                i += 1;
                continue;
            }
            "--persist-anon-salt" => {
                cfg.persist_anon_salt = true;
                i += 1;
                continue;
            }
            "--help" | "-h" => {
                print!("{}\n{}\n", STREAM_USAGE, HITL_NOTICE);
                return Ok(());
            }
            "--listen" => listen = Some(val()?),
            "--token" => auth.token = Some(val()?),
            "--hmac-secret" => auth.hmac_secret = Some(val()?),
            "--rules" => rules = Some(PathBuf::from(val()?)),
            "--thresholds" => cfg.thresholds = Some(PathBuf::from(val()?)),
            "--out" => cfg.out_path = Some(PathBuf::from(val()?)),
            "--snapshot-dir" => cfg.snapshot_dir = Some(PathBuf::from(val()?)),
            "--leakledger-dir" => cfg.leakledger_dir = Some(PathBuf::from(val()?)),
            "--max-keys" => cfg.max_keys = num(val()?)?.max(1) as usize,
            "--max-line-bytes" => cfg.max_line_bytes = num(val()?)?.max(1) as usize,
            "--max-future-skew-secs" => cfg.max_future_skew_secs = num(val()?)?,
            "--short-window-secs" => cfg.short_window_secs = num(val()?)?,
            "--long-window-secs" | "--long-window-sec" => cfg.long_window_secs = num(val()?)?,
            "--state-file" => cfg.state_file = Some(PathBuf::from(val()?)),
            "--max-state-bytes" => cfg.max_state_bytes = num(val()?)?.max(256) as usize,
            "--anon-salt-env" => cfg.anon_salt_env = Some(val()?),
            "--critical-cooldown-secs" => cfg.critical_cooldown_secs = num(val()?)?,
            "--high-cooldown-secs" => cfg.high_cooldown_secs = num(val()?)?,
            "--eval-every" => cfg.eval_every = num(val()?)?.max(1) as usize,
            other => return Err(format!("알 수 없는 옵션: {}\n{}", other, STREAM_USAGE)),
        }
        i += 2;
    }
    cfg.rules_dir = rules.ok_or_else(|| format!("--rules 는 필수입니다.\n{}", STREAM_USAGE))?;
    if stdin_mode && listen.is_some() {
        return Err("--stdin 과 --listen 은 동시에 지정할 수 없습니다.".into());
    }
    let out_path = cfg.out_path.clone();
    let mut engine = StreamEngine::new(cfg)?;
    if let Some(addr) = listen {
        let sink = LineSink::new(out_path.as_deref())?;
        let shutdown = Arc::new(AtomicBool::new(false));
        run_listen(&addr, engine, auth, Box::new(sink), shutdown)
    } else {
        let _ = stdin_mode; // 기본 모드는 stdin
        eprintln!("{}", HITL_NOTICE);
        let mut sink = LineSink::new(out_path.as_deref())?;
        run_stdin(&mut engine, &mut sink)?;
        for warn in engine.schema_warnings() {
            eprintln!("[경고][schema] {}", warn);
        }
        if summary {
            eprintln!("{}", json::dumps(&engine.summary_json()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpStream;

    #[derive(Default)]
    struct MemSink {
        priority: Vec<String>,
        low: Vec<String>,
        order: Vec<String>,
    }
    impl AlertSink for MemSink {
        fn emit(&mut self, line: &str, priority: bool) {
            self.order.push(line.to_string());
            if priority {
                self.priority.push(line.to_string());
            } else {
                self.low.push(line.to_string());
            }
        }
    }

    fn rules_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../artex-shield/rules/sigma")
    }

    fn engine_with(f: impl FnOnce(&mut StreamConfig)) -> StreamEngine {
        let mut cfg = StreamConfig::default();
        cfg.rules_dir = rules_dir();
        cfg.eval_every = 1;
        f(&mut cfg);
        StreamEngine::new(cfg).unwrap()
    }

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("artex-stream-test-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn deception(ts: &str, ip: &str) -> String {
        format!(r#"{{"timestamp": "{}", "event_type": "deception_hit", "host": "deception-01", "src_ip": "{}", "path": "/.env"}}"#, ts, ip)
    }

    fn rule_ids(lines: &[String]) -> Vec<String> {
        lines
            .iter()
            .filter_map(|l| json::parse(l).ok())
            .filter_map(|v| v.get("rule_id").map(|x| x.py_str()))
            .collect()
    }

    #[test]
    fn defaults_match_spec() {
        let c = StreamConfig::default();
        assert_eq!(c.max_keys, 100_000);
        assert_eq!(c.short_window_secs, 900);
        assert_eq!(c.long_window_secs, 72_000);
        assert_eq!(c.max_state_bytes, state_store::DEFAULT_MAX_STATE_BYTES);
        assert!(!c.persist_anon_salt);
        assert_eq!(c.max_line_bytes, 65_536);
        assert!(c.untrusted_input);
        assert_eq!(c.max_future_skew_secs, 300);
        assert_eq!(c.critical_cooldown_secs, 300);
        assert_eq!(c.high_cooldown_secs, 900);
        assert_eq!(parse_iso_epoch("1970-01-02T00:00:00Z"), Some(86_400));
        assert_eq!(format_utc(86_400), "1970-01-02T00:00:00Z");
        assert_eq!(parse_iso_epoch("2026-12-25T00:19:26+09:00"), parse_iso_epoch("2026-12-24T15:19:26Z"));
    }

    #[test]
    fn bounded_state_evicts_lru_and_counts() {
        let mut b: BoundedState<u32> = BoundedState::new(2);
        assert!(!b.insert("a".into(), 1));
        assert!(!b.insert("b".into(), 2));
        b.touch("a"); // b 가 가장 오래됨
        assert!(b.insert("c".into(), 3));
        assert_eq!(b.eviction_count, 1);
        assert!(!b.contains("b"));
        assert!(b.contains("a") && b.contains("c"));
        assert_eq!(b.len(), 2);
    }

    #[test]
    fn cardinality_cap_emits_meta_alert_not_silent() {
        let now = now_epoch();
        let mut e = engine_with(|c| c.max_keys = 3);
        let mut s = MemSink::default();
        for i in 0..10 {
            let line = format!(r#"{{"timestamp": "{}", "event_type": "web_access", "host": "h", "src_ip": "10.1.0.{}", "status_code": "200"}}"#, format_utc(now - 10), i);
            e.ingest_line(line.as_bytes(), now, &mut s);
        }
        assert!(e.eviction_count() >= 7, "evicted={}", e.eviction_count());
        let metas: Vec<&String> = s.priority.iter().filter(|l| l.contains("META-CARDINALITY-CAP")).collect();
        assert_eq!(metas.len(), 1, "쿨다운당 1회: {:?}", s.priority);
        assert!(metas[0].contains(r#""level": "high""#));
        assert!(e.keys.len() <= 3);
    }

    #[test]
    fn future_timestamp_does_not_advance_watermark_and_records_gap() {
        let now = now_epoch();
        let mut e = engine_with(|_| {});
        let mut s = MemSink::default();
        let base = format!(r#"{{"timestamp": "{}", "event_type": "web_access", "host": "h", "src_ip": "10.0.0.1", "status_code": "200"}}"#, format_utc(now - 60));
        e.ingest_line(base.as_bytes(), now, &mut s);
        let wm = e.watermark;
        assert_eq!(wm, Some(now - 60));
        let future = format!(r#"{{"timestamp": "{}", "event_type": "web_access", "host": "h", "src_ip": "10.0.0.2", "status_code": "200"}}"#, format_utc(now + 86_400));
        e.ingest_line(future.as_bytes(), now, &mut s);
        assert_eq!(e.watermark, wm, "미래 타임스탬프가 워터마크를 전진시키면 안 됨");
        assert_eq!(e.stats.skewed, 1);
        assert!(e.ring.entries.iter().any(|r| r.raw.contains("clock_skew")));
        // 스큐 이후 실제 공격 이벤트가 윈도우에 남아 탐지 가능
        e.ingest_line(deception(&format_utc(now - 30), "10.0.0.3").as_bytes(), now, &mut s);
        e.evaluate(now, &mut s);
        assert!(rule_ids(&s.priority).iter().any(|r| r == "R16"), "{:?}", s.order);
    }

    #[test]
    fn oversized_line_rejected_and_counted() {
        let now = now_epoch();
        let mut e = engine_with(|c| c.max_line_bytes = 65_536);
        let mut s = MemSink::default();
        let big = format!(r#"{{"event_type": "web_access", "pad": "{}"}}"#, "a".repeat(70_000));
        e.ingest_line(big.as_bytes(), now, &mut s);
        assert_eq!(e.stats.oversized, 1);
        assert_eq!(e.stats.parse_errors, 1);
        assert_eq!(e.stats.processed, 0);
        // 스트림 리더도 상한 초과 라인을 버리고 다음 라인을 읽는다
        let data = format!("{}\n{{\"a\": 1}}\n", "x".repeat(100));
        let mut r = BufReader::new(data.as_bytes());
        let mut buf = Vec::new();
        let (got, over) = read_limited_line(&mut r, 50, &mut buf).unwrap();
        assert!(got && over);
        let (got2, over2) = read_limited_line(&mut r, 50, &mut buf).unwrap();
        assert!(got2 && !over2);
        assert_eq!(buf, br#"{"a": 1}"#);
    }

    #[test]
    fn parse_error_injects_log_gap() {
        let now = now_epoch();
        let mut e = engine_with(|_| {});
        let mut s = MemSink::default();
        e.ingest_line(b"{broken", now, &mut s);
        assert_eq!(e.stats.parse_errors, 1);
        assert!(e.ring.entries.iter().any(|r| r.raw.contains("parse_error")));
    }

    #[test]
    fn untrusted_input_ignores_approved_spoof() {
        let now = now_epoch();
        let line = format!(r#"{{"timestamp": "{}", "event_type": "cloud_remote_command", "host": "h1", "src_ip": "198.51.100.9", "approved": "true"}}"#, format_utc(now - 5));
        let mut e = engine_with(|_| {});
        let mut s = MemSink::default();
        e.ingest_line(line.as_bytes(), now, &mut s);
        e.evaluate(now, &mut s);
        let all: Vec<String> = s.order.clone();
        assert!(rule_ids(&all).iter().any(|r| r == "R22"), "{:?}", all);
    }

    #[test]
    fn cooldown_suppresses_repeats_and_priority_first() {
        let now = now_epoch();
        let mut e = engine_with(|c| c.eval_every = 1000);
        let mut s = MemSink::default();
        // 저위험 스캐너 UA(R06) + 404 버스트(R03) + 디셉션(R16 high) + 상관(CORR-R16 critical)
        let ip = "198.51.100.77";
        let t = |k: i64| format_utc(now - 100 + k);
        e.ingest_line(format!(r#"{{"timestamp": "{}", "event_type": "web_access", "host": "web-01", "src_ip": "{}", "status_code": "200", "user_agent": "norma/0.4"}}"#, t(0), ip).as_bytes(), now, &mut s);
        for k in 1..=7 {
            e.ingest_line(format!(r#"{{"timestamp": "{}", "event_type": "web_access", "host": "web-01", "src_ip": "{}", "status_code": "404", "user_agent": "x"}}"#, t(k), ip).as_bytes(), now, &mut s);
        }
        e.ingest_line(deception(&t(8), ip).as_bytes(), now, &mut s);
        e.evaluate(now, &mut s);
        let ids = rule_ids(&s.order);
        assert!(ids.iter().any(|r| r == "CORR-R16"), "{:?}", ids);
        // 우선 경보가 저위험보다 먼저 출력
        let first_low = s.order.iter().position(|l| l.contains(r#""level": "low""#) || l.contains(r#""level": "medium""#));
        let last_pri = s.order.iter().rposition(|l| l.contains(r#""level": "high""#) || l.contains(r#""level": "critical""#));
        if let (Some(fl), Some(lp)) = (first_low, last_pri) {
            assert!(lp < fl, "HIGH/CRITICAL 이 먼저 출력되어야 함: {:?}", ids);
        }
        let before = s.order.len();
        let suppressed_before = e.stats.suppressed;
        // 같은 이벤트 반복 → 쿨다운 내 중복 억제
        e.ingest_line(deception(&t(9), ip).as_bytes(), now, &mut s);
        e.evaluate(now, &mut s);
        assert_eq!(s.order.len(), before, "쿨다운 내 재방출 금지: {:?}", rule_ids(&s.order[before..]));
        assert!(e.stats.suppressed > suppressed_before);
    }

    #[test]
    fn sanitize_strips_controls_ansi_and_escapes_html() {
        let dirty = "a\nb\rc\u{1b}[31mRED\u{1b}[0m <script>alert(1)</script> & <!channel>\u{7}";
        let clean = sanitize_text(dirty, 256);
        assert!(!clean.contains('\n') && !clean.contains('\r') && !clean.contains('\u{1b}'));
        assert!(!clean.contains("[31m"));
        assert!(!clean.contains('<') && !clean.contains('>'));
        assert!(clean.contains("&lt;script&gt;"));
        assert!(clean.contains("&amp;"));
        let long = "<".repeat(1000);
        let cut = sanitize_text(&long, 256);
        assert!(cut.len() <= 256);
        assert!(cut.ends_with("&lt;"));
        let uni = sanitize_text(&"한".repeat(300), 256);
        assert!(uni.len() <= 256);
    }

    #[test]
    fn alert_output_is_sanitized() {
        let now = now_epoch();
        let mut e = engine_with(|_| {});
        let mut s = MemSink::default();
        let line = format!(
            r#"{{"timestamp": "{}", "event_type": "deception_hit", "host": "deception-01", "src_ip": "10.0.0.5", "path": "/.env\nFAKE <!channel> \u001b[31m"}}"#,
            format_utc(now - 5)
        );
        e.ingest_line(line.as_bytes(), now, &mut s);
        e.evaluate(now, &mut s);
        let r16 = s.priority.iter().find(|l| l.contains("\"R16\"")).expect("R16");
        assert!(json::parse(r16).is_ok(), "경보 라인은 유효한 JSON 한 줄");
        assert!(!r16.contains("<!channel>"));
        assert!(r16.contains("&lt;!channel&gt;"));
        assert!(!r16.contains("\\u001b"));
    }

    #[test]
    fn dfir_snapshot_chain_detects_single_byte_tamper() {
        let now = now_epoch();
        let dir = tmpdir("snap");
        let ll = tmpdir("ll");
        let mut e = engine_with(|c| {
            c.snapshot_dir = Some(dir.clone());
            c.leakledger_dir = Some(ll.clone());
        });
        let mut s = MemSink::default();
        e.ingest_line(format!(r#"{{"timestamp": "{}", "event_type": "web_access", "host": "web-01", "src_ip": "203.0.113.9", "status_code": "200"}}"#, format_utc(now - 20)).as_bytes(), now, &mut s);
        e.ingest_line(deception(&format_utc(now - 10), "203.0.113.9").as_bytes(), now, &mut s);
        e.evaluate(now, &mut s);
        e.ingest_line(deception(&format_utc(now - 9), "203.0.113.10").as_bytes(), now, &mut s);
        e.evaluate(now, &mut s);
        let mut bundles: Vec<PathBuf> = fs::read_dir(&dir).unwrap().map(|x| x.unwrap().path()).collect();
        bundles.sort();
        assert!(bundles.len() >= 2, "{:?}", bundles);
        for b in &bundles {
            verify_bundle(b).unwrap_or_else(|e| panic!("{}: {}", b.display(), e));
            for f in ["raw_window.jsonl", "alert.json", "chain.jsonl", "manifest.sha256", "chain_of_custody.json"] {
                assert!(b.join(f).exists(), "{} missing", f);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    assert_eq!(fs::metadata(b.join(f)).unwrap().permissions().mode() & 0o777, 0o600, "{}", f);
                }
            }
        }
        // 번들 간 연결: 두 번째 번들의 prev_bundle_hash == 첫 번째 번들 root
        let roots: Vec<String> = bundles.iter().map(|b| verify_bundle(b).unwrap()).collect();
        let m1 = fs::read_to_string(bundles[1].join("manifest.sha256")).unwrap();
        assert!(m1.contains(&format!("# prev_bundle_hash {}", roots[0])));
        // 1바이트 변조 탐지
        let raw_path = bundles[0].join("raw_window.jsonl");
        let mut bytes = fs::read(&raw_path).unwrap();
        bytes[5] ^= 0x01;
        fs::write(&raw_path, &bytes).unwrap();
        assert!(verify_bundle(&bundles[0]).is_err(), "1바이트 변조가 탐지되어야 함");
        // LeakLedger 초안
        let drafts: Vec<PathBuf> = fs::read_dir(&ll).unwrap().map(|x| x.unwrap().path()).collect();
        assert!(!drafts.is_empty());
        let text = fs::read_to_string(&drafts[0]).unwrap();
        let doc = json::parse(&text).unwrap();
        assert_eq!(doc.get("schema_version").unwrap().py_str(), "artex.stream_to_leakledger.v1");
        assert_eq!(doc.get("target_track").unwrap().py_str(), "ops_incident_draft");
        assert!(text.contains("203.0.113.0/24"));
        assert!(!text.contains("203.0.113.9\""));
        for forbidden in ["regulatory_fine", "reporting_required", "damage_amount", "fine_estimate"] {
            assert!(!text.contains(forbidden), "{}", forbidden);
        }
    }

    #[test]
    fn log_gap_downgrades_leakledger_evidence_level() {
        let now = now_epoch();
        let ll = tmpdir("llgap");
        let mut e = engine_with(|c| c.leakledger_dir = Some(ll.clone()));
        let mut s = MemSink::default();
        e.ingest_line(b"{broken", now, &mut s);
        e.ingest_line(deception(&format_utc(now - 10), "203.0.113.9").as_bytes(), now, &mut s);
        e.evaluate(now, &mut s);
        let drafts: Vec<PathBuf> = fs::read_dir(&ll).unwrap().map(|x| x.unwrap().path()).collect();
        let text = fs::read_to_string(&drafts[0]).unwrap();
        assert!(text.contains("\"evidence_level\": \"추정\""), "{}", text);
        assert!(text.contains("\"has_log_gap\": true"));
    }

    // ───────── HTTP ─────────

    fn http(addr: &str, req: &str) -> String {
        let mut st = TcpStream::connect(addr).unwrap();
        st.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        st.write_all(req.as_bytes()).unwrap();
        let mut out = String::new();
        let _ = st.read_to_string(&mut out);
        out
    }

    fn post(path: &str, body: &str, extra: &str) -> String {
        format!("POST {} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{}\r\n{}", path, body.len(), extra, body)
    }

    #[test]
    fn http_ingest_auth_health_metrics_sse() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let addr = format!("127.0.0.1:{}", port);
        let engine = engine_with(|_| {});
        let auth = HttpAuth { token: Some("t0k3n".into()), hmac_secret: Some("s3cret".into()) };
        let shutdown = Arc::new(AtomicBool::new(false));
        let sd = Arc::clone(&shutdown);
        let a2 = addr.clone();
        let sink = LineSink::new(Some(&tmpdir("http").join("out.jsonl"))).unwrap();
        let h = std::thread::spawn(move || run_listen(&a2, engine, auth, Box::new(sink), sd).unwrap());
        for _ in 0..100 {
            if TcpStream::connect(&addr).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let health = http(&addr, "GET /health HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(health.starts_with("HTTP/1.1 200"), "{}", health);
        assert!(health.contains("\"status\": \"ok\""));

        let body = deception(&format_utc(now_epoch() - 5), "10.0.0.8");
        // 토큰 없음 → 401
        let r = http(&addr, &post("/ingest", &body, ""));
        assert!(r.starts_with("HTTP/1.1 401"), "{}", r);
        // 토큰만 있고 HMAC 없음 → 401
        let r = http(&addr, &post("/ingest", &body, "Authorization: Bearer t0k3n\r\n"));
        assert!(r.starts_with("HTTP/1.1 401"), "{}", r);
        // 정상 서명 → 202
        let ts = now_epoch().to_string();
        let sig = hmac_sha256_hex(b"s3cret", format!("{}.{}", ts, body).as_bytes());
        let hdr = format!("Authorization: Bearer t0k3n\r\nX-Timestamp: {}\r\nX-Signature-256: sha256={}\r\n", ts, sig);
        let r = http(&addr, &post("/ingest", &body, &hdr));
        assert!(r.starts_with("HTTP/1.1 202"), "{}", r);
        // 잘못된 서명 → 401
        let bad = format!("Authorization: Bearer t0k3n\r\nX-Timestamp: {}\r\nX-Signature-256: sha256={}\r\n", ts, "0".repeat(64));
        let r = http(&addr, &post("/ingest", &body, &bad));
        assert!(r.starts_with("HTTP/1.1 401"), "{}", r);
        // 오래된 타임스탬프(리플레이) → 401
        let old = (now_epoch() - 3600).to_string();
        let sig_old = hmac_sha256_hex(b"s3cret", format!("{}.{}", old, body).as_bytes());
        let hdr_old = format!("Authorization: Bearer t0k3n\r\nX-Timestamp: {}\r\nX-Signature-256: sha256={}\r\n", old, sig_old);
        let r = http(&addr, &post("/ingest", &body, &hdr_old));
        assert!(r.starts_with("HTTP/1.1 401"), "{}", r);
        // NDJSON 배치 및 배열
        let nd = format!("{}\n{}\n", body, body);
        let sig_nd = hmac_sha256_hex(b"s3cret", format!("{}.{}", ts, nd).as_bytes());
        let hdr_nd = format!("Authorization: Bearer t0k3n\r\nX-Timestamp: {}\r\nX-Signature-256: sha256={}\r\n", ts, sig_nd);
        let r = http(&addr, &post("/ingest", &nd, &hdr_nd));
        assert!(r.starts_with("HTTP/1.1 202") && r.contains("\"accepted\": 2"), "{}", r);
        let arr = format!("[{}, {}]", body, body);
        let sig_arr = hmac_sha256_hex(b"s3cret", format!("{}.{}", ts, arr).as_bytes());
        let hdr_arr = format!("Authorization: Bearer t0k3n\r\nX-Timestamp: {}\r\nX-Signature-256: sha256={}\r\n", ts, sig_arr);
        let r = http(&addr, &post("/ingest", &arr, &hdr_arr));
        assert!(r.starts_with("HTTP/1.1 202") && r.contains("\"accepted\": 2"), "{}", r);

        let m = http(&addr, "GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(m.starts_with("HTTP/1.1 200"), "{}", m);
        for k in ["\"eps\"", "\"processed\": 5", "\"dropped\"", "\"evicted\"", "\"parse_errors\"", "\"alerts_by_level\""] {
            assert!(m.contains(k), "{} not in {}", k, m);
        }
        // SSE
        let mut sse = TcpStream::connect(&addr).unwrap();
        sse.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        sse.write_all(b"GET /events HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            match sse.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    let t = String::from_utf8_lossy(&buf);
                    if t.contains("event: heartbeat") && t.contains("event: alert") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let t = String::from_utf8_lossy(&buf).to_string();
        assert!(t.contains("text/event-stream"), "{}", t);
        assert!(t.contains("event: heartbeat"), "{}", t);
        assert!(t.contains("event: alert") && t.contains("R16"), "{}", t);
        drop(sse);
        let nf = http(&addr, "GET /nope HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(nf.starts_with("HTTP/1.1 404"));
        shutdown.store(true, Ordering::Relaxed);
        h.join().unwrap();
    }

    #[test]
    fn listen_rejects_non_loopback() {
        let engine = engine_with(|_| {});
        let sink = LineSink::new(Some(&tmpdir("lb").join("o.jsonl"))).unwrap();
        let r = run_listen("0.0.0.0:0", engine, HttpAuth::default(), Box::new(sink), Arc::new(AtomicBool::new(true)));
        assert!(r.is_err());
    }

    #[test]
    fn bounded_state_o1_high_cardinality_120k() {
        let mut st: BoundedState<()> = BoundedState::new(100_000);
        for i in 0..120_000u32 {
            st.insert(format!("h|10.{}.{}.{}", (i >> 16) & 255, (i >> 8) & 255, i & 255), ());
        }
        assert_eq!(st.len(), 100_000);
        assert_eq!(st.eviction_count, 20_000);
    }

    #[test]
    fn schema_warnings_detect_raw_falco_auditd_railway() {
        let mut eng = engine_with(|_| {});
        let mut sink = MemSink::default();
        let now = now_epoch();
        eng.ingest_line(br#"{"rule":"Read sensitive file","priority":"Critical","output_fields":{"proc.cmdline":"cat /etc/shadow"}}"#, now, &mut sink);
        eng.ingest_line(br#"type=SYSCALL msg=audit(1735084800.100:1): arch=c000003e syscall=59"#, now, &mut sink);
        eng.ingest_line(br#"{"timestamp":"2026-12-25T00:00:00Z","httpStatus":404,"path":"/admin","requestId":"req-1"}"#, now, &mut sink);
        eng.ingest_line(br#"{"timestamp":"2026-12-25T00:00:00Z","http_status":404,"path":"/admin","request_id":"req-2"}"#, now, &mut sink);
        let warns = eng.schema_warnings();
        assert_eq!(warns.len(), 3);
        assert!(warns.iter().any(|w| w.contains("--preset falco")));
        assert!(warns.iter().any(|w| w.contains("--preset auditd")));
        assert!(warns.iter().any(|w| w.contains("--preset railway")));
    }

    #[test]
    fn historical_burst_not_re_emitted_as_watermark_advances() {
        let mut eng = engine_with(|c| {
            c.eval_every = 1;
            c.high_cooldown_secs = 900;
            c.long_window_secs = 57_600;
        });
        let mut sink = MemSink::default();
        let now = parse_iso_epoch("2026-12-25T10:00:00Z").unwrap();
        // Burst 1: 6x 404 at 05:30:33Z
        for i in 0..6 {
            let line = format!(
                r#"{{"timestamp":"2026-12-22T05:30:33Z","event_type":"web_access","host":"app.local","src_ip":"198.51.100.7","path":"/p{}","status_code":"404"}}"#,
                i
            );
            eng.ingest_line(line.as_bytes(), now, &mut sink);
        }
        // Later benign 404s from another IP advancing watermark by 20m, 40m, 60m
        for mins in [20, 40, 60] {
            let line = format!(
                r#"{{"timestamp":"2026-12-22T05:{:02}:33Z","event_type":"web_access","host":"app.local","src_ip":"198.51.100.99","path":"/ok","status_code":"404"}}"#,
                30 + mins.min(29)
            );
            eng.ingest_line(line.as_bytes(), now, &mut sink);
        }
        // Burst 2: 7x 404 at 06:44:03Z (>1h later)
        for i in 0..7 {
            let line = format!(
                r#"{{"timestamp":"2026-12-22T06:44:03Z","event_type":"web_access","host":"app.local","src_ip":"198.51.100.7","path":"/q{}","status_code":"404"}}"#,
                i
            );
            eng.ingest_line(line.as_bytes(), now, &mut sink);
        }
        eng.evaluate(now, &mut sink);
        sink.flush_low();
        let r03: Vec<_> = rule_ids(&sink.order).into_iter().filter(|r| r == "R03").collect();
        assert_eq!(r03.len(), 2, "05:30 버스트 1건 + 06:44 버스트 1건만 방출되어야 함 (중복 0건)");
    }

    #[test]
    fn phase3_rt_p3_01_slow_20h_r02_detects_without_control_fp() {
        let mut eng = engine_with(|c| {
            c.long_window_secs = 72_000;
            c.eval_every = 1;
        });
        let mut sink = MemSink::default();
        let now = parse_iso_epoch("2026-12-06T00:00:00Z").unwrap();
        // Attack: 10 events spaced 2h apart (span 18h <= 20h)
        for h in 0..10 {
            let line = format!(
                r#"{{"timestamp":"2026-12-01T{:02}:00:00Z","event_type":"auth_failed","host":"bastion-lab-01","src_ip":"203.0.113.20","user":"u{}"}}"#,
                h * 2, h
            );
            eng.ingest_line(line.as_bytes(), now, &mut sink);
        }
        // Control 1: 4 events (< 5)
        for h in [0, 6, 12, 18] {
            let line = format!(
                r#"{{"timestamp":"2026-12-01T{:02}:00:00Z","event_type":"auth_failed","host":"bastion-lab-01","src_ip":"192.0.2.20","user":"ops"}}"#,
                h
            );
            eng.ingest_line(line.as_bytes(), now, &mut sink);
        }
        // Control 2: 10 events spaced 6h apart (max 4 in any 20h window)
        for idx in 0..10 {
            let day = 3 + (idx * 6) / 24;
            let hr = (idx * 6) % 24;
            let line = format!(
                r#"{{"timestamp":"2026-12-{:02}T{:02}:00:00Z","event_type":"auth_failed","host":"bastion-lab-02","src_ip":"192.0.2.21","user":"ops2"}}"#,
                day, hr
            );
            eng.ingest_line(line.as_bytes(), now, &mut sink);
        }
        eng.evaluate(now, &mut sink);
        let all: Vec<Json> = sink.order.iter().filter_map(|l| json::parse(l).ok()).collect();
        let r02_srcs: Vec<String> = all
            .iter()
            .filter(|d| field(d, "rule_id", "") == "R02")
            .map(|d| field(d, "src_ip", ""))
            .collect();
        assert!(r02_srcs.contains(&"203.0.113.20".to_string()));
        assert!(!r02_srcs.contains(&"192.0.2.20".to_string()));
        assert!(!r02_srcs.contains(&"192.0.2.21".to_string()));
    }

    #[test]
    fn phase3_rt_p3_02_r12_3day_restart_and_no_plaintext_ip_in_state() {
        let dir = tmpdir("rt_p3_02");
        let state_path = dir.join("state.json");
        let now = parse_iso_epoch("2026-12-05T00:00:00Z").unwrap();
        let lines = [
            r#"{"timestamp":"2026-12-01T00:00:00Z","event_type":"cloud_api","host":"cloud-audit-lab","src_ip":"203.0.113.30","action_name":"CreateAccessKey","user":"a1"}"#,
            r#"{"timestamp":"2026-12-02T12:00:00Z","event_type":"cloud_api","host":"cloud-audit-lab","src_ip":"203.0.113.30","action_name":"CreateAccessKey","user":"a1"}"#,
            r#"{"timestamp":"2026-12-04T00:00:00Z","event_type":"cloud_api","host":"cloud-audit-lab","src_ip":"203.0.113.30","action_name":"CreateAccessKey","user":"a1"}"#,
        ];

        // Run 1 (event 1)
        {
            let mut eng = engine_with(|c| {
                c.state_file = Some(state_path.clone());
                c.persist_anon_salt = true;
            });
            let mut sink = MemSink::default();
            eng.ingest_line(lines[0].as_bytes(), now, &mut sink);
            eng.evaluate(now, &mut sink);
            eng.save_state().unwrap();
            assert!(!rule_ids(&sink.order).contains(&"R12".to_string()));
        }
        // State file must NOT contain plaintext IP
        let state_text = fs::read_to_string(&state_path).unwrap();
        assert!(!state_text.contains("203.0.113.30"), "plaintext IP leaked into state file!");

        // Run 2 (event 2)
        {
            let mut eng = engine_with(|c| {
                c.state_file = Some(state_path.clone());
                c.persist_anon_salt = true;
            });
            let mut sink = MemSink::default();
            eng.ingest_line(lines[1].as_bytes(), now, &mut sink);
            eng.evaluate(now, &mut sink);
            eng.save_state().unwrap();
            assert!(!rule_ids(&sink.order).contains(&"R12".to_string()));
        }

        // Run 3 (event 3 after restart -> R12 fires!)
        {
            let mut eng = engine_with(|c| {
                c.state_file = Some(state_path.clone());
                c.persist_anon_salt = true;
            });
            let mut sink = MemSink::default();
            eng.ingest_line(lines[2].as_bytes(), now, &mut sink);
            eng.evaluate(now, &mut sink);
            eng.save_state().unwrap();
            assert!(rule_ids(&sink.order).contains(&"R12".to_string()));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase3_rt_p3_04_corr_r16_restart_continuity_and_ephemeral_default() {
        let dir = tmpdir("rt_p3_04");
        let state_persist = dir.join("persist.json");
        let state_ephem = dir.join("ephem.json");
        let now = parse_iso_epoch("2026-12-02T00:00:00Z").unwrap();

        // 1) persist_anon_salt = true -> CORR-R16 critical fires across restart
        {
            let mut eng = engine_with(|c| {
                c.state_file = Some(state_persist.clone());
                c.persist_anon_salt = true;
            });
            let mut sink = MemSink::default();
            for m in 0..6 {
                let line = format!(
                    r#"{{"timestamp":"2026-12-01T00:{:02}:00Z","event_type":"web_access","host":"dec-01","src_ip":"203.0.113.55","status_code":"404","path":"/p{}"}}"#,
                    m, m
                );
                eng.ingest_line(line.as_bytes(), now, &mut sink);
            }
            eng.evaluate(now, &mut sink);
            eng.save_state().unwrap();
        }
        {
            let mut eng = engine_with(|c| {
                c.state_file = Some(state_persist.clone());
                c.persist_anon_salt = true;
            });
            let mut sink = MemSink::default();
            eng.ingest_line(deception("2026-12-01T00:08:00Z", "203.0.113.55").as_bytes(), now, &mut sink);
            eng.evaluate(now, &mut sink);
            assert!(rule_ids(&sink.order).contains(&"CORR-R16".to_string()));
        }

        // 2) default persist_anon_salt = false -> ephemeral salt changes on restart -> no CORR-R16
        {
            let mut eng = engine_with(|c| {
                c.state_file = Some(state_ephem.clone());
            });
            let mut sink = MemSink::default();
            for m in 0..6 {
                let line = format!(
                    r#"{{"timestamp":"2026-12-01T00:{:02}:00Z","event_type":"web_access","host":"dec-01","src_ip":"203.0.113.55","status_code":"404","path":"/p{}"}}"#,
                    m, m
                );
                eng.ingest_line(line.as_bytes(), now, &mut sink);
            }
            eng.evaluate(now, &mut sink);
            eng.save_state().unwrap();
        }
        {
            let mut eng = engine_with(|c| {
                c.state_file = Some(state_ephem.clone());
            });
            let mut sink = MemSink::default();
            eng.ingest_line(deception("2026-12-01T00:08:00Z", "203.0.113.55").as_bytes(), now, &mut sink);
            eng.evaluate(now, &mut sink);
            assert!(!rule_ids(&sink.order).contains(&"CORR-R16".to_string()));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    // ───────── 레드팀 b815dfa 보강 (P0 리플레이 · P1 루프백/레이트/연결 상한 · P2 기한/헤더) ─────────

    fn rt_free_addr() -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        format!("127.0.0.1:{}", port)
    }

    fn rt_spawn(addr: &str, auth: HttpAuth, name: &str) -> (Arc<AtomicBool>, std::thread::JoinHandle<()>) {
        let engine = engine_with(|_| {});
        let sink = LineSink::new(Some(&tmpdir(name).join("out.jsonl"))).unwrap();
        let sd = Arc::new(AtomicBool::new(false));
        let sd2 = Arc::clone(&sd);
        let a = addr.to_string();
        let h = std::thread::spawn(move || run_listen(&a, engine, auth, Box::new(sink), sd2).unwrap());
        for _ in 0..200 {
            if TcpStream::connect(addr).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        (sd, h)
    }

    fn rt_status(resp: &str) -> u16 {
        resp.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0)
    }

    fn rt_signed_post(secret: &str, ts: i64, body: &str, legacy: bool, nonce: Option<&str>) -> String {
        let mut msg = format!("{}.", ts).into_bytes();
        if let Some(n) = nonce {
            msg.extend_from_slice(n.as_bytes());
            msg.push(b'.');
        }
        msg.extend_from_slice(body.as_bytes());
        let sig = hmac_sha256_hex(secret.as_bytes(), &msg);
        let (th, sh, nh) = if legacy { ("X-Artex-Timestamp", "X-Artex-Signature", "X-Artex-Nonce") } else { ("X-Timestamp", "X-Signature-256", "X-Nonce") };
        let mut extra = format!("{}: {}\r\n{}: sha256={}\r\n", th, ts, sh, sig);
        if let Some(n) = nonce {
            extra.push_str(&format!("{}: {}\r\n", nh, n));
        }
        post("/ingest", body, &extra)
    }

    #[test]
    fn rt_p0_listen_hmac_replay_rejected_409_and_header_aliases() {
        let addr = rt_free_addr();
        let (sd, h) = rt_spawn(&addr, HttpAuth { token: None, hmac_secret: Some("s3cret".into()) }, "rtp0");
        let now = now_epoch();
        let body = r#"{"timestamp":"2026-12-25T00:00:00Z","event_type":"web_access","host":"h","path":"/a","status_code":"200"}"#;
        let req = rt_signed_post("s3cret", now, body, false, None);
        assert_eq!(rt_status(&http(&addr, &req)), 202);
        assert_eq!(rt_status(&http(&addr, &req)), 409);
        assert_eq!(rt_status(&http(&addr, &req)), 409);
        // 하위 호환 X-Artex-* 헤더 수용 + 리플레이 차단
        let body2 = r#"{"timestamp":"2026-12-25T00:00:01Z","event_type":"web_access","host":"h","path":"/b","status_code":"200"}"#;
        let legacy = rt_signed_post("s3cret", now, body2, true, None);
        assert_eq!(rt_status(&http(&addr, &legacy)), 202);
        assert_eq!(rt_status(&http(&addr, &legacy)), 409);
        // X-Nonce: 동일 nonce 재사용(다른 본문)도 409
        let n1 = rt_signed_post("s3cret", now, body, false, Some("n-1"));
        assert_eq!(rt_status(&http(&addr, &n1)), 202);
        let body3 = r#"{"timestamp":"2026-12-25T00:00:02Z","event_type":"web_access","host":"h","path":"/c","status_code":"200"}"#;
        let n1_other = rt_signed_post("s3cret", now, body3, false, Some("n-1"));
        assert_eq!(rt_status(&http(&addr, &n1_other)), 409);
        let n2 = rt_signed_post("s3cret", now, body3, false, Some("n-2"));
        assert_eq!(rt_status(&http(&addr, &n2)), 202);
        // 창 밖 ±301초는 401 유지
        let old = rt_signed_post("s3cret", now - 301, body3, false, None);
        assert_eq!(rt_status(&http(&addr, &old)), 401);
        sd.store(true, Ordering::Relaxed);
        let _ = h.join();
    }

    #[test]
    fn rt_p0_replay_cache_is_bounded() {
        let mut c = ReplayNonceCache::new();
        for i in 0..(REPLAY_CACHE_MAX + 500) {
            assert!(c.check_and_record(&format!("k{}", i), 1000));
        }
        assert!(c.entries.len() <= REPLAY_CACHE_MAX);
        let last = format!("k{}", REPLAY_CACHE_MAX + 499);
        assert!(!c.check_and_record(&last, 1001));
        // TTL 경과 후에는 같은 키를 다시 수용
        assert!(c.check_and_record(&last, 1001 + REPLAY_TTL_SECS + 1));
    }

    #[test]
    fn rt_p1_listen_non_loopback_rejected_with_tls_boundary_message() {
        for addr in ["0.0.0.0:0", "[::]:0", "192.0.2.10:0"] {
            let engine = engine_with(|_| {});
            let sink = LineSink::new(Some(&tmpdir("rtlb").join("o.jsonl"))).unwrap();
            let r = run_listen(addr, engine, HttpAuth::default(), Box::new(sink), Arc::new(AtomicBool::new(true)));
            let err = r.unwrap_err();
            assert!(err.contains("루프백"), "{}", err);
            assert!(err.contains("TLS/mTLS"), "{}", err);
        }
        assert!(STREAM_USAGE.contains("루프백"));
    }

    #[test]
    fn rt_p1_listen_rate_limit_429_and_conn_cap_threads_bounded() {
        let addr = rt_free_addr();
        let (sd, h) = rt_spawn(&addr, HttpAuth::default(), "rtp1");
        let body = r#"{"timestamp":"2026-12-25T00:00:00Z","event_type":"web_access","host":"h","path":"/a","status_code":"200"}"#;
        let codes = Arc::new(Mutex::new(std::collections::BTreeMap::<u16, usize>::new()));
        let workers: Vec<_> = (0..16)
            .map(|_| {
                let a = addr.clone();
                let codes = Arc::clone(&codes);
                let req = post("/ingest", body, "");
                std::thread::spawn(move || {
                    for _ in 0..25 {
                        let st = rt_status(&http(&a, &req));
                        *codes.lock().unwrap().entry(st).or_insert(0) += 1;
                    }
                })
            })
            .collect();
        for w in workers {
            w.join().unwrap();
        }
        let codes = codes.lock().unwrap().clone();
        assert!(codes.get(&429).copied().unwrap_or(0) > 0, "{:?}", codes);
        assert!(codes.get(&202).copied().unwrap_or(0) >= 200, "{:?}", codes);
        sd.store(true, Ordering::Relaxed);
        let _ = h.join();

        // 유휴 연결 300개: 스레드 수는 상한(64) + 여유 범위 내로 제한되고, 신규 정상 요청은 축출로 수용된다.
        let addr2 = rt_free_addr();
        let (sd2, h2) = rt_spawn(&addr2, HttpAuth::default(), "rtp1b");
        let mut idle = Vec::new();
        for _ in 0..300 {
            if let Ok(s) = TcpStream::connect(&addr2) {
                idle.push(s);
            }
        }
        std::thread::sleep(Duration::from_millis(800));
        let threads = fs::read_dir("/proc/self/task").map(|d| d.count()).unwrap_or(0);
        let health = http(&addr2, "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert_eq!(rt_status(&health), 200, "{}", health);
        drop(idle);
        sd2.store(true, Ordering::Relaxed);
        let _ = h2.join();
        if threads > 0 {
            // 테스트 프로세스 전체 스레드 수(병렬 테스트 포함)라 느슨한 상한만 확인한다.
            assert!(threads < 300, "threads={}", threads);
        }
    }

    #[test]
    fn rt_p2_listen_drip_slowloris_hits_absolute_deadline() {
        let addr = rt_free_addr();
        let (sd, h) = rt_spawn(&addr, HttpAuth::default(), "rtp2");
        let mut s = TcpStream::connect(&addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(12))).unwrap();
        s.write_all(b"POST /ingest HTTP/1.1\r\nHost: localhost\r\n").unwrap();
        let t0 = Instant::now();
        let mut resp = Vec::new();
        loop {
            if t0.elapsed() > Duration::from_secs(9) {
                break;
            }
            std::thread::sleep(Duration::from_millis(800));
            let mut b = [0u8; 256];
            s.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
            if let Ok(n) = s.read(&mut b) {
                if n > 0 {
                    resp.extend_from_slice(&b[..n]);
                    break;
                }
            }
            if s.write_all(b"X").is_err() {
                if let Ok(n) = s.read(&mut b) {
                    if n > 0 {
                        resp.extend_from_slice(&b[..n]);
                    }
                }
                break;
            }
        }
        let elapsed = t0.elapsed();
        assert!(elapsed < Duration::from_secs(8), "elapsed {:?}", elapsed);
        assert!(String::from_utf8_lossy(&resp).contains("408"), "{}", String::from_utf8_lossy(&resp));
        sd.store(true, Ordering::Relaxed);
        let _ = h.join();
    }
}
