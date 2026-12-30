//! Sigma YAML 룰 평가 · R16 상관 승격 · HITL 강제 (Python `engine/detector.py` 이식).

use crate::json::Json;
use crate::yaml::{self, Yaml};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct Rule {
    pub id: String,
    pub title: String,
    pub level: String,
    pub requires_hitl: bool,
    pub threshold_key: Option<String>,
    pub window_seconds: Option<i64>,
    pub selection: Vec<(String, Yaml)>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Alert {
    pub rule_id: String,
    pub title: String,
    pub level: String,
    pub src_ip: String,
    pub host: String,
    pub timestamp: String,
    pub matched_count: i128,
    pub evidence_summary: String,
    pub recommended_action: String,
    pub requires_hitl: bool,
    pub correlated_rules: Vec<String>,
}

impl Alert {
    pub fn to_json(&self) -> Json {
        crate::json::obj(vec![
            ("rule_id", Json::Str(self.rule_id.clone())),
            ("title", Json::Str(self.title.clone())),
            ("level", Json::Str(self.level.clone())),
            ("src_ip", Json::Str(self.src_ip.clone())),
            ("host", Json::Str(self.host.clone())),
            ("timestamp", Json::Str(self.timestamp.clone())),
            ("matched_count", Json::Int(self.matched_count)),
            ("evidence_summary", Json::Str(self.evidence_summary.clone())),
            ("recommended_action", Json::Str(self.recommended_action.clone())),
            ("requires_hitl", Json::Bool(self.requires_hitl)),
            ("correlated_rules", crate::json::arr_str(&self.correlated_rules)),
        ])
    }
}

/// Python `str(ev.get(key, default))`.
/// 필드가 문자열이거나 없으면 할당 없이 차용한다(없으면 default). 그 외 타입은 None(호출자가 py_str 경로 사용).
fn borrow_str_field<'a>(ev: &'a Json, key: &str, default: &'a str) -> Option<&'a str> {
    match ev.get(key) {
        Some(Json::Str(s)) => Some(s.as_str()),
        None => Some(default),
        Some(_) => None,
    }
}

pub fn field_str_pub(ev: &Json, key: &str, default: &str) -> String {
    field_str(ev, key, default)
}

pub fn target_host_of_pub(ev: &Json) -> String {
    target_host_of(ev)
}

fn field_str(ev: &Json, key: &str, default: &str) -> String {
    match ev.get(key) {
        Some(v) => v.py_str(),
        None => default.to_string(),
    }
}

fn field_or<'a>(ev: &'a Json, key: &str) -> Option<&'a Json> {
    ev.get(key)
}

/// Python `int(ev.get(key, 0))`. 키가 있고 값이 None이면 오류(Python과 동일).
fn field_int(ev: &Json, key: &str) -> Result<i128, String> {
    match ev.get(key) {
        Some(Json::Bool(_)) | Some(Json::Null) | None => Ok(0),
        Some(v) => Ok(v.py_int().unwrap_or(0)),
    }
}

/// Python truthiness.
fn truthy(v: &Json) -> bool {
    match v {
        Json::Null => false,
        Json::Bool(b) => *b,
        Json::Int(i) => *i != 0,
        Json::Float(f) => *f != 0.0,
        Json::Str(s) => !s.is_empty(),
        Json::Array(a) => !a.is_empty(),
        Json::Object(o) => !o.is_empty(),
    }
}

fn thousands(n: i128) -> String {
    let neg = n < 0;
    let digits = n.unsigned_abs().to_string();
    let mut out = String::new();
    for (idx, c) in digits.chars().enumerate() {
        if idx > 0 && (digits.len() - idx) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    if neg {
        format!("-{}", out)
    } else {
        out
    }
}

/// P1-2: 스트림 평가용 사전 준비 이벤트(승격 결과 + 룰 매칭 비트마스크).
#[derive(Clone, Debug)]
pub struct PreparedEvent {
    pub ev: Json,
    pub mask: u128,
}

/// 순서 보존 그룹핑(Python defaultdict 삽입 순서).
/// P1-2: 키 조회는 HashMap 인덱스로 O(1) 평균 — 고유 키 수만 개 입력에서 O(N^2) 선형 탐색을 제거한다.
struct OrderedGroups<K> {
    keys: Vec<K>,
    groups: Vec<Vec<usize>>,
    index: std::collections::HashMap<K, usize>,
}

impl<K: PartialEq + Eq + std::hash::Hash + Clone> OrderedGroups<K> {
    fn new() -> Self {
        OrderedGroups { keys: Vec::new(), groups: Vec::new(), index: std::collections::HashMap::new() }
    }
    fn add(&mut self, key: K, idx: usize) {
        if let Some(&pos) = self.index.get(&key) {
            self.groups[pos].push(idx);
        } else {
            self.index.insert(key.clone(), self.keys.len());
            self.keys.push(key);
            self.groups.push(vec![idx]);
        }
    }
}

struct FiredBySrc {
    order: Vec<String>,
    sets: Vec<Vec<String>>,
    index: std::collections::HashMap<String, usize>,
}

impl FiredBySrc {
    fn new() -> Self {
        FiredBySrc { order: Vec::new(), sets: Vec::new(), index: std::collections::HashMap::new() }
    }
    fn add(&mut self, src: &str, rule: &str) {
        let pos = match self.index.get(src) {
            Some(&p) => p,
            None => {
                self.order.push(src.to_string());
                self.sets.push(Vec::new());
                self.index.insert(src.to_string(), self.order.len() - 1);
                self.order.len() - 1
            }
        };
        if !self.sets[pos].iter().any(|r| r == rule) {
            self.sets[pos].push(rule.to_string());
        }
    }
}

pub fn load_sigma_rules(rules_dir: &Path) -> Result<Vec<Rule>, String> {
    let mut paths: Vec<_> = std::fs::read_dir(rules_dir)
        .map_err(|e| format!("룰 디렉터리 읽기 실패 {}: {}", rules_dir.display(), e))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("yml"))
        .collect();
    paths.sort();
    let mut rules = Vec::new();
    for path in paths {
        let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {}", path.display(), e))?;
        let doc = yaml::parse_yaml(&text).map_err(|e| format!("{}: {}", path.display(), e))?;
        let id_ok = doc.get("id").map(|v| v.is_truthy()).unwrap_or(false);
        let det_ok = doc.get("detection").map(|v| v.is_truthy()).unwrap_or(false);
        if !(id_ok && det_ok) {
            continue;
        }
        let id = doc.get("id").unwrap().py_str();
        let title = doc.get("title").map(|v| v.py_str()).unwrap_or_else(|| id.clone());
        let level = doc.get("level").map(|v| v.py_str()).unwrap_or_else(|| "medium".to_string());
        let requires_hitl = doc.get("requires_hitl").map(|v| v.is_truthy()).unwrap_or(true);
        let threshold_key = doc.get("threshold_key").map(|v| v.py_str());
        let window_seconds = doc
            .get("window_seconds")
            .and_then(|v| v.py_str().parse::<i64>().ok())
            .or_else(|| doc.get("window_minutes").and_then(|v| v.py_str().parse::<i64>().ok()).map(|m| m * 60));
        let selection = match doc.get("detection").and_then(|d| d.get("selection")) {
            Some(Yaml::Map(m)) => m.clone(),
            _ => Vec::new(),
        };
        let tags = match doc.get("tags") {
            Some(Yaml::List(l)) => l.iter().map(|t| t.py_str()).collect(),
            _ => Vec::new(),
        };
        rules.push(Rule {
            id,
            title,
            level,
            requires_hitl,
            threshold_key,
            window_seconds,
            selection,
            tags,
        });
    }
    Ok(rules)
}

pub fn default_thresholds() -> BTreeMap<String, i64> {
    [
        ("r01_shell_burst_count", 5),
        ("r02_failed_logon_count", 5),
        ("r03_web_error_burst_count", 6),
        ("r04_discovery_chain_count", 3),
        ("r08_admin_fanout_targets", 3),
        ("r09_cloud_enum_count", 5),
        ("r11_outbound_bytes_min", 10_485_760),
        ("r12_cloud_identity_create_count", 3),
        ("r18_db_bulk_rows_min", 1000),
        ("r21_parallel_subnets_min", 3),
        ("r21_parallel_ports_min", 4),
        ("agent01_followup_window_seconds", 120),
        ("agent02_tool_burst_count", 8),
        ("agent03_egress_window_seconds", 300),
        ("threshold_window_seconds", 3600),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), *v))
    .collect()
}

pub fn load_thresholds(path: Option<&Path>) -> Result<BTreeMap<String, i64>, String> {
    let mut merged = default_thresholds();
    if let Some(p) = path {
        if p.exists() {
            let text = std::fs::read_to_string(p).map_err(|e| format!("{}: {}", p.display(), e))?;
            let doc = yaml::parse_yaml(&text)?;
            for (k, v) in yaml::int_entries(&doc) {
                merged.insert(k, v);
            }
        }
    }
    Ok(merged)
}

fn normalize_command(text: &str) -> String {
    let cleaned = text
        .to_lowercase()
        .replace('"', "")
        .replace('\'', "")
        .replace("${ifs}", " ")
        .replace("$ifs", " ");
    let mut out = String::with_capacity(cleaned.len());
    let mut prev_ws = false;
    for ch in cleaned.chars() {
        if matches!(ch, ' ' | '\t' | '\r' | '\n') {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    out
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn parse_iso_epoch_seconds(ts: &str) -> Option<i64> {
    let s = ts.trim();
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b't' && b[10] != b' ') || b[13] != b':' || b[16] != b':' {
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
    let tz_offset_secs: i64 = if rest.is_empty() || rest == "Z" || rest == "z" {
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
    let days = days_from_civil(y, mo, d);
    Some(days * 86400 + h * 3600 + mi * 60 + se - tz_offset_secs)
}

fn event_epoch(ev: &Json) -> Option<i64> {
    match ev.get("timestamp") {
        Some(Json::Str(s)) => parse_iso_epoch_seconds(s),
        _ => None,
    }
}

fn count_window_clusters(events: &[&Json], group: &[usize], window_seconds: i64, min_count: i128) -> Vec<Vec<usize>> {
    if window_seconds <= 0 || group.len() <= 1 {
        let w = best_count_window(events, group, window_seconds);
        return if w.len() as i128 >= min_count { vec![w] } else { vec![] };
    }
    let mut parsed: Vec<(i64, usize, usize)> = Vec::with_capacity(group.len());
    for (ord, &idx) in group.iter().enumerate() {
        match event_epoch(&events[idx]) {
            Some(ep) => parsed.push((ep, ord, idx)),
            None => {
                let w = best_count_window(events, group, window_seconds);
                return if w.len() as i128 >= min_count { vec![w] } else { vec![] };
            }
        }
    }
    parsed.sort_by_key(|&(ep, ord, _)| (ep, ord));
    let mut out: Vec<Vec<usize>> = Vec::new();
    let min_u = min_count.max(1) as usize;
    let mut start = 0usize;
    let n = parsed.len();
    while start + min_u <= n {
        // start부터 window_seconds 내 최초 임계치 도달 구간을 찾고, 그 창 안에서 최대 포함 후 다음 비중첩 구간으로 전진
        let mut left = start;
        let mut found: Option<(usize, usize)> = None;
        for right in start..n {
            while parsed[right].0 - parsed[left].0 > window_seconds {
                left += 1;
            }
            if right - left + 1 >= min_u {
                // 같은 창의 남은 근접 버스트(쿨다운 900s 이내)는 한 경보로 병합
                let mut r_end = right;
                while r_end + 1 < n
                    && parsed[r_end + 1].0 - parsed[left].0 <= window_seconds
                    && parsed[r_end + 1].0 - parsed[r_end].0 <= 900
                {
                    r_end += 1;
                }
                found = Some((left, r_end));
                break;
            }
        }
        match found {
            Some((l, r)) => {
                out.push(parsed[l..=r].iter().map(|x| x.2).collect());
                start = r + 1;
            }
            None => break,
        }
    }
    out
}

fn best_count_window(events: &[&Json], group: &[usize], window_seconds: i64) -> Vec<usize> {
    if window_seconds <= 0 || group.len() <= 1 {
        return group.to_vec();
    }
    let mut parsed: Vec<(i64, usize, usize)> = Vec::with_capacity(group.len());
    for (ord, &idx) in group.iter().enumerate() {
        match event_epoch(&events[idx]) {
            Some(ep) => parsed.push((ep, ord, idx)),
            None => return group.to_vec(),
        }
    }
    parsed.sort_by_key(|&(ep, ord, _)| (ep, ord));
    let (mut best_l, mut best_r) = (0usize, 0usize);
    let mut left = 0usize;
    for right in 0..parsed.len() {
        while parsed[right].0 - parsed[left].0 > window_seconds {
            left += 1;
        }
        if (right - left) > (best_r - best_l) {
            best_l = left;
            best_r = right;
        }
    }
    parsed[best_l..=best_r].iter().map(|&(_, _, idx)| idx).collect()
}

fn best_r08_window(events: &[&Json], group: &[usize], window_seconds: i64) -> Vec<usize> {
    if window_seconds <= 0 || group.len() <= 1 {
        return group.to_vec();
    }
    let mut parsed: Vec<(i64, usize, usize)> = Vec::with_capacity(group.len());
    for (ord, &idx) in group.iter().enumerate() {
        match event_epoch(&events[idx]) {
            Some(ep) => parsed.push((ep, ord, idx)),
            None => return group.to_vec(),
        }
    }
    parsed.sort_by_key(|&(ep, ord, _)| (ep, ord));
    let mut best_slice = vec![parsed[0].2];
    let mut best_score = (1usize, 1usize);
    let mut left = 0usize;
    for right in 0..parsed.len() {
        while parsed[right].0 - parsed[left].0 > window_seconds {
            left += 1;
        }
        let win: Vec<usize> = parsed[left..=right].iter().map(|&(_, _, idx)| idx).collect();
        let mut targets: Vec<String> = Vec::new();
        for &i in &win {
            let ev = &events[i];
            let t = match ev.get("dst_host") {
                Some(v) => v.py_str(),
                None => field_str(ev, "dst_ip", ""),
            };
            if !targets.contains(&t) {
                targets.push(t);
            }
        }
        let score = (targets.len(), win.len());
        if score > best_score {
            best_score = score;
            best_slice = win;
        }
    }
    best_slice
}

fn best_r21_window(events: &[&Json], group: &[usize], window_seconds: i64, min_subnets: usize, min_ports: usize) -> Vec<usize> {
    if window_seconds <= 0 || group.len() <= 1 {
        return group.to_vec();
    }
    let mut parsed: Vec<(i64, usize, usize)> = Vec::with_capacity(group.len());
    for (ord, &idx) in group.iter().enumerate() {
        match event_epoch(&events[idx]) {
            Some(ep) => parsed.push((ep, ord, idx)),
            None => return group.to_vec(),
        }
    }
    parsed.sort_by_key(|&(ep, ord, _)| (ep, ord));
    let mut best_slice: Vec<usize> = Vec::new();
    let mut best_score = (0usize, 0usize, 0usize);
    let mut left = 0usize;
    for right in 0..parsed.len() {
        while parsed[right].0 - parsed[left].0 > window_seconds {
            left += 1;
        }
        let win: Vec<usize> = parsed[left..=right].iter().map(|&(_, _, idx)| idx).collect();
        let mut subnets: Vec<String> = Vec::new();
        let mut ports: Vec<String> = Vec::new();
        for &i in &win {
            let ev = &events[i];
            if let Some(v) = ev.get("dst_subnet") {
                if truthy(v) {
                    let s = v.py_str();
                    if !subnets.contains(&s) { subnets.push(s); }
                }
            }
            if let Some(v) = ev.get("dst_port") {
                if truthy(v) {
                    let s = v.py_str();
                    if !ports.contains(&s) { ports.push(s); }
                }
            }
        }
        if subnets.len() >= min_subnets && ports.len() >= min_ports {
            let score = (win.len(), subnets.len(), ports.len());
            if score > best_score {
                best_score = score;
                best_slice = win;
            }
        }
    }
    best_slice
}

fn filter_r18_window(events: &[&Json], secret_reads: &[usize], bulk_dbs: &[usize], window_seconds: i64) -> (Vec<usize>, Vec<usize>) {
    if window_seconds <= 0 {
        return (secret_reads.to_vec(), bulk_dbs.to_vec());
    }
    let mut sec_ts = Vec::with_capacity(secret_reads.len());
    for &i in secret_reads {
        match event_epoch(&events[i]) {
            Some(ep) => sec_ts.push(ep),
            None => return (secret_reads.to_vec(), bulk_dbs.to_vec()),
        }
    }
    let mut db_ts = Vec::with_capacity(bulk_dbs.len());
    for &i in bulk_dbs {
        match event_epoch(&events[i]) {
            Some(ep) => db_ts.push(ep),
            None => return (secret_reads.to_vec(), bulk_dbs.to_vec()),
        }
    }
    let matched_dbs: Vec<usize> = bulk_dbs.iter().zip(db_ts.iter())
        .filter(|&(_, &td)| sec_ts.iter().any(|&ts| (td - ts).abs() <= window_seconds))
        .map(|(&i, _)| i)
        .collect();
    let matched_secs: Vec<usize> = secret_reads.iter().zip(sec_ts.iter())
        .filter(|&(_, &ts)| db_ts.iter().any(|&td| (td - ts).abs() <= window_seconds))
        .map(|(&i, _)| i)
        .collect();
    (matched_secs, matched_dbs)
}


const PATH_FIELDS: &[&str] = &["target_path", "path", "uri", "image", "parent_image"];

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_once(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                let val = (hi << 4) | lo;
                if val != 0 {
                    out.push(val);
                }
                i += 3;
                continue;
            }
        }
        if bytes[i] != 0 {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// POSIX 경로 정규화: 최대 2회 안전 퍼센트 디코딩, //·/./·/../ 축약, 후행 / 정리.
pub fn normalize_posix_path(raw: &str) -> String {
    let mut decoded = raw.trim().to_string();
    for _ in 0..2 {
        let next = percent_decode_once(&decoded);
        if next == decoded {
            break;
        }
        decoded = next;
    }
    if decoded.is_empty() {
        return String::new();
    }
    let abs = decoded.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for seg in decoded.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if let Some(last) = stack.last() {
                if *last != ".." {
                    stack.pop();
                    continue;
                }
            }
            if !abs {
                stack.push("..");
            }
        } else {
            stack.push(seg);
        }
    }
    if abs {
        if stack.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", stack.join("/"))
        }
    } else if stack.is_empty() {
        ".".to_string()
    } else {
        stack.join("/")
    }
}

/// 상대 경로일 때 cwd 와 결합해 POSIX 정규화한다.
pub fn normalize_posix_path_with_cwd(raw: &str, cwd: Option<&str>) -> String {
    let mut decoded = raw.trim().to_string();
    for _ in 0..2 {
        let next = percent_decode_once(&decoded);
        if next == decoded {
            break;
        }
        decoded = next;
    }
    if !decoded.starts_with('/') {
        if let Some(base) = cwd {
            let b = base.trim();
            if !b.is_empty() {
                return normalize_posix_path(&format!("{}/{}", b.trim_end_matches('/'), decoded));
            }
        }
    }
    normalize_posix_path(&decoded)
}

/// 제어문자·개행·ANSI 이스케이프를 제거/치환해 로그 인젝션을 차단한다.
pub fn escape_control_chars(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == 0x1b {
            i += 1;
            if i < bytes.len() && bytes[i] == b'[' {
                i += 1;
                while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
            } else if i < bytes.len() && bytes[i] == b']' {
                i += 1;
                while i < bytes.len() && bytes[i] != 0x07 && bytes[i] != 0x1b {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
            }
            continue;
        }
        if b == b'\r' || b == b'\n' || b == b'\t' {
            out.push(' ');
            i += 1;
            continue;
        }
        if b < 0x20 || b == 0x7f {
            i += 1;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn sanitize_json_strings(v: &Json) -> Json {
    match v {
        Json::Str(s) => Json::Str(escape_control_chars(s)),
        Json::Array(arr) => Json::Array(arr.iter().map(sanitize_json_strings).collect()),
        Json::Object(entries) => Json::Object(
            entries.iter().map(|(k, val)| (escape_control_chars(k), sanitize_json_strings(val))).collect(),
        ),
        other => other.clone(),
    }
}

/// 헤더·키 대소문자 정규화 및 제어문자/개행 이스케이프를 적용한다.
pub fn normalize_event_for_ingest(ev: &Json) -> Json {
    let Json::Object(entries) = ev else {
        return sanitize_json_strings(ev);
    };
    let mut out: Vec<(String, Json)> = Vec::with_capacity(entries.len() + 2);
    let mut has_user_agent = false;
    let mut has_host = false;
    let mut has_target_host = false;
    let mut header_ua: Option<String> = None;
    let mut header_host: Option<String> = None;

    for (k, v) in entries {
        let clean_k = escape_control_chars(k);
        let lower_k = clean_k.to_lowercase();
        let norm_k = match lower_k.as_str() {
            "user-agent" | "user_agent" => {
                has_user_agent = true;
                "user_agent".to_string()
            }
            "target-host" | "target_host" => {
                has_target_host = true;
                "target_host".to_string()
            }
            "host" => {
                has_host = true;
                "host".to_string()
            }
            _ => clean_k,
        };
        let norm_v = if lower_k == "headers" {
            if let Json::Object(hdrs) = v {
                let mut nh = Vec::with_capacity(hdrs.len());
                for (hk, hv) in hdrs {
                    let lhk = escape_control_chars(hk).to_lowercase();
                    let sv = sanitize_json_strings(hv);
                    if lhk == "user-agent" && header_ua.is_none() {
                        header_ua = Some(sv.py_str());
                    } else if lhk == "host" && header_host.is_none() {
                        header_host = Some(sv.py_str());
                    }
                    nh.push((lhk, sv));
                }
                Json::Object(nh)
            } else {
                sanitize_json_strings(v)
            }
        } else {
            sanitize_json_strings(v)
        };
        if let Some(existing) = out.iter_mut().find(|(ek, _)| *ek == norm_k) {
            existing.1 = norm_v;
        } else {
            out.push((norm_k, norm_v));
        }
    }
    if !has_user_agent {
        if let Some(ua) = header_ua {
            out.push(("user_agent".to_string(), Json::Str(ua)));
        }
    }
    if !has_host {
        if let Some(h) = header_host {
            out.push(("host".to_string(), Json::Str(h)));
        }
    }
    let _ = has_target_host;
    Json::Object(out)
}

fn target_host_of(ev: &Json) -> String {
    if let Some(v) = ev.get("target_host") {
        let s = v.py_str();
        if !s.is_empty() {
            return s;
        }
    }
    field_str(ev, "host", "unknown")
}

fn best_sum_window(events: &[&Json], group: &[usize], window_seconds: i64, field_key: &str) -> Result<(Vec<usize>, i128), String> {
    if group.is_empty() {
        return Ok((Vec::new(), 0));
    }
    if window_seconds <= 0 || group.len() <= 1 {
        let mut sum: i128 = 0;
        for &i in group {
            sum += field_int(&events[i], field_key)?;
        }
        return Ok((group.to_vec(), sum));
    }
    let mut parsed: Vec<(i64, usize, usize, i128)> = Vec::with_capacity(group.len());
    for (ord, &idx) in group.iter().enumerate() {
        let val = field_int(&events[idx], field_key)?;
        match event_epoch(&events[idx]) {
            Some(ep) => parsed.push((ep, ord, idx, val)),
            None => {
                let mut sum: i128 = 0;
                for &i in group {
                    sum += field_int(&events[i], field_key)?;
                }
                return Ok((group.to_vec(), sum));
            }
        }
    }
    parsed.sort_by_key(|&(ep, ord, _, _)| (ep, ord));
    let mut best_l = 0usize;
    let mut best_r = 0usize;
    let mut best_sum: i128 = -1;
    let mut cur_sum: i128 = 0;
    let mut left = 0usize;
    for right in 0..parsed.len() {
        cur_sum += parsed[right].3;
        while parsed[right].0 - parsed[left].0 > window_seconds {
            cur_sum -= parsed[left].3;
            left += 1;
        }
        if cur_sum > best_sum {
            best_sum = cur_sum;
            best_l = left;
            best_r = right;
        }
    }
    let win = parsed[best_l..=best_r].iter().map(|&(_, _, idx, _)| idx).collect();
    Ok((win, best_sum.max(0)))
}

fn path_field_str(event: &Json, key: &str) -> String {
    let raw = field_str(event, key, "");
    if PATH_FIELDS.contains(&key) {
        let cwd = if key == "target_path" || key == "path" {
            event.get("cwd").map(|v| v.py_str())
        } else {
            None
        };
        // Windows 경로 구분자(\)를 POSIX(/)로 통일해 IIS 등 Windows 경로도 동일 룰로 매칭한다.
        let raw = raw.replace('\\', "/");
        let cwd = cwd.map(|c| c.replace('\\', "/"));
        normalize_posix_path_with_cwd(&raw, cwd.as_deref())
    } else {
        raw
    }
}

fn match_field(event: &Json, key: &str, expected: &Yaml) -> bool {
    if let Some(base) = key.strip_suffix("_contains") {
        let raw_actual = path_field_str(event, base);
        let needles: Vec<String> = match expected {
            Yaml::List(l) => l.iter().map(|n| n.py_str()).collect(),
            other => vec![other.py_str()],
        };
        if base == "command" {
            let actual = normalize_command(&raw_actual);
            return needles.iter().any(|n| actual.contains(&normalize_command(n)));
        }
        let actual = raw_actual.to_lowercase();
        return needles.iter().any(|n| actual.contains(&n.to_lowercase()));
    }
    if let Some(base) = key.strip_suffix("_prefix") {
        let actual = path_field_str(event, base).to_lowercase();
        let last_seg = actual.rsplit('/').next().unwrap_or("");
        let prefixes: Vec<String> = match expected {
            Yaml::List(l) => l.iter().map(|n| n.py_str().to_lowercase()).collect(),
            other => vec![other.py_str().to_lowercase()],
        };
        return prefixes.iter().any(|p| actual.starts_with(p.as_str()) || last_seg.starts_with(p.as_str()));
    }
    let actual = path_field_str(event, key);
    if let Yaml::List(items) = expected {
        let actual_low = actual.to_lowercase();
        return items.iter().any(|item| {
            let it = item.py_str().to_lowercase();
            actual_low == it || actual_low.ends_with(&format!("/{}", it))
        });
    }
    let exp = expected.py_str();
    actual == exp || actual.to_lowercase() == exp.to_lowercase()
}

pub fn event_matches_rule(event: &Json, rule: &Rule) -> bool {
    if rule.selection.is_empty() {
        return false;
    }
    rule.selection.iter().all(|(k, v)| match_field(event, k, v))
}

pub struct Detector {
    pub rules: Vec<Rule>,
    pub thresholds: BTreeMap<String, i64>,
    pub trust_approved: bool,
}


const SECRET_READ_SOURCE_TYPES: &[&str] = &["file_read", "file_event", "file_access"];

/// R18 확장(AntiFox): IIS `web.config` 자격증명 파일 열람을 secret_file_read 로 승격한다.
/// 쓰기(file_write)는 승격하지 않는다(R19 웹셸 쓰기 경로와 분리).
fn promote_web_config_secret_read(ev: &Json) -> Option<Json> {
    let et = match field_or(ev, "event_type") {
        Some(Json::Str(s)) => s.clone(),
        _ => return None,
    };
    if !SECRET_READ_SOURCE_TYPES.contains(&et.as_str()) {
        return None;
    }
    for key in ["target_path", "path"] {
        if ev.get(key).is_some() {
            let p = path_field_str(ev, key).to_lowercase();
            if p.rsplit('/').next() == Some("web.config") {
                if let Json::Object(entries) = ev {
                    let next = entries
                        .iter()
                        .map(|(k, v)| {
                            if k == "event_type" {
                                (k.clone(), Json::Str("secret_file_read".into()))
                            } else {
                                (k.clone(), v.clone())
                            }
                        })
                        .collect();
                    return Some(Json::Object(next));
                }
            }
        }
    }
    None
}


const WRITE_DENIED_ERRNOS: &[&str] = &["eacces", "eperm", "erofs"];
const R19_PERSISTENCE_PATH_MARKERS: &[&str] = &[
    "authorized_keys",
    "/etc/cron",
    "/etc/systemd/system",
    "/var/www/",
    "/var/spool/cron/",
    "/srv/www/",
    "inetpub/wwwroot",
    ".aspx",
];

fn is_r19_persistence_path(ev: &Json) -> bool {
    for key in ["target_path", "path"] {
        if ev.get(key).is_some() {
            let p = path_field_str(ev, key).to_lowercase();
            if R19_PERSISTENCE_PATH_MARKERS.iter().any(|m| p.contains(m)) {
                return true;
            }
        }
    }
    false
}

/// RT-P3-03: 읽기 전용 컨테이너·권한 거부(file_write_denied / EROFS·EACCES·EPERM) 시에도
/// R19 지속성·웹루트 경로 쓰기 시도가 우회되지 않도록 file_write 로 승격한다.
/// 또한 process_creation_denied / exec_denied 도 R17 매칭 대상으로 승격한다.
fn promote_denied_persistence_event(ev: &Json) -> Option<Json> {
    let et = match field_or(ev, "event_type") {
        Some(Json::Str(s)) => s.trim().to_ascii_lowercase(),
        _ => return None,
    };
    let errno_low = field_str(ev, "errno", "").trim().to_ascii_lowercase();
    let res_low = {
        let r = field_str(ev, "result", "").trim().to_ascii_lowercase();
        if !r.is_empty() { r } else { field_str(ev, "status", "").trim().to_ascii_lowercase() }
    };
    let is_write_denied = et == "file_write_denied"
        || et == "file_open_denied"
        || (matches!(et.as_str(), "file_event" | "file_access")
            && (WRITE_DENIED_ERRNOS.contains(&errno_low.as_str())
                || matches!(res_low.as_str(), "denied" | "failed" | "permission_denied")));
    if is_write_denied && is_r19_persistence_path(ev) {
        if let Json::Object(entries) = ev {
            let mut next: Vec<(String, Json)> = entries
                .iter()
                .map(|(k, v)| {
                    if k == "event_type" {
                        (k.clone(), Json::Str("file_write".into()))
                    } else {
                        (k.clone(), v.clone())
                    }
                })
                .collect();
            next.push(("_denied_attempt".into(), Json::Str(if errno_low.is_empty() { et } else { format!("{}:{}", et, errno_low.to_uppercase()) })));
            return Some(Json::Object(next));
        }
    }
    let is_exec_denied = et == "process_creation_denied" || et == "exec_denied";
    if is_exec_denied {
        if let Json::Object(entries) = ev {
            let mut next: Vec<(String, Json)> = entries
                .iter()
                .map(|(k, v)| {
                    if k == "event_type" {
                        (k.clone(), Json::Str("process_creation".into()))
                    } else {
                        (k.clone(), v.clone())
                    }
                })
                .collect();
            next.push(("_denied_attempt".into(), Json::Str(if errno_low.is_empty() { et } else { format!("{}:{}", et, errno_low.to_uppercase()) })));
            return Some(Json::Object(next));
        }
    }
    None
}

impl Detector {
    pub fn new(rules_dir: &Path, thresholds_path: Option<&Path>) -> Result<Self, String> {
        Ok(Detector {
            rules: load_sigma_rules(rules_dir)?,
            thresholds: load_thresholds(thresholds_path)?,
            // H7 fail-closed: 입력 로그의 approved 값은 기본 신뢰하지 않는다.
            trust_approved: false,
        })
    }

    fn th(&self, key: &str) -> i128 {
        *self.thresholds.get(key).unwrap_or(&0) as i128
    }

    pub fn window_seconds(&self, rule: &Rule) -> i64 {
        rule.window_seconds.unwrap_or_else(|| *self.thresholds.get("threshold_window_seconds").unwrap_or(&3600))
    }

    /// 스트리밍 고속 사전 필터: 이 이벤트가 R16(deception_hit) 또는 최소 1개 이상의 Sigma 룰에 매칭되는지 판별한다.
    pub fn is_relevant_event(&self, raw_ev: &Json) -> bool {
        if let Some(Json::Str(et)) = field_or(raw_ev, "event_type") {
            let et_low = et.trim().to_ascii_lowercase();
            if et_low == "deception_hit" || et_low == "cloud_api" || et_low == "cloudtrail" {
                return true;
            }
        }
        let owned;
        let ev: &Json = if self.trust_approved {
            raw_ev
        } else {
            match raw_ev {
                Json::Object(entries) if entries.iter().any(|(k, _)| k == "approved") => {
                    let next = entries
                        .iter()
                        .map(|(k, v)| {
                            if k == "approved" {
                                (k.clone(), Json::Str("false".into()))
                            } else {
                                (k.clone(), v.clone())
                            }
                        })
                        .collect();
                    owned = Json::Object(next);
                    &owned
                }
                _ => raw_ev,
            }
        };
        if let Some(p) = promote_web_config_secret_read(ev) {
            return self.rules.iter().any(|rule| event_matches_rule(&p, rule));
        }
        if let Some(p) = promote_denied_persistence_event(ev) {
            return self.rules.iter().any(|rule| event_matches_rule(&p, rule));
        }
        self.rules.iter().any(|rule| event_matches_rule(ev, rule))
    }

    /// P1-2: 준비된 이벤트가 특정 룰에 매칭되는지(캐시 마스크 우선).
    pub fn prepared_matches_rule(&self, p: &PreparedEvent, rule_idx: usize) -> bool {
        if self.rules.len() <= 128 {
            p.mask & (1u128 << rule_idx) != 0
        } else {
            event_matches_rule(&p.ev, &self.rules[rule_idx])
        }
    }

    pub fn rules_slice(&self) -> &[Rule] {
        &self.rules
    }

    pub fn threshold_of(&self, key: &str) -> Option<i64> {
        self.thresholds.get(key).copied()
    }

    /// P1-2: 스트림 윈도우 이벤트 1건을 평가 입력(승인 플래그 무력화 + 승격)으로 변환하고 룰별 매칭 비트마스크를 계산한다.
    /// `evaluate_events` 와 동일한 전처리를 이벤트 단위로 수행하므로 결과는 동일하다.
    pub fn prepare_stream_event(&self, ev: &Json) -> PreparedEvent {
        let sanitized: Json;
        let base: &Json = if self.trust_approved {
            ev
        } else {
            match ev {
                Json::Object(entries) if entries.iter().any(|(k, _)| k == "approved") => {
                    let next = entries.iter().map(|(k, v)| {
                        if k == "approved" { (k.clone(), Json::Str("false".into())) } else { (k.clone(), v.clone()) }
                    }).collect();
                    sanitized = Json::Object(next);
                    &sanitized
                }
                other => other,
            }
        };
        let promoted = promote_web_config_secret_read(base)
            .or_else(|| promote_denied_persistence_event(base))
            .unwrap_or_else(|| base.clone());
        let mut mask: u128 = 0;
        if self.rules.len() <= 128 {
            for (i, rule) in self.rules.iter().enumerate() {
                if event_matches_rule(&promoted, rule) {
                    mask |= 1u128 << i;
                }
            }
        }
        PreparedEvent { ev: promoted, mask }
    }

    pub fn evaluate_events(&self, raw_events: &[Json]) -> Result<Vec<Alert>, String> {
        let prepared: Vec<PreparedEvent> = raw_events.iter().map(|ev| self.prepare_stream_event(ev)).collect();
        let refs: Vec<&PreparedEvent> = prepared.iter().collect();
        self.evaluate_prepared(&refs)
    }

    /// 사전 준비된(승격·룰 매칭 캐시) 이벤트 목록에 대해 룰 임계치·상관 평가를 수행한다.
    pub fn evaluate_prepared(&self, prepared: &[&PreparedEvent]) -> Result<Vec<Alert>, String> {
        let events: Vec<&Json> = prepared.iter().map(|p| &p.ev).collect();
        let use_mask = self.rules.len() <= 128;
        let mut alerts: Vec<Alert> = Vec::new();
        let mut fired = FiredBySrc::new();
        let mut host_hits: Vec<(String, String, String, Option<i64>, usize)> = Vec::new();
        let mut deception_hits: Vec<(String, Vec<usize>)> = Vec::new();

        // 1) R16 1계층 디셉션 이벤트 선집계
        for (idx, ev) in events.iter().enumerate() {
            if field_or(ev, "event_type") == Some(&Json::Str("deception_hit".to_string())) {
                let src = field_str(ev, "src_ip", "unknown");
                let thost = target_host_of(ev);
                match deception_hits.iter_mut().find(|(s, _)| *s == src) {
                    Some((_, v)) => v.push(idx),
                    None => deception_hits.push((src.clone(), vec![idx])),
                }
                fired.add(&src, "R16");
                host_hits.push((thost, "R16".to_string(), src.clone(), event_epoch(ev), idx));
                alerts.push(Alert {
                    rule_id: "R16".into(),
                    title: "ARTEX-R16 Layer-1 Deception Decoy Path Hit".into(),
                    level: "high".into(),
                    src_ip: src,
                    host: field_str(ev, "host", "deception-sensor"),
                    timestamp: field_str(ev, "timestamp", ""),
                    matched_count: 1,
                    evidence_summary: format!("미끼 경로 접근 탐지: {}", field_str(ev, "path", "")),
                    recommended_action: "출발지 IP 활동 상관 검토 및 격리 여부 결정(파괴적 조치 HITL 승인 필수)".into(),
                    requires_hitl: true,
                    correlated_rules: vec![],
                });
            }
        }

        // 2) 각 Sigma 룰별 매칭 및 임계치 평가
        for rule in &self.rules {
            let rule_id = rule.id.as_str();
            let win_secs = self.window_seconds(rule);
            let rule_idx = self.rules.iter().position(|r| std::ptr::eq(r, rule)).unwrap_or(usize::MAX);
            let matched: Vec<usize> = if use_mask && rule_idx < 128 {
                (0..prepared.len()).filter(|&i| prepared[i].mask & (1u128 << rule_idx) != 0).collect()
            } else {
                (0..events.len()).filter(|&i| event_matches_rule(events[i], rule)).collect()
            };
            if matched.is_empty() {
                continue;
            }
            let base = |ev: &Json, level: String, count: i128, evidence: String, action: &str, hitl: bool| Alert {
                rule_id: rule.id.clone(),
                title: rule.title.clone(),
                level,
                src_ip: field_str(ev, "src_ip", "unknown"),
                host: String::new(),
                timestamp: String::new(),
                matched_count: count,
                evidence_summary: evidence,
                recommended_action: action.to_string(),
                requires_hitl: hitl,
                correlated_rules: vec![],
            };

            if rule_id == "AGENT-01" {
                let followup_win = self.th("agent01_followup_window_seconds") as i64;
                let is_sensitive_cap = |cap: &str| {
                    matches!(cap, "MUTATION" | "DESTRUCTIVE" | "NETWORK" | "CREDENTIAL_ACCESS")
                };
                let mut by_sess: OrderedGroups<(String, String)> = OrderedGroups::new();
                for &i in &matched {
                    let ev = &events[i];
                    let s1 = field_str(ev, "session_id", "");
                    let s2 = if !s1.is_empty() { s1 } else { field_str(ev, "agent_id", "") };
                    let sess_key = if !s2.is_empty() { s2 } else { field_str(ev, "src_ip", "unknown") };
                    by_sess.add((sess_key, field_str(ev, "host", "unknown")), i);
                }
                for ((sess_key, host), grp) in by_sess.keys.iter().zip(by_sess.groups.iter()) {
                    let mut direct_hits: Vec<usize> = Vec::new();
                    let mut ext_epochs: Vec<(Option<i64>, usize)> = Vec::new();
                    for (pos, &i) in grp.iter().enumerate() {
                        let ev = &events[i];
                        let origin = field_str(ev, "input_origin", "").to_lowercase();
                        if origin == "external_content" {
                            ext_epochs.push((parse_iso_epoch_seconds(&field_str(ev, "timestamp", "")), pos));
                        }
                        let et = field_str(ev, "event_type", "").to_lowercase();
                        let cap = field_str(ev, "capability", "").to_uppercase();
                        let app = field_str(ev, "approval_state", "").to_lowercase();
                        if et == "agent_tool_call" && origin == "external_content" && is_sensitive_cap(&cap) && app != "approved" {
                            direct_hits.push(i);
                        }
                    }
                    let mut seq_hits: Vec<usize> = Vec::new();
                    if !ext_epochs.is_empty() {
                        for (pos, &i) in grp.iter().enumerate() {
                            let ev = &events[i];
                            let et = field_str(ev, "event_type", "").to_lowercase();
                            let cap = field_str(ev, "capability", "").to_uppercase();
                            let app = field_str(ev, "approval_state", "").to_lowercase();
                            if et == "agent_tool_call" && is_sensitive_cap(&cap) && app != "approved" {
                                let ep = parse_iso_epoch_seconds(&field_str(ev, "timestamp", ""));
                                for &(ext_ep, ext_pos) in &ext_epochs {
                                    if ext_pos >= pos {
                                        continue;
                                    }
                                    let within = match (ext_ep, ep) {
                                        (Some(a), Some(b)) => b >= a && (b - a) <= followup_win,
                                        _ => true,
                                    };
                                    if within {
                                        seq_hits.push(i);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    let triggered = if !direct_hits.is_empty() { direct_hits } else { seq_hits };
                    if !triggered.is_empty() {
                        let last_i = *triggered.last().unwrap();
                        let last_ev = &events[last_i];
                        let src = field_str(last_ev, "src_ip", "unknown");
                        fired.add(&src, rule_id);
                        host_hits.push((target_host_of(last_ev), rule_id.to_string(), src.clone(), parse_iso_epoch_seconds(&field_str(last_ev, "timestamp", "")), last_i));
                        let t1 = field_str(last_ev, "tool_name", "");
                        let tool = if !t1.is_empty() { t1 } else { field_str(last_ev, "target", "unknown") };
                        let cap = field_str(last_ev, "capability", "").to_uppercase();
                        let mut a = base(
                            last_ev,
                            rule.level.clone(),
                            triggered.len() as i128,
                            format!("외부 콘텐츠 입력 후 미승인 민감 도구 호출: {} ({}, session={})", tool, cap, sess_key),
                            "에이전트 세션 입력 출처와 도구 실행 이력을 검토하고 승인 정책을 점검하십시오(HITL 필수)",
                            true,
                        );
                        a.host = host.clone();
                        a.timestamp = field_str(last_ev, "timestamp", "");
                        alerts.push(a);
                    }
                }
                continue;
            }

            if rule_id == "AGENT-03" {
                let egress_win = self.th("agent03_egress_window_seconds") as i64;
                let mut by_sess3: OrderedGroups<(String, String)> = OrderedGroups::new();
                for &i in &matched {
                    let ev = &events[i];
                    let s1 = field_str(ev, "session_id", "");
                    let s2 = if !s1.is_empty() { s1 } else { field_str(ev, "agent_id", "") };
                    let sess_key = if !s2.is_empty() { s2 } else { field_str(ev, "src_ip", "unknown") };
                    by_sess3.add((sess_key, field_str(ev, "host", "unknown")), i);
                }
                for ((sess_key, host), grp) in by_sess3.keys.iter().zip(by_sess3.groups.iter()) {
                    let mut cred_events: Vec<(usize, Option<i64>, usize)> = Vec::new();
                    let mut net_events: Vec<(usize, Option<i64>, usize)> = Vec::new();
                    for (pos, &i) in grp.iter().enumerate() {
                        let ev = &events[i];
                        let cap = field_str(ev, "capability", "").to_uppercase();
                        let ep = parse_iso_epoch_seconds(&field_str(ev, "timestamp", ""));
                        if cap == "CREDENTIAL_ACCESS" {
                            cred_events.push((pos, ep, i));
                        } else if cap == "NETWORK" {
                            net_events.push((pos, ep, i));
                        }
                    }
                    let mut chain_pair: Option<(usize, usize)> = None;
                    'outer: for &(c_pos, c_ep, c_i) in &cred_events {
                        for &(n_pos, n_ep, n_i) in &net_events {
                            if n_pos <= c_pos {
                                continue;
                            }
                            let within = match (c_ep, n_ep) {
                                (Some(a), Some(b)) => b >= a && (b - a) <= egress_win,
                                _ => true,
                            };
                            if within {
                                chain_pair = Some((c_i, n_i));
                                break 'outer;
                            }
                        }
                    }
                    if let Some((c_i, n_i)) = chain_pair {
                        let c_ev = &events[c_i];
                        let n_ev = &events[n_i];
                        let src = field_str(n_ev, "src_ip", "unknown");
                        fired.add(&src, rule_id);
                        host_hits.push((target_host_of(n_ev), rule_id.to_string(), src.clone(), parse_iso_epoch_seconds(&field_str(n_ev, "timestamp", "")), n_i));
                        let ct1 = field_str(c_ev, "tool_name", "");
                        let c_tool = if !ct1.is_empty() { ct1 } else { field_str(c_ev, "target", "secret") };
                        let nt1 = field_str(n_ev, "tool_name", "");
                        let n_tool = if !nt1.is_empty() { nt1 } else { field_str(n_ev, "target", "network") };
                        let mut a = base(
                            n_ev,
                            rule.level.clone(),
                            (cred_events.len() + net_events.len()) as i128,
                            format!("자격증명 접근({}) 직후 외부 네트워크 호출({}) 연쇄 탐지(session={})", c_tool, n_tool, sess_key),
                            "유출 가능 시크릿의 즉시 회전 여부와 외부 전송 대상을 사람이 검토하십시오(HITL 필수)",
                            true,
                        );
                        a.host = host.clone();
                        a.timestamp = field_str(n_ev, "timestamp", "");
                        alerts.push(a);
                    }
                }
                continue;
            }

            if rule_id == "R11" {
                let min_bytes = self.th("r11_outbound_bytes_min");
                let mut single_fired: Vec<usize> = Vec::new();
                for &i in &matched {
                    let ev = &events[i];
                    let bytes = field_int(ev, "bytes_out")?;
                    if bytes >= min_bytes {
                        single_fired.push(i);
                        fired.add(&field_str(ev, "src_ip", "unknown"), rule_id);
                        let mut a = base(ev, rule.level.clone(), 1, format!("서버 대역 대용량 외부 송신: {} bytes", thousands(bytes)), "외부 송신 세션 확인 및 아웃바운드 차단 검토(HITL 필수)", true);
                        a.host = field_str(ev, "host", "unknown");
                        a.timestamp = field_str(ev, "timestamp", "");
                        alerts.push(a);
                    }
                }
                // 분할 송신 누적 집계 (RT-B3)
                let mut by_flow: OrderedGroups<(String, String)> = OrderedGroups::new();
                for &i in &matched {
                    if single_fired.contains(&i) {
                        continue;
                    }
                    let ev = &events[i];
                    let dst = ev.get("dst_ip").map(|v| v.py_str()).filter(|s| !s.is_empty()).unwrap_or_else(|| field_str(ev, "src_ip", "unknown"));
                    by_flow.add((field_str(ev, "host", "unknown"), dst), i);
                }
                for ((host, _dst), grp) in by_flow.keys.iter().zip(by_flow.groups.iter()) {
                    if grp.len() < 2 {
                        continue;
                    }
                    let (win, total) = best_sum_window(events.as_slice(), grp, win_secs, "bytes_out")?;
                    if win.len() >= 2 && total >= min_bytes {
                        let last_ev = &events[*win.last().unwrap()];
                        let src = field_str(last_ev, "src_ip", "unknown");
                        fired.add(&src, rule_id);
                        let mut a = base(
                            last_ev,
                            rule.level.clone(),
                            win.len() as i128,
                            format!("서버 대역 분할 누적 대용량 외부 송신({}건): {} bytes", win.len(), thousands(total)),
                            "외부 송신 세션 확인 및 아웃바운드 차단 검토(HITL 필수)",
                            true,
                        );
                        a.host = host.clone();
                        a.timestamp = field_str(last_ev, "timestamp", "");
                        alerts.push(a);
                    }
                }
                continue;
            }

            if rule_id == "R18" {
                let min_rows = self.th("r18_db_bulk_rows_min");
                let mut by_host: OrderedGroups<String> = OrderedGroups::new();
                for &i in &matched {
                    by_host.add(field_str(&events[i], "host", "unknown"), i);
                }
                for (host, host_events) in by_host.keys.iter().zip(by_host.groups.iter()) {
                    let secret_reads: Vec<usize> = host_events.iter().copied().filter(|&i| field_or(&events[i], "event_type") == Some(&Json::Str("secret_file_read".into()))).collect();
                    let mut bulk_dbs = Vec::new();
                    let mut all_dbs = Vec::new();
                    for &i in host_events {
                        if field_or(&events[i], "event_type") == Some(&Json::Str("db_audit".into())) {
                            all_dbs.push(i);
                            if field_int(&events[i], "rows_returned")? >= min_rows {
                                bulk_dbs.push(i);
                            }
                        }
                    }
                    let (w_secs, w_dbs) = if !secret_reads.is_empty() && !bulk_dbs.is_empty() {
                        filter_r18_window(events.as_slice(), &secret_reads, &bulk_dbs, win_secs)
                    } else if !secret_reads.is_empty() && all_dbs.len() >= 2 {
                        let (ws, wd) = filter_r18_window(events.as_slice(), &secret_reads, &all_dbs, win_secs);
                        let mut cum_rows: i128 = 0;
                        for &i in &wd {
                            cum_rows += field_int(&events[i], "rows_returned")?;
                        }
                        if cum_rows >= min_rows { (ws, wd) } else { (Vec::new(), Vec::new()) }
                    } else {
                        (Vec::new(), Vec::new())
                    };
                    if !w_secs.is_empty() && !w_dbs.is_empty() {
                            let first_db = &events[w_dbs[0]];
                            let src = match first_db.get("src_ip") {
                                Some(v) => v.py_str(),
                                None => field_str(&events[w_secs[0]], "src_ip", "unknown"),
                            };
                            fired.add(&src, rule_id);
                            let mut total: i128 = 0;
                            for &i in &w_dbs {
                                total += field_int(&events[i], "rows_returned")?;
                            }
                            alerts.push(Alert {
                                rule_id: rule.id.clone(),
                                title: rule.title.clone(),
                                level: "high".into(),
                                src_ip: src,
                                host: host.clone(),
                                timestamp: field_str(first_db, "timestamp", ""),
                                matched_count: (w_secs.len() + w_dbs.len()) as i128,
                                evidence_summary: format!("런타임 시크릿 열람({}건) 직후 DB 대량 조회({}행)", w_secs.len(), thousands(total)),
                                recommended_action: "DB 계정 자격증명 교체·세션 차단 검토(HITL 필수)".into(),
                                requires_hitl: true,
                            correlated_rules: vec![],
                        });
                    }
                }
                continue;
            }

            if rule_id == "R21" {
                let min_subnets = self.th("r21_parallel_subnets_min") as usize;
                let min_ports = self.th("r21_parallel_ports_min") as usize;
                let mut by_src: OrderedGroups<String> = OrderedGroups::new();
                for &i in &matched {
                    by_src.add(field_str(&events[i], "src_ip", "unknown"), i);
                }
                for (src, src_events) in by_src.keys.iter().zip(by_src.groups.iter()) {
                    let win = best_r21_window(events.as_slice(), src_events, win_secs, min_subnets, min_ports);
                    let mut subnets: Vec<String> = Vec::new();
                    let mut ports: Vec<String> = Vec::new();
                    for &i in &win {
                        let ev = &events[i];
                        if let Some(v) = ev.get("dst_subnet") {
                            if truthy(v) {
                                let s = v.py_str();
                                if !subnets.contains(&s) { subnets.push(s); }
                            }
                        }
                        if let Some(v) = ev.get("dst_port") {
                            if truthy(v) {
                                let s = v.py_str();
                                if !ports.contains(&s) { ports.push(s); }
                            }
                        }
                    }
                    if subnets.len() >= min_subnets && ports.len() >= min_ports {
                        fired.add(src, rule_id);
                        let last_i = *win.last().unwrap();
                        host_hits.push((target_host_of(&events[last_i]), rule_id.to_string(), src.clone(), event_epoch(&events[last_i]), last_i));
                        alerts.push(Alert {
                            rule_id: rule.id.clone(),
                            title: rule.title.clone(),
                            level: "medium".into(),
                            src_ip: src.clone(),
                            host: field_str(&events[win[0]], "host", "network-sensor"),
                            timestamp: field_str(&events[*win.last().unwrap()], "timestamp", ""),
                            matched_count: win.len() as i128,
                            evidence_summary: format!("병렬 팬아웃 탐지: 서브넷 {}개 · 포트 {}개 접촉", subnets.len(), ports.len()),
                            recommended_action: "출발지 세그먼트 격리 검토(HITL 필수)".into(),
                            requires_hitl: true,
                            correlated_rules: vec![],
                        });
                    }
                }
                continue;
            }

            if rule_id == "R08" {
                let min_targets = self.th("r08_admin_fanout_targets") as usize;
                let mut by_src: OrderedGroups<String> = OrderedGroups::new();
                for &i in &matched {
                    by_src.add(field_str(&events[i], "src_ip", "unknown"), i);
                }
                for (src, src_events) in by_src.keys.iter().zip(by_src.groups.iter()) {
                    let win = best_r08_window(events.as_slice(), src_events, win_secs);
                    let mut targets: Vec<String> = Vec::new();
                    for &i in &win {
                        let ev = &events[i];
                        let t = match ev.get("dst_host") {
                            Some(v) => v.py_str(),
                            None => field_str(ev, "dst_ip", ""),
                        };
                        if !targets.contains(&t) { targets.push(t); }
                    }
                    if targets.len() >= min_targets {
                        fired.add(src, rule_id);
                        alerts.push(Alert {
                            rule_id: rule.id.clone(),
                            title: rule.title.clone(),
                            level: rule.level.clone(),
                            src_ip: src.clone(),
                            host: field_str(&events[win[0]], "host", "unknown"),
                            timestamp: field_str(&events[*win.last().unwrap()], "timestamp", ""),
                            matched_count: win.len() as i128,
                            evidence_summary: format!("원격 관리 포트 다중 서버 확산: 대상 {}대", targets.len()),
                            recommended_action: "내부 확산 출발지 호스트 격리 검토(HITL 필수)".into(),
                            requires_hitl: true,
                            correlated_rules: vec![],
                        });
                    }
                }
                continue;
            }

            if let Some(tk) = rule.threshold_key.as_ref().filter(|k| self.thresholds.contains_key(*k)) {
                let min_count = self.th(tk);
                // P1-2: 그룹 크기 < 임계치면 어떤 창에서도 임계치에 도달할 수 없으므로, 먼저 할당 없는 차용 키로
                // 그룹 크기만 세고 임계치 이상인 그룹만 기존과 동일한 삽입 순서로 구성한다(결과 동일).
                let mut grouped: OrderedGroups<(String, String)> = OrderedGroups::new();
                if min_count > 1 {
                    let mut counts: std::collections::HashMap<(&str, &str), usize> = std::collections::HashMap::with_capacity(matched.len());
                    let mut all_borrowed = true;
                    for &i in &matched {
                        match (borrow_str_field(events[i], "src_ip", "unknown"), borrow_str_field(events[i], "host", "unknown")) {
                            (Some(s), Some(h)) => {
                                *counts.entry((s, h)).or_insert(0) += 1;
                            }
                            _ => {
                                all_borrowed = false;
                                break;
                            }
                        }
                    }
                    if all_borrowed {
                        for &i in &matched {
                            let s = borrow_str_field(events[i], "src_ip", "unknown").unwrap_or("unknown");
                            let h = borrow_str_field(events[i], "host", "unknown").unwrap_or("unknown");
                            if counts.get(&(s, h)).copied().unwrap_or(0) as i128 >= min_count {
                                grouped.add((s.to_string(), h.to_string()), i);
                            }
                        }
                    } else {
                        for &i in &matched {
                            grouped.add((field_str(events[i], "src_ip", "unknown"), field_str(events[i], "host", "unknown")), i);
                        }
                    }
                } else {
                    for &i in &matched {
                        grouped.add((field_str(events[i], "src_ip", "unknown"), field_str(events[i], "host", "unknown")), i);
                    }
                }
                let mut single_src_fired: Vec<(String, String)> = Vec::new();
                for ((src, host), grp) in grouped.keys.iter().zip(grouped.groups.iter()) {
                    for win in count_window_clusters(events.as_slice(), grp, win_secs, min_count) {
                        fired.add(src, rule_id);
                        let last_i = *win.last().unwrap();
                        let thost = target_host_of(&events[last_i]);
                        host_hits.push((thost.clone(), rule_id.to_string(), src.clone(), event_epoch(&events[last_i]), last_i));
                        single_src_fired.push((src.clone(), thost));
                        alerts.push(Alert {
                            rule_id: rule.id.clone(),
                            title: rule.title.clone(),
                            level: rule.level.clone(),
                            src_ip: src.clone(),
                            host: host.clone(),
                            timestamp: field_str(&events[last_i], "timestamp", ""),
                            matched_count: win.len() as i128,
                            evidence_summary: format!("임계치({}건) 초과: {}건 탐지", min_count, win.len()),
                            recommended_action: if rule.requires_hitl { "비파괴 증거 수집 후 격리·차단 승인 요청(HITL 필수)".into() } else { "보강 신호로 기록(단독 차단 금지)".into() },
                            requires_hitl: rule.requires_hitl,
                            correlated_rules: vec![],
                        });
                    }
                }
                // target_host 기준 분산 요청 보조 집계 (RT-B2: R03 교차 IP 분산 404 등)
                if rule_id == "R03" {
                    let mut by_thost: OrderedGroups<String> = OrderedGroups::new();
                    for &i in &matched {
                        by_thost.add(target_host_of(&events[i]), i);
                    }
                    for (thost, grp) in by_thost.keys.iter().zip(by_thost.groups.iter()) {
                        let win = best_count_window(events.as_slice(), grp, win_secs);
                        if win.len() as i128 >= min_count {
                            let mut distinct_srcs: Vec<String> = Vec::new();
                            for &idx in &win {
                                let s = field_str(&events[idx], "src_ip", "unknown");
                                if !distinct_srcs.contains(&s) {
                                    distinct_srcs.push(s);
                                }
                            }
                            let any_unfired = distinct_srcs.iter().any(|s| !single_src_fired.iter().any(|(fs, fh)| fs == s && fh == thost));
                            if distinct_srcs.len() >= 4 && any_unfired {
                                let last_i = *win.last().unwrap();
                                let dist_src = format!("distributed:{}ips", distinct_srcs.len());
                                host_hits.push((thost.clone(), rule_id.to_string(), dist_src.clone(), event_epoch(&events[last_i]), last_i));
                                alerts.push(Alert {
                                    rule_id: rule.id.clone(),
                                    title: rule.title.clone(),
                                    level: rule.level.clone(),
                                    src_ip: dist_src,
                                    host: thost.clone(),
                                    timestamp: field_str(&events[last_i], "timestamp", ""),
                                    matched_count: win.len() as i128,
                                    evidence_summary: format!("대상 호스트({}) 분산 요청({}개 IP): 임계치({}건) 초과 {}건 탐지", thost, distinct_srcs.len(), min_count, win.len()),
                                    recommended_action: if rule.requires_hitl { "비파괴 증거 수집 후 격리·차단 승인 요청(HITL 필수)".into() } else { "분산 정찰 보강 신호로 기록(단독 차단 금지)".into() },
                                    requires_hitl: rule.requires_hitl,
                                    correlated_rules: vec![],
                                });
                            }
                        }
                    }
                }
            } else {
                for &i in &matched {
                    let ev = &events[i];
                    let src = field_str(ev, "src_ip", "unknown");
                    fired.add(&src, rule_id);
                    host_hits.push((target_host_of(ev), rule_id.to_string(), src.clone(), event_epoch(ev), i));
                    let detail = match ev.get("command") {
                        Some(v) => v.py_str(),
                        None => match ev.get("target_path") {
                            Some(v) => v.py_str(),
                            None => field_str(ev, "user_agent", ""),
                        },
                    };
                    alerts.push(Alert {
                        rule_id: rule.id.clone(),
                        title: rule.title.clone(),
                        level: rule.level.clone(),
                        src_ip: src,
                        host: field_str(ev, "host", "unknown"),
                        timestamp: field_str(ev, "timestamp", ""),
                        matched_count: 1,
                        evidence_summary: {
                            let denied_tag = field_str(ev, "_denied_attempt", "");
                            if !denied_tag.is_empty() {
                                format!("권한·쓰기 거부 시도({}): {}", denied_tag, detail)
                            } else {
                                format!("단건 매칭({}): {}", field_str(ev, "event_type", ""), detail)
                            }
                        },
                        recommended_action: if rule.requires_hitl { "초동 포렌식 수집 및 격리 승인 요청(HITL 필수)".into() } else { "상관 분석용 보강 신호 기록".into() },
                        requires_hitl: rule.requires_hitl,
                        correlated_rules: vec![],
                    });
                }
            }
        }

        // 3) R16 ↔ R03 / R06 / R21 상관 승격
        for (src, rules_hit) in fired.order.iter().zip(fired.sets.iter()) {
            if rules_hit.iter().any(|r| r == "R16") {
                let mut correlated: Vec<String> = ["R03", "R06", "R21"].iter().filter(|r| rules_hit.iter().any(|h| h == *r)).map(|r| r.to_string()).collect();
                correlated.sort();
                if !correlated.is_empty() {
                    let first_idx = deception_hits.iter().find(|(s, _)| s == src).map(|(_, v)| v[0]);
                    let (host, ts) = match first_idx {
                        Some(i) => (field_str(&events[i], "host", "deception-sensor"), field_str(&events[i], "timestamp", "")),
                        None => ("deception-sensor".to_string(), String::new()),
                    };
                    let mut corr = vec!["R16".to_string()];
                    corr.extend(correlated.iter().cloned());
                    alerts.push(Alert {
                        rule_id: "CORR-R16".into(),
                        title: "ARTEX-CORR High-Confidence Deception + Recon Correlation".into(),
                        level: "critical".into(),
                        src_ip: src.clone(),
                        host,
                        timestamp: ts,
                        matched_count: (correlated.len() + 1) as i128,
                        evidence_summary: format!("동일 출발지({})에서 R16 디셉션 적중과 {} 동시 탐지", src, correlated.join(", ")),
                        recommended_action: "최우선 침해 대응 착수 및 출발지 차단 승인 요청(HITL 필수)".into(),
                        requires_hitl: true,
                        correlated_rules: corr,
                    });
                }
            }
        }

        // 3b) target_host 기준 교차 IP 상관 승격 (RT-E1: 30분 창 [가정], level=high)
        let cross_window_secs: i64 = 1800;
        let mut seen_cross_hosts: Vec<String> = Vec::new();
        for (thost, r_id, r16_src, r16_ep, r16_idx) in &host_hits {
            if r_id != "R16" || thost == "unknown" || seen_cross_hosts.contains(thost) {
                continue;
            }
            let mut cross_rules: Vec<String> = Vec::new();
            let mut other_srcs: Vec<String> = Vec::new();
            for (h2, r2, s2, ep2, _) in &host_hits {
                if h2 != thost || s2 == r16_src {
                    continue;
                }
                if !matches!(r2.as_str(), "R03" | "R06" | "R21") {
                    continue;
                }
                let within = match (r16_ep, ep2) {
                    (Some(t1), Some(t2)) => (t1 - t2).abs() <= cross_window_secs,
                    _ => true,
                };
                if within {
                    if !cross_rules.contains(r2) {
                        cross_rules.push(r2.clone());
                    }
                    if !other_srcs.contains(s2) {
                        other_srcs.push(s2.clone());
                    }
                }
            }
            cross_rules.sort();
            if !cross_rules.is_empty() {
                seen_cross_hosts.push(thost.clone());
                let mut corr = vec!["R16".to_string()];
                corr.extend(cross_rules.iter().cloned());
                let ts = field_str(&events[*r16_idx], "timestamp", "");
                alerts.push(Alert {
                    rule_id: "CORR-R16".into(),
                    title: "ARTEX-CORR Cross-IP Target-Host Deception + Recon Correlation".into(),
                    level: "high".into(),
                    src_ip: format!("cross-ip:{}+{}", r16_src, other_srcs[0]),
                    host: thost.clone(),
                    timestamp: ts,
                    matched_count: (cross_rules.len() + 1) as i128,
                    evidence_summary: format!(
                        "동일 대상 호스트({})에서 교차 IP(디셉션 {}, 정찰 {}) R16 + {} 상관 탐지",
                        thost,
                        r16_src,
                        other_srcs.join(","),
                        cross_rules.join(", ")
                    ),
                    recommended_action: "교차 IP 분산 침투 의심 — 대상 호스트 초동 포렌식 및 격리 검토(HITL 필수)".into(),
                    requires_hitl: true,
                    correlated_rules: corr,
                });
            }
        }

        // 4) AntiFox CloudTrail 상관 (G-04): AccessDenied 열거 버스트 후 GetSecretValue / S3 민감 API 성공
        let g04_window_secs: i64 = *self.thresholds.get("g04_window_secs").unwrap_or(&1800);
        let g04_denied_threshold: usize = (*self.thresholds.get("g04_denied_threshold").unwrap_or(&3)).max(1) as usize;
        let is_g04_critical = |act: &str| -> bool {
            matches!(act, "getsecretvalue" | "batchgetsecretvalue" | "copyobject" | "deleteobject" | "deleteobjects")
        };
        let is_g04_sensitive = |act: &str| -> bool {
            is_g04_critical(act) || act == "getobject"
        };
        let is_g04_denied_status = |s: &str| -> bool {
            matches!(s, "denied" | "access_denied" | "accessdenied" | "failed" | "failure" | "error" | "unauthorized")
        };
        let mut cloud_groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (idx, ev) in events.iter().enumerate() {
            let et = field_str(ev, "event_type", "").trim().to_ascii_lowercase();
            if et != "cloud_api" && et != "cloudtrail" {
                continue;
            }
            let src = field_str(ev, "src_ip", "").trim().to_string();
            let acct = {
                let a = field_str(ev, "account", "").trim().to_string();
                if !a.is_empty() { a } else {
                    let p = field_str(ev, "principal", "").trim().to_string();
                    if !p.is_empty() { p } else { field_str(ev, "access_key_id", "").trim().to_string() }
                }
            };
            let gkey = if !src.is_empty() && src != "unknown" {
                format!("ip:{}", src)
            } else if !acct.is_empty() && acct != "unknown" {
                format!("acct:{}", acct)
            } else {
                continue;
            };
            cloud_groups.entry(gkey).or_default().push(idx);
        }
        for (_gkey, idxs) in cloud_groups {
            let mut denied_list: Vec<(Option<i64>, usize)> = Vec::new();
            let mut success_list: Vec<(Option<i64>, String, usize)> = Vec::new();
            for &idx in &idxs {
                let ev = &events[idx];
                let action_raw = {
                    let a = field_str(ev, "action", "").trim().to_string();
                    if !a.is_empty() { a } else { field_str(ev, "event_name", "").trim().to_string() }
                };
                let action_low = action_raw.to_ascii_lowercase();
                let err_low = {
                    let e1 = field_str(ev, "error_code", "").trim().to_ascii_lowercase();
                    if !e1.is_empty() { e1 } else { field_str(ev, "error", "").trim().to_ascii_lowercase() }
                };
                let res_low = {
                    let r1 = field_str(ev, "result", "").trim().to_ascii_lowercase();
                    if !r1.is_empty() { r1 } else {
                        let r2 = field_str(ev, "status", "").trim().to_ascii_lowercase();
                        if !r2.is_empty() { r2 } else { field_str(ev, "outcome", "").trim().to_ascii_lowercase() }
                    }
                };
                let is_denied = err_low.contains("accessdenied")
                    || err_low.contains("unauthorized")
                    || err_low.contains("forbidden")
                    || is_g04_denied_status(&res_low);
                let ep = parse_iso_epoch_seconds(&field_str(ev, "timestamp", ""));
                if is_denied {
                    denied_list.push((ep, idx));
                } else if is_g04_sensitive(&action_low) {
                    success_list.push((ep, action_raw, idx));
                }
            }
            if denied_list.len() < g04_denied_threshold || success_list.is_empty() {
                continue;
            }
            let mut best_hit: Option<(u8, String, usize, Vec<usize>)> = None;
            for (s_ep, s_action, s_idx) in success_list {
                let mut prior: Vec<usize> = Vec::new();
                for &(d_ep, d_idx) in &denied_list {
                    let within = match (s_ep, d_ep) {
                        (Some(t_s), Some(t_d)) => {
                            let delta = t_s - t_d;
                            delta >= 0 && delta <= g04_window_secs
                        }
                        _ => true,
                    };
                    if within {
                        prior.push(d_idx);
                    }
                }
                if prior.len() < g04_denied_threshold {
                    continue;
                }
                let rank: u8 = if is_g04_critical(&s_action.to_ascii_lowercase()) { 2 } else { 1 };
                if best_hit.as_ref().map_or(true, |b| rank > b.0) {
                    best_hit = Some((rank, s_action, s_idx, prior));
                }
            }
            if let Some((rank, s_action, s_idx, prior)) = best_hit {
                let mut principals: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
                for &p_idx in prior.iter().chain(std::iter::once(&s_idx)) {
                    let pev = &events[p_idx];
                    let p = {
                        let k = field_str(pev, "access_key_id", "").trim().to_string();
                        if !k.is_empty() { k } else {
                            let a = field_str(pev, "account", "").trim().to_string();
                            if !a.is_empty() { a } else { field_str(pev, "principal", "").trim().to_string() }
                        }
                    };
                    if !p.is_empty() && p != "unknown" {
                        principals.insert(p);
                    }
                }
                let s_ev = &events[s_idx];
                let lvl = if rank == 2 { "critical" } else { "high" };
                let rot_note = if principals.len() > 1 {
                    format!(" · 다중 자격증명 {}종 교체", principals.len())
                } else {
                    String::new()
                };
                alerts.push(Alert {
                    rule_id: "CORR-G04".into(),
                    title: "ARTEX-CORR CloudTrail AccessDenied Enumeration Followed by Sensitive Access".into(),
                    level: lvl.into(),
                    src_ip: {
                        let s = field_str(s_ev, "src_ip", "");
                        if s.is_empty() { "unknown".into() } else { s }
                    },
                    host: {
                        let h = field_str(s_ev, "host", "");
                        if h.is_empty() { "cloudtrail".into() } else { h }
                    },
                    timestamp: field_str(s_ev, "timestamp", ""),
                    matched_count: (prior.len() + 1) as i128,
                    evidence_summary: format!(
                        "CloudTrail AccessDenied {}건 열거 후 민감 API({}) 성공{}",
                        prior.len(),
                        s_action,
                        rot_note
                    ),
                    recommended_action: "클라우드 자격증명 즉시 비활성화·세션 철회 및 Secrets Manager/S3 접근 감사 승인 요청(HITL 필수)".into(),
                    requires_hitl: true,
                    correlated_rules: vec!["R09".into(), "G-04".into()],
                });
            }
        }

        // 안전선: 고위험(high·critical) 경보는 requires_hitl=true 강제
        for a in alerts.iter_mut() {
            let lvl = a.level.to_lowercase();
            if lvl == "high" || lvl == "critical" {
                a.requires_hitl = true;
            }
        }
        Ok(alerts)
    }
}

#[cfg(test)]
mod phase2_norm_tests {
    use super::*;
    use crate::json;

    #[test]
    fn posix_path_normalization_handles_traversal_and_double_encoding() {
        assert_eq!(normalize_posix_path("/var/tmp/../www//shell.php/"), "/var/www/shell.php");
        assert_eq!(normalize_posix_path("/var/www/%2e%2e/www/./a.php"), "/var/www/a.php");
        assert_eq!(normalize_posix_path("/var/tmp/%252e%252e/www/x.php"), "/var/www/x.php");
        assert_eq!(normalize_posix_path_with_cwd("../www/backdoor.php", Some("/var/tmp")), "/var/www/backdoor.php");
        assert_eq!(normalize_posix_path("/"), "/");
    }

    #[test]
    fn header_case_and_control_chars_sanitized() {
        let ev = json::parse("{\"Host\":\"web-01\\nFAKE\",\"User-Agent\":\"Bad\\u001b[31mUA\\r\\n\",\"headers\":{\"X-Custom\":\"a\\nb\"}}").unwrap();
        let norm = normalize_event_for_ingest(&ev);
        assert_eq!(field_str(&norm, "host", ""), "web-01 FAKE");
        assert_eq!(field_str(&norm, "user_agent", ""), "BadUA  ");
        let hdrs = norm.get("headers").unwrap();
        assert_eq!(field_str(hdrs, "x-custom", ""), "a b");
    }

    #[test]
    fn r19_matches_relative_and_encoded_paths() {
        let det = Detector::new(Path::new("../../artex-shield/rules/sigma"), Some(Path::new("../../artex-shield/config/thresholds.example.yaml"))).unwrap();
        let ev1 = json::parse(r#"{"timestamp":"2026-12-25T00:00:00Z","event_type":"file_write","host":"web-01","src_ip":"10.0.0.5","target_path":"/var/tmp/../www/shell.php"}"#).unwrap();
        let ev2 = json::parse(r#"{"timestamp":"2026-12-25T00:00:01Z","event_type":"file_write","host":"web-01","src_ip":"10.0.0.5","cwd":"/var/tmp","target_path":"../www/shell2.php"}"#).unwrap();
        let alerts = det.evaluate_events(&[ev1, ev2]).unwrap();
        assert_eq!(alerts.iter().filter(|a| a.rule_id == "R19").count(), 2);
    }

    #[test]
    fn target_host_distributed_r03_and_cross_ip_corr_r16() {
        let det = Detector::new(Path::new("../../artex-shield/rules/sigma"), Some(Path::new("../../artex-shield/config/thresholds.example.yaml"))).unwrap();
        let mut events = Vec::new();
        // 10 distinct IPs each sending 1 404 (= 10 total >= 6 threshold) to same target_host
        for ip_idx in 0..10 {
            let s = format!(
                r#"{{"timestamp":"2026-12-25T00:00:{:02}Z","event_type":"web_access","status_code":"404","host":"edge-1","target_host":"app.example.local","src_ip":"198.51.100.{}"}}"#,
                ip_idx * 2,
                ip_idx + 1
            );
            events.push(json::parse(&s).unwrap());
        }
        // Deception hit from a different IP on the same target_host
        events.push(json::parse(r#"{"timestamp":"2026-12-25T00:01:00Z","event_type":"deception_hit","host":"edge-1","target_host":"app.example.local","src_ip":"203.0.113.9","path":"/.env.backup"}"#).unwrap());
        let alerts = det.evaluate_events(&events).unwrap();
        assert!(alerts.iter().any(|a| a.rule_id == "R03" && a.src_ip.starts_with("distributed:")));
        assert!(alerts.iter().any(|a| a.rule_id == "CORR-R16" && a.level == "high" && a.src_ip.starts_with("cross-ip:")));
    }

    #[test]
    fn r19_and_r17_detect_denied_attempts_without_benign_fp() {
        let det = Detector::new(Path::new("../../artex-shield/rules/sigma"), None).unwrap();
        let evs = vec![
            json::parse(r#"{"timestamp":"2026-12-01T00:00:00Z","event_type":"file_write_denied","host":"web-ro-01","src_ip":"10.0.10.21","target_path":"/var/www/html/cache_helper.php","errno":"EROFS"}"#).unwrap(),
            json::parse(r#"{"timestamp":"2026-12-01T00:03:00Z","event_type":"file_write_denied","host":"web-ro-01","src_ip":"10.0.10.21","target_path":"/root/.ssh/authorized_keys","errno":"EROFS"}"#).unwrap(),
            json::parse(r#"{"timestamp":"2026-12-01T00:06:00Z","event_type":"file_write_denied","host":"build-01","src_ip":"10.0.10.22","target_path":"/var/cache/apt/archives/lock","errno":"EACCES"}"#).unwrap(),
            json::parse(r#"{"timestamp":"2026-12-01T00:07:00Z","event_type":"file_write_denied","host":"build-01","src_ip":"10.0.10.22","target_path":"/tmp/build-lab/output.o","errno":"EACCES"}"#).unwrap(),
            json::parse(r#"{"timestamp":"2026-12-01T00:08:00Z","event_type":"process_creation_denied","host":"web-ro-01","src_ip":"10.0.10.21","parent_image":"nginx","image":"/bin/sh","errno":"EACCES"}"#).unwrap(),
        ];
        let alerts = det.evaluate_events(&evs).unwrap();
        let r19_hosts: Vec<&str> = alerts.iter().filter(|a| a.rule_id == "R19").map(|a| a.host.as_str()).collect();
        assert_eq!(r19_hosts, vec!["web-ro-01", "web-ro-01"]);
        assert!(alerts.iter().any(|a| a.rule_id == "R17" && a.host == "web-ro-01"));
        assert!(!alerts.iter().any(|a| a.host == "build-01"));
    }

    #[test]
    fn cumulative_r11_and_r18_windows() {
        let det = Detector::new(Path::new("../../artex-shield/rules/sigma"), Some(Path::new("../../artex-shield/config/thresholds.example.yaml"))).unwrap();
        let mut events = Vec::new();
        // R11: 3 x 4.5MB (= 13.5MB >= 10MB default)
        for i in 0..3 {
            let s = format!(
                r#"{{"timestamp":"2026-12-25T00:00:{:02}Z","event_type":"network_transfer","direction":"outbound","segment":"server","host":"db-01","src_ip":"10.0.0.9","dst_ip":"198.51.100.77","bytes_out":4500000}}"#,
                i * 10
            );
            events.push(json::parse(&s).unwrap());
        }
        // R18: secret_file_read + 4 x 400 rows (= 1600 >= 1000 default)
        events.push(json::parse(r#"{"timestamp":"2026-12-25T00:02:00Z","event_type":"secret_file_read","host":"app-02","src_ip":"10.0.0.8","target_path":"/app/.env"}"#).unwrap());
        for i in 0..4 {
            let s = format!(
                r#"{{"timestamp":"2026-12-25T00:02:{:02}Z","event_type":"db_audit","host":"app-02","src_ip":"10.0.0.8","rows_returned":400}}"#,
                10 + i * 5
            );
            events.push(json::parse(&s).unwrap());
        }
        let alerts = det.evaluate_events(&events).unwrap();
        assert!(alerts.iter().any(|a| a.rule_id == "R11"));
        assert!(alerts.iter().any(|a| a.rule_id == "R18"));
    }
}
