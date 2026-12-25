//! Phase 3 장기 영속 상태 스토어 (Zero-Dep: Rust std + 내부 SHA-256).
//!
//! - 원자적 저장: 임시 파일 작성 → Unix 0o600 권한 → sync_all() → rename().
//! - 무결성 검증: JSON 봉투(schema/version/payload_sha256) 검증, 손상 시 크래시 없이 경고 후 초기화.
//! - 디스크·메모리 상한(KC-P3-1): max_state_bytes(기본 64MB) 및 max_buckets 초과 시
//!   가장 오래된 버킷부터 결정적(deterministic) eviction 수행.
//! - 프라이버시: 원본 IP 평문은 절대 저장하지 않으며, 모든 출발지 키는 익명 ID(`anon:<16hex>`)만 허용한다.

use crate::crypto::{constant_time_eq, sha256_hex};
use crate::json::{self, Json};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

pub const STATE_SCHEMA: &str = "artex.state_store.v1";
pub const STATE_VERSION: i128 = 1;
pub const DEFAULT_MAX_STATE_BYTES: usize = 64 * 1024 * 1024; // 64 MiB (KC-P3-1)
pub const MAX_TIMESTAMPS_PER_BUCKET: usize = 1024;
pub const MAX_RETENTION_SECS: i64 = 7 * 86_400; // 7일 (R12 3일+ 분산 지원)

static TMP_NONCE: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub struct PersistentState {
    /// 장기 슬라이딩 윈도우 버킷: key = "{family}|{host}|{anon_src}" -> 정렬된 epoch 초 목록
    pub buckets: BTreeMap<String, Vec<i64>>,
    /// 익명화된 쿨다운 상태: key = "{rule_id}|{host}|{anon_src}|{target_key}" -> (last_epoch, last_ts, suppressed)
    pub cooldowns: BTreeMap<String, (i64, String, u64)>,
    /// 마지막 워터마크(epoch 초)
    pub watermark: Option<i64>,
    /// 경보 시퀀스 연속성
    pub alert_seq: u64,
    /// DFIR 번들 해시 체인 연속성
    pub prev_bundle_hash: String,
    /// opt-in(--persist-anon-salt) 시에만 저장되는 익명화 솔트(기본 None)
    pub anon_salt: Option<String>,
    /// 결정적 eviction 누적 횟수
    pub state_evictions: u64,
}

impl Default for PersistentState {
    fn default() -> Self {
        PersistentState {
            buckets: BTreeMap::new(),
            cooldowns: BTreeMap::new(),
            watermark: None,
            alert_seq: 0,
            prev_bundle_hash: "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
            anon_salt: None,
            state_evictions: 0,
        }
    }
}

#[derive(Debug)]
pub enum LoadOutcome {
    Fresh,
    Loaded(PersistentState),
    Corrupted { warning: String },
}

/// 정렬된 타임스탬프 슬라이스에서 `[end_ts - window_secs, end_ts]` 범위의 이벤트 개수를 반환한다.
pub fn count_in_window(sorted_ts: &[i64], end_ts: i64, window_secs: i64) -> usize {
    if sorted_ts.is_empty() || window_secs < 0 {
        return 0;
    }
    let start_ts = end_ts.saturating_sub(window_secs);
    let lo = sorted_ts.partition_point(|&t| t < start_ts);
    let hi = sorted_ts.partition_point(|&t| t <= end_ts);
    hi.saturating_sub(lo)
}

/// 주어진 버킷에 특정 epoch 기준으로 `|t - ref_ts| <= window_secs` 인 이벤트가 존재하는지 확인한다.
pub fn has_within_window(sorted_ts: &[i64], ref_ts: i64, window_secs: i64) -> bool {
    if sorted_ts.is_empty() || window_secs < 0 {
        return false;
    }
    let lo_bound = ref_ts.saturating_sub(window_secs);
    let hi_bound = ref_ts.saturating_add(window_secs);
    let idx = sorted_ts.partition_point(|&t| t < lo_bound);
    matches!(sorted_ts.get(idx), Some(&t) if t <= hi_bound)
}

impl PersistentState {
    pub fn bucket_key(family: &str, host: &str, anon_src: &str) -> String {
        format!("{}|{}|{}", family, host, anon_src)
    }

    /// 버킷에 타임스탬프를 추가하고 정렬·상한 유지.
    pub fn record_bucket(
        &mut self,
        family: &str,
        host: &str,
        anon_src: &str,
        epoch: i64,
        max_buckets: usize,
    ) -> String {
        let key = Self::bucket_key(family, host, anon_src);
        let entry = self.buckets.entry(key.clone()).or_default();
        let pos = entry.partition_point(|&t| t <= epoch);
        entry.insert(pos, epoch);
        if entry.len() > MAX_TIMESTAMPS_PER_BUCKET {
            let excess = entry.len() - MAX_TIMESTAMPS_PER_BUCKET;
            entry.drain(0..excess);
        }
        self.enforce_bucket_cap(max_buckets.max(1));
        key
    }

    /// 만료된 타임스탬프와 빈 버킷을 정리한다.
    pub fn prune_expired(&mut self, watermark: i64, retention_secs: i64) {
        let cutoff = watermark.saturating_sub(retention_secs.max(0));
        let mut empty_keys = Vec::new();
        for (k, ts_list) in self.buckets.iter_mut() {
            let keep_from = ts_list.partition_point(|&t| t < cutoff);
            if keep_from > 0 {
                ts_list.drain(0..keep_from);
            }
            if ts_list.is_empty() {
                empty_keys.push(k.clone());
            }
        }
        for k in empty_keys {
            self.buckets.remove(&k);
        }
        let cd_cutoff = watermark.saturating_sub(retention_secs.max(0));
        let stale_cds: Vec<String> = self
            .cooldowns
            .iter()
            .filter(|(_, (ep, _, _))| *ep < cd_cutoff)
            .map(|(k, _)| k.clone())
            .collect();
        for k in stale_cds {
            self.cooldowns.remove(&k);
        }
    }

    /// 메모리 상한: 버킷 수가 max_buckets 를 초과하면 가장 오래된 버킷부터 결정적으로 제거한다.
    pub fn enforce_bucket_cap(&mut self, max_buckets: usize) {
        while self.buckets.len() > max_buckets {
            if !self.evict_oldest_bucket() {
                break;
            }
        }
    }

    /// 가장 오래된 최신 타임스탬프(동률이면 사전순 최소 키)를 가진 버킷 1개를 결정적으로 제거한다.
    pub fn evict_oldest_bucket(&mut self) -> bool {
        let victim = self
            .buckets
            .iter()
            .map(|(k, v)| (v.last().copied().unwrap_or(i64::MIN), k.as_str()))
            .min()
            .map(|(_, k)| k.to_string());
        if let Some(k) = victim {
            self.buckets.remove(&k);
            self.state_evictions += 1;
            true
        } else {
            false
        }
    }

    /// 오래된 버킷 n개를 일괄 제거한다(대량 초과 시 고속 수렴용).
    fn evict_oldest_buckets_batch(&mut self, count: usize) -> usize {
        if self.buckets.is_empty() || count == 0 {
            return 0;
        }
        let mut ranked: Vec<(i64, String)> = self
            .buckets
            .iter()
            .map(|(k, v)| (v.last().copied().unwrap_or(i64::MIN), k.clone()))
            .collect();
        ranked.sort();
        let n = count.min(ranked.len());
        for (_, k) in ranked.into_iter().take(n) {
            self.buckets.remove(&k);
            self.state_evictions += 1;
        }
        n
    }

    fn evict_oldest_cooldown(&mut self) -> bool {
        let victim = self
            .cooldowns
            .iter()
            .map(|(k, (ep, _, _))| (*ep, k.as_str()))
            .min()
            .map(|(_, k)| k.to_string());
        if let Some(k) = victim {
            self.cooldowns.remove(&k);
            self.state_evictions += 1;
            true
        } else {
            false
        }
    }

    pub fn to_payload_json(&self) -> Json {
        let bucket_entries: Vec<(String, Json)> = self
            .buckets
            .iter()
            .map(|(k, v)| {
                let arr = Json::Array(v.iter().map(|&t| Json::Int(t as i128)).collect());
                (k.clone(), arr)
            })
            .collect();

        let cd_entries: Vec<(String, Json)> = self
            .cooldowns
            .iter()
            .map(|(k, (ep, ts, sup))| {
                (
                    k.clone(),
                    json::obj(vec![
                        ("last_epoch", Json::Int(*ep as i128)),
                        ("last_ts", Json::Str(ts.clone())),
                        ("suppressed", Json::Int(*sup as i128)),
                    ]),
                )
            })
            .collect();

        json::obj(vec![
            ("buckets", Json::Object(bucket_entries)),
            ("cooldowns", Json::Object(cd_entries)),
            (
                "watermark",
                self.watermark.map(|w| Json::Int(w as i128)).unwrap_or(Json::Null),
            ),
            ("alert_seq", Json::Int(self.alert_seq as i128)),
            ("prev_bundle_hash", Json::Str(self.prev_bundle_hash.clone())),
            (
                "anon_salt",
                self.anon_salt.clone().map(Json::Str).unwrap_or(Json::Null),
            ),
            ("state_evictions", Json::Int(self.state_evictions as i128)),
        ])
    }

    pub fn from_payload_json(payload: &Json) -> Result<Self, String> {
        let mut st = PersistentState::default();

        match payload.get("buckets") {
            Some(Json::Object(entries)) => {
                for (k, v) in entries {
                    let arr = match v {
                        Json::Array(a) => a,
                        _ => return Err(format!("buckets[{}] 가 배열이 아닙니다.", k)),
                    };
                    let mut ts_list = Vec::with_capacity(arr.len().min(MAX_TIMESTAMPS_PER_BUCKET));
                    for item in arr {
                        match item {
                            Json::Int(n) => ts_list.push(*n as i64),
                            _ => return Err(format!("buckets[{}] 에 정수가 아닌 값이 있습니다.", k)),
                        }
                    }
                    ts_list.sort_unstable();
                    if ts_list.len() > MAX_TIMESTAMPS_PER_BUCKET {
                        let excess = ts_list.len() - MAX_TIMESTAMPS_PER_BUCKET;
                        ts_list.drain(0..excess);
                    }
                    if !ts_list.is_empty() {
                        st.buckets.insert(k.clone(), ts_list);
                    }
                }
            }
            Some(_) => return Err("buckets 필드가 객체가 아닙니다.".into()),
            None => {}
        }

        match payload.get("cooldowns") {
            Some(Json::Object(entries)) => {
                for (k, v) in entries {
                    let ep = match v.get("last_epoch") {
                        Some(Json::Int(n)) => *n as i64,
                        _ => return Err(format!("cooldowns[{}].last_epoch 오류", k)),
                    };
                    let ts = match v.get("last_ts") {
                        Some(Json::Str(s)) => s.clone(),
                        _ => String::new(),
                    };
                    let sup = match v.get("suppressed") {
                        Some(Json::Int(n)) if *n >= 0 => *n as u64,
                        _ => 0,
                    };
                    st.cooldowns.insert(k.clone(), (ep, ts, sup));
                }
            }
            Some(_) => return Err("cooldowns 필드가 객체가 아닙니다.".into()),
            None => {}
        }

        st.watermark = match payload.get("watermark") {
            Some(Json::Int(n)) => Some(*n as i64),
            Some(Json::Null) | None => None,
            _ => return Err("watermark 필드 형식 오류".into()),
        };

        st.alert_seq = match payload.get("alert_seq") {
            Some(Json::Int(n)) if *n >= 0 => *n as u64,
            None => 0,
            _ => return Err("alert_seq 필드 형식 오류".into()),
        };

        if let Some(Json::Str(h)) = payload.get("prev_bundle_hash") {
            if h.len() == 64 {
                st.prev_bundle_hash = h.clone();
            }
        }

        st.anon_salt = match payload.get("anon_salt") {
            Some(Json::Str(s)) if !s.is_empty() => Some(s.clone()),
            Some(Json::Null) | None => None,
            _ => return Err("anon_salt 필드 형식 오류".into()),
        };

        st.state_evictions = match payload.get("state_evictions") {
            Some(Json::Int(n)) if *n >= 0 => *n as u64,
            _ => 0,
        };

        Ok(st)
    }

    fn serialize_envelope(&self, saved_at_utc: &str) -> String {
        let payload = self.to_payload_json();
        let payload_str = json::dumps(&payload);
        let digest = sha256_hex(payload_str.as_bytes());
        let env = json::obj(vec![
            ("schema", Json::Str(STATE_SCHEMA.into())),
            ("version", Json::Int(STATE_VERSION)),
            ("saved_at_utc", Json::Str(saved_at_utc.into())),
            ("payload_sha256", Json::Str(digest)),
            ("payload", payload),
        ]);
        json::dumps(&env)
    }

    /// 상태 파일을 max_state_bytes 이하로 유지하며 원자적으로 저장한다.
    pub fn save_atomic(
        &mut self,
        path: &Path,
        max_state_bytes: usize,
        saved_at_utc: &str,
    ) -> Result<usize, String> {
        let mut serialized = self.serialize_envelope(saved_at_utc);
        while serialized.len() > max_state_bytes {
            if !self.buckets.is_empty() {
                if serialized.len() > max_state_bytes.saturating_mul(2) && self.buckets.len() > 8 {
                    let drop_n = (self.buckets.len() / 4).max(1);
                    self.evict_oldest_buckets_batch(drop_n);
                } else {
                    self.evict_oldest_bucket();
                }
            } else if !self.cooldowns.is_empty() {
                self.evict_oldest_cooldown();
            } else {
                return Err(format!(
                    "상태 파일 상한({} bytes)이 최소 봉투 크기({} bytes)보다 작아 저장할 수 없습니다.",
                    max_state_bytes,
                    serialized.len()
                ));
            }
            serialized = self.serialize_envelope(saved_at_utc);
        }

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("상태 디렉터리 생성 실패 {}: {}", parent.display(), e))?;
            }
        }

        let nonce = TMP_NONCE.fetch_add(1, Ordering::Relaxed);
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("artex_state.json");
        let tmp_name = format!(".{}.tmp.{}.{}", file_name, std::process::id(), nonce);
        let tmp_path = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.join(&tmp_name),
            _ => Path::new(&tmp_name).to_path_buf(),
        };

        let write_res = (|| -> Result<(), String> {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)
                .map_err(|e| format!("임시 상태 파일 열기 실패 {}: {}", tmp_path.display(), e))?;
            set_private_mode(&tmp_path);
            f.write_all(serialized.as_bytes())
                .map_err(|e| format!("임시 상태 파일 쓰기 실패 {}: {}", tmp_path.display(), e))?;
            f.sync_all()
                .map_err(|e| format!("임시 상태 파일 sync_all 실패 {}: {}", tmp_path.display(), e))?;
            Ok(())
        })();

        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "상태 파일 원자적 교체(rename) 실패 {} -> {}: {}",
                tmp_path.display(),
                path.display(),
                e
            ));
        }
        set_private_mode(path);
        Ok(serialized.len())
    }
}

/// 상태 파일을 로드하고 체크섬을 검증한다. 손상 시 크래시 없이 Corrupted 경고를 반환한다.
pub fn load_or_recover(path: &Path) -> LoadOutcome {
    if !path.exists() {
        return LoadOutcome::Fresh;
    }
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            return LoadOutcome::Corrupted {
                warning: format!("상태 파일 읽기 실패({}): {} — 안전 초기화합니다.", path.display(), e),
            };
        }
    };
    let text = match std::str::from_utf8(&bytes) {
        Ok(t) => t,
        Err(_) => {
            return LoadOutcome::Corrupted {
                warning: format!("상태 파일 UTF-8 손상({}) — 안전 초기화합니다.", path.display()),
            };
        }
    };
    let doc = match json::parse(text) {
        Ok(d @ Json::Object(_)) => d,
        Ok(_) => {
            return LoadOutcome::Corrupted {
                warning: format!("상태 파일 루트가 JSON 객체가 아님({}) — 안전 초기화합니다.", path.display()),
            };
        }
        Err(e) => {
            return LoadOutcome::Corrupted {
                warning: format!("상태 파일 JSON 파싱 실패({}): {} — 안전 초기화합니다.", path.display(), e),
            };
        }
    };

    let schema = match doc.get("schema") {
        Some(Json::Str(s)) => s.as_str(),
        _ => "",
    };
    if schema != STATE_SCHEMA {
        return LoadOutcome::Corrupted {
            warning: format!(
                "상태 파일 스키마 불일치(기대 {}, 실제 {:?}) — 안전 초기화합니다.",
                STATE_SCHEMA, schema
            ),
        };
    }

    let version = match doc.get("version") {
        Some(Json::Int(v)) => *v,
        _ => -1,
    };
    if version != STATE_VERSION {
        return LoadOutcome::Corrupted {
            warning: format!(
                "상태 파일 버전 불일치(기대 {}, 실제 {}) — 안전 초기화합니다.",
                STATE_VERSION, version
            ),
        };
    }

    let expected_sha = match doc.get("payload_sha256") {
        Some(Json::Str(s)) if s.len() == 64 => s.as_str(),
        _ => {
            return LoadOutcome::Corrupted {
                warning: "상태 파일 payload_sha256 헤더 누락 또는 형식 오류 — 안전 초기화합니다.".into(),
            };
        }
    };

    let payload = match doc.get("payload") {
        Some(p @ Json::Object(_)) => p,
        _ => {
            return LoadOutcome::Corrupted {
                warning: "상태 파일 payload 객체 누락 — 안전 초기화합니다.".into(),
            };
        }
    };

    let actual_sha = sha256_hex(json::dumps(payload).as_bytes());
    if !constant_time_eq(expected_sha.as_bytes(), actual_sha.as_bytes()) {
        return LoadOutcome::Corrupted {
            warning: "상태 파일 SHA-256 무결성 체크섬 불일치(손상/변조 의심) — 안전 초기화합니다.".into(),
        };
    }

    match PersistentState::from_payload_json(payload) {
        Ok(st) => LoadOutcome::Loaded(st),
        Err(e) => LoadOutcome::Corrupted {
            warning: format!("상태 파일 payload 역직렬화 오류({}): {} — 안전 초기화합니다.", path.display(), e),
        },
    }
}

fn set_private_mode(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn tmp_state_path(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("artex_state_test_{}_{}", std::process::id(), name));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.join("state.json")
    }

    #[test]
    fn atomic_save_and_load_roundtrip() {
        let p = tmp_state_path("roundtrip");
        let mut st = PersistentState::default();
        st.record_bucket("R02", "bastion-01", "anon:0123456789abcdef", 1_700_000_000, 100);
        st.record_bucket("R02", "bastion-01", "anon:0123456789abcdef", 1_700_007_200, 100);
        st.watermark = Some(1_700_007_200);
        st.alert_seq = 7;

        let written = st.save_atomic(&p, DEFAULT_MAX_STATE_BYTES, "2026-12-25T00:00:00Z").unwrap();
        assert!(written > 100);
        assert!(p.exists());

        match load_or_recover(&p) {
            LoadOutcome::Loaded(loaded) => {
                assert_eq!(loaded.alert_seq, 7);
                assert_eq!(loaded.watermark, Some(1_700_007_200));
                let key = PersistentState::bucket_key("R02", "bastion-01", "anon:0123456789abcdef");
                assert_eq!(loaded.buckets.get(&key).unwrap().len(), 2);
            }
            other => panic!("expected Loaded, got {:?}", other),
        }
        let _ = fs::remove_dir_all(p.parent().unwrap());
    }

    #[test]
    fn corrupted_and_tampered_state_recovers_safely() {
        let p = tmp_state_path("corrupt");
        let mut st = PersistentState::default();
        st.record_bucket("R12", "cloud-01", "anon:abcdef0123456789", 1_700_000_000, 100);
        st.save_atomic(&p, DEFAULT_MAX_STATE_BYTES, "2026-12-25T00:00:00Z").unwrap();

        // 1바이트 변조
        let mut content = fs::read_to_string(&p).unwrap();
        content = content.replacen("cloud-01", "cloud-02", 1);
        fs::write(&p, content).unwrap();
        assert!(matches!(load_or_recover(&p), LoadOutcome::Corrupted { .. }));

        // 완전 깨진 JSON
        fs::write(&p, "{truncated").unwrap();
        assert!(matches!(load_or_recover(&p), LoadOutcome::Corrupted { .. }));

        let _ = fs::remove_dir_all(p.parent().unwrap());
    }

    #[test]
    fn disk_cap_evicts_oldest_buckets_deterministically() {
        let p = tmp_state_path("cap");
        let mut st = PersistentState::default();
        for i in 0..40 {
            let anon = format!("anon:{:016x}", i);
            let ep = 1_700_000_000 + (i as i64) * 3600;
            st.record_bucket("R02", "host-01", &anon, ep, 1000);
        }
        let cap = 1_500;
        let written = st.save_atomic(&p, cap, "2026-12-25T00:00:00Z").unwrap();
        assert!(written <= cap, "written {} > cap {}", written, cap);
        assert!(st.state_evictions > 0);
        // 최신 버킷(i=39)은 살아있고 가장 오래된 버킷(i=0)은 eviction 되어야 한다.
        let oldest = PersistentState::bucket_key("R02", "host-01", &format!("anon:{:016x}", 0));
        let newest = PersistentState::bucket_key("R02", "host-01", &format!("anon:{:016x}", 39));
        assert!(!st.buckets.contains_key(&oldest));
        assert!(st.buckets.contains_key(&newest));

        let _ = fs::remove_dir_all(p.parent().unwrap());
    }
}
