#![allow(dead_code)]
//! 원자적 저장 기반 로컬 JSON 원장 (Python `leakledger/db.py` LedgerDB와 동일한 레코드 구조·동작).
//!
//! - 저장: 같은 디렉터리의 임시 파일(권한 0600)에 기록 → fsync → `rename`으로 교체(원자적).
//! - 외부 통신 0건. 저장 전 기관명·유출 항목·메모에 민감 패턴 자동 마스킹.
//! - 유출장부 개인 원장 전용이며 피해 금액·과징금·신고 의무 추정 기능은 포함하지 않는다.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json::{self, Json};
use crate::masking::{mask_sensitive_text, sanitize_record_strings};

pub const DEFAULT_CHECKLIST_ITEMS: [(&str, &str, &str); 5] = [
    ("pw_change", "오늘", "공식 사이트/앱 직접 접속 후 비밀번호 변경(재사용 금지)"),
    ("mfa_enable", "오늘", "2단계 인증(OTP·패스키) 활성화 및 기존 로그인 세션 종료"),
    ("smishing_guard", "이번 주", "유출 안내 사칭 문자·전화 링크 클릭 금지(S2 확인)"),
    ("kidc_check", "이번 주", "털린 내 정보 찾기(kidc.eprivacy.go.kr) 본인 직접 조회"),
    ("msafer_check", "30일 이내", "M-Safer(msafer.or.kr) 명의도용 통신 가입 조회·제한 검토"),
];

pub const ALLOWED_LEAKED_FIELDS: [&str; 9] = [
    "아이디",
    "이메일",
    "비밀번호",
    "전화번호",
    "주소",
    "생년월일",
    "결제·카드 정보(포함 여부만 표시)",
    "주민등록번호(포함 여부만 표시)",
    "기타",
];

pub const EXPORT_NOTICE: &str = "로컬 기기 내보내기 파일입니다. 민감 정보 보호를 위해 타인과 공유하지 마세요.";

#[derive(Debug, Clone)]
pub struct Incident {
    pub id: i64,
    pub organization: String,
    pub leaked_items: Vec<String>,
    pub noticed_at: String,
    /// DEFAULT_CHECKLIST_ITEMS 순서 유지.
    pub checklist: Vec<(String, bool)>,
    pub memo: String,
    pub status: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum LedgerError {
    Value(String),
    NotFound(String),
    Io(String),
}

impl std::fmt::Display for LedgerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LedgerError::Value(s) | LedgerError::NotFound(s) | LedgerError::Io(s) => write!(f, "{}", s),
        }
    }
}

// ---------- KST 시각 (UTC+9, 외부 크레이트 없이 계산) ----------

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    // Howard Hinnant의 civil_from_days 알고리즘
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn format_kst(epoch_secs: i64) -> String {
    let t = epoch_secs + 9 * 3600;
    let days = t.div_euclid(86_400);
    let rem = t.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}+09:00",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

pub fn now_kst_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    format_kst(secs)
}

// ---------- 레코드 직렬화 ----------

impl Incident {
    pub fn progress(&self) -> String {
        let done = self.checklist.iter().filter(|(_, v)| *v).count();
        format!("{}/{}", done, self.checklist.len())
    }

    /// Python `_row_to_dict`와 동일한 키 순서.
    pub fn to_json(&self) -> Json {
        json::obj(vec![
            ("id", Json::Int(self.id as i128)),
            ("organization", json::s(self.organization.clone())),
            ("leaked_items", json::arr_str(&self.leaked_items)),
            ("noticed_at", json::s(self.noticed_at.clone())),
            (
                "checklist",
                Json::Object(self.checklist.iter().map(|(k, v)| (k.clone(), Json::Bool(*v))).collect()),
            ),
            ("progress", json::s(self.progress())),
            ("memo", json::s(self.memo.clone())),
            ("status", json::s(self.status.clone())),
            ("created_at", json::s(self.created_at.clone())),
            ("updated_at", json::s(self.updated_at.clone())),
        ])
    }

    /// 내보내기용: 모든 텍스트 필드 마스킹 재적용.
    pub fn to_export_json(&self) -> Json {
        sanitize_record_strings(&self.to_json())
    }

    fn from_json(v: &Json) -> Option<Incident> {
        let get_s = |k: &str| match v.get(k) {
            Some(Json::Str(s)) => s.clone(),
            _ => String::new(),
        };
        let id = match v.get("id") {
            Some(Json::Int(i)) => *i as i64,
            _ => return None,
        };
        let leaked_items = match v.get("leaked_items") {
            Some(Json::Array(a)) => a
                .iter()
                .map(|x| match x {
                    Json::Str(s) => s.clone(),
                    other => other.py_str(),
                })
                .collect(),
            _ => Vec::new(),
        };
        let stored = v.get("checklist");
        let checklist = DEFAULT_CHECKLIST_ITEMS
            .iter()
            .map(|(k, _, _)| {
                let val = matches!(stored.and_then(|c| c.get(k)), Some(Json::Bool(true)));
                (k.to_string(), val)
            })
            .collect();
        let status = {
            let s = get_s("status");
            if s.is_empty() { "open".to_string() } else { s }
        };
        Some(Incident {
            id,
            organization: get_s("organization"),
            leaked_items,
            noticed_at: get_s("noticed_at"),
            checklist,
            memo: get_s("memo"),
            status,
            created_at: get_s("created_at"),
            updated_at: get_s("updated_at"),
        })
    }
}

// ---------- 원장 ----------

pub struct Ledger {
    pub path: PathBuf,
    incidents: Vec<Incident>,
    next_id: i64,
}

fn py_strip(s: &str) -> &str {
    s.trim()
}

impl Ledger {
    pub fn open(path: impl AsRef<Path>) -> Result<Ledger, LedgerError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| LedgerError::Io(format!("디렉터리 생성 실패: {}", e)))?;
            }
        }
        let mut ledger = Ledger { path, incidents: Vec::new(), next_id: 1 };
        if ledger.path.exists() {
            let text = fs::read_to_string(&ledger.path).map_err(|e| LedgerError::Io(format!("원장 읽기 실패: {}", e)))?;
            if !text.trim().is_empty() {
                let v = json::parse(&text).map_err(|e| LedgerError::Io(format!("원장 JSON 파싱 실패: {}", e)))?;
                if let Some(Json::Array(arr)) = v.get("incidents") {
                    for item in arr {
                        if let Some(inc) = Incident::from_json(item) {
                            ledger.incidents.push(inc);
                        }
                    }
                }
                ledger.next_id = match v.get("next_id") {
                    Some(Json::Int(n)) => *n as i64,
                    _ => ledger.incidents.iter().map(|i| i.id).max().unwrap_or(0) + 1,
                };
            }
        }
        Ok(ledger)
    }

    fn persist(&self) -> Result<(), LedgerError> {
        let doc = json::obj(vec![
            ("format", json::s("leakledger-rs-json-ledger")),
            ("version", Json::Int(1)),
            ("next_id", Json::Int(self.next_id as i128)),
            ("incidents", Json::Array(self.incidents.iter().map(|i| i.to_json()).collect())),
        ]);
        let text = json::dumps_pretty(&doc);
        atomic_write(&self.path, text.as_bytes()).map_err(|e| LedgerError::Io(format!("원장 저장 실패: {}", e)))
    }

    pub fn add_incident(
        &mut self,
        organization: &str,
        leaked_items: &[String],
        noticed_at: Option<&str>,
        memo: &str,
    ) -> Result<Incident, LedgerError> {
        let org = mask_sensitive_text(py_strip(organization));
        if org.is_empty() {
            return Err(LedgerError::Value("피해 기관/서비스 이름은 비워둘 수 없습니다.".to_string()));
        }
        let mut items: Vec<String> = leaked_items
            .iter()
            .filter(|i| !py_strip(i).is_empty())
            .map(|i| mask_sensitive_text(py_strip(i)))
            .collect();
        if items.is_empty() {
            items.push("안내 항목 미상".to_string());
        }
        let noticed = match noticed_at {
            Some(n) => py_strip(n).to_string(),
            None => now_kst_iso(),
        };
        let safe_memo = mask_sensitive_text(py_strip(memo));
        let ts = now_kst_iso();
        let inc = Incident {
            id: self.next_id,
            organization: org,
            leaked_items: items,
            noticed_at: noticed,
            checklist: DEFAULT_CHECKLIST_ITEMS.iter().map(|(k, _, _)| (k.to_string(), false)).collect(),
            memo: safe_memo,
            status: "open".to_string(),
            created_at: ts.clone(),
            updated_at: ts,
        };
        self.next_id += 1;
        self.incidents.push(inc.clone());
        if let Err(e) = self.persist() {
            self.incidents.pop();
            self.next_id -= 1;
            return Err(e);
        }
        Ok(inc)
    }

    pub fn get_incident(&self, id: i64) -> Option<&Incident> {
        self.incidents.iter().find(|i| i.id == id)
    }

    /// Python `list_incidents`: id 내림차순.
    pub fn list_incidents(&self, status: Option<&str>) -> Vec<Incident> {
        let mut v: Vec<Incident> = self
            .incidents
            .iter()
            .filter(|i| status.map(|s| i.status == s).unwrap_or(true))
            .cloned()
            .collect();
        v.sort_by(|a, b| b.id.cmp(&a.id));
        v
    }

    /// 기관명·유출 항목·메모 부분 일치 검색(대소문자 무시).
    pub fn search(&self, query: &str, status: Option<&str>) -> Vec<Incident> {
        let q = query.trim().to_lowercase();
        self.list_incidents(status)
            .into_iter()
            .filter(|i| {
                if q.is_empty() {
                    return true;
                }
                let hay = format!("{} {} {}", i.organization, i.leaked_items.join(" "), i.memo).to_lowercase();
                hay.contains(&q)
            })
            .collect()
    }

    pub fn update_check(&mut self, id: i64, key: &str, done: bool) -> Result<Incident, LedgerError> {
        let idx = match self.incidents.iter().position(|i| i.id == id) {
            Some(i) => i,
            None => return Err(LedgerError::NotFound(format!("사건 ID {}를 찾을 수 없습니다.", id))),
        };
        let before = self.incidents[idx].clone();
        {
            let inc = &mut self.incidents[idx];
            match inc.checklist.iter_mut().find(|(k, _)| k == key) {
                Some(slot) => slot.1 = done,
                None => return Err(LedgerError::Value(format!("알 수 없는 체크 항목입니다: {}", key))),
            }
            inc.status = if inc.checklist.iter().all(|(_, v)| *v) { "done" } else { "open" }.to_string();
            inc.updated_at = now_kst_iso();
        }
        if let Err(e) = self.persist() {
            self.incidents[idx] = before;
            return Err(e);
        }
        Ok(self.incidents[idx].clone())
    }

    /// 조치 토글: key가 있으면 해당 체크 항목을 반전, 없으면 전체 완료 ↔ 미완료 전환.
    pub fn toggle(&mut self, id: i64, key: Option<&str>) -> Result<Incident, LedgerError> {
        let inc = match self.get_incident(id) {
            Some(i) => i.clone(),
            None => return Err(LedgerError::NotFound(format!("사건 ID {}를 찾을 수 없습니다.", id))),
        };
        match key {
            Some(k) => {
                let cur = inc
                    .checklist
                    .iter()
                    .find(|(ck, _)| ck == k)
                    .map(|(_, v)| *v)
                    .ok_or_else(|| LedgerError::Value(format!("알 수 없는 체크 항목입니다: {}", k)))?;
                self.update_check(id, k, !cur)
            }
            None => {
                let target = inc.status != "done";
                let mut last = inc.clone();
                for (k, _, _) in DEFAULT_CHECKLIST_ITEMS.iter() {
                    last = self.update_check(id, k, target)?;
                }
                Ok(last)
            }
        }
    }

    pub fn delete_incident(&mut self, id: i64) -> Result<bool, LedgerError> {
        let before = self.incidents.len();
        self.incidents.retain(|i| i.id != id);
        let removed = self.incidents.len() != before;
        if removed {
            self.persist()?;
        }
        Ok(removed)
    }

    pub fn export_json(&self) -> String {
        let doc = json::obj(vec![
            ("exported_at", json::s(now_kst_iso())),
            ("notice", json::s(EXPORT_NOTICE)),
            ("incidents", Json::Array(self.list_incidents(None).iter().map(|i| i.to_export_json()).collect())),
        ]);
        json::dumps_pretty(&doc)
    }

    pub fn export_csv(&self) -> String {
        let mut out = String::new();
        csv_row(
            &mut out,
            &["id", "organization", "leaked_items", "noticed_at", "progress", "status", "memo", "updated_at"]
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>(),
        );
        for rec in self.list_incidents(None) {
            let safe = match rec.to_export_json() {
                Json::Object(o) => o,
                _ => Vec::new(),
            };
            let get = |k: &str| -> String {
                match safe.iter().find(|(kk, _)| kk == k).map(|(_, v)| v) {
                    Some(Json::Str(s)) => s.clone(),
                    Some(Json::Int(i)) => i.to_string(),
                    Some(Json::Array(a)) => a
                        .iter()
                        .map(|x| match x {
                            Json::Str(s) => s.clone(),
                            o => o.py_str(),
                        })
                        .collect::<Vec<_>>()
                        .join("; "),
                    Some(o) => o.py_str(),
                    None => String::new(),
                }
            };
            csv_row(
                &mut out,
                &[
                    get("id"),
                    get("organization"),
                    get("leaked_items"),
                    get("noticed_at"),
                    get("progress"),
                    get("status"),
                    get("memo"),
                    get("updated_at"),
                ],
            );
        }
        out
    }
}

/// Python `csv.writer` 기본 규칙(excel dialect): 구분자·따옴표·CR/LF 포함 시 따옴표로 감싸고 내부 따옴표는 이중화, 줄끝 \r\n.
fn csv_field(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\r') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn csv_row(out: &mut String, fields: &[String]) {
    let line: Vec<String> = fields.iter().map(|f| csv_field(f)).collect();
    out.push_str(&line.join(","));
    out.push_str("\r\n");
}

/// 임시 파일을 대상 경로로 교체한다.
///
/// - Unix: `rename(2)`가 기존 파일을 원자적으로 교체한다.
/// - Windows: Rust 표준 `fs::rename`은 `MoveFileExW(MOVEFILE_REPLACE_EXISTING)`를 사용하므로
///   대상이 존재해도 교체된다. 다만 백신·인덱서 등이 대상 파일을 잠깐 열어 두면
///   `ERROR_ACCESS_DENIED`/`ERROR_SHARING_VIOLATION`이 날 수 있어 짧게 재시도한다.
///   그래도 실패하면 기존 원장을 지우지 않고 오류를 그대로 돌려준다(데이터 손실 방지).
fn replace_file(tmp: &Path, path: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        let mut attempt = 0;
        loop {
            match fs::rename(tmp, path) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    let transient = matches!(
                        e.kind(),
                        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AlreadyExists
                    ) || matches!(e.raw_os_error(), Some(5) | Some(32) | Some(33));
                    if !transient || attempt >= 10 {
                        return Err(e);
                    }
                    attempt += 1;
                    std::thread::sleep(std::time::Duration::from_millis(20 * attempt));
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        fs::rename(tmp, path)
    }
}

/// 임시 파일 작성 → 권한 0600 → fsync → rename.
pub fn atomic_write(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("."));
    let fname = path.file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_else(|| "ledger".to_string());
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let tmp = dir.join(format!(".{}.tmp-{}-{}", fname, std::process::id(), nanos));
    let write_result = (|| -> std::io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        replace_file(&tmp, path)?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("leakledger-rs-{}-{}-{}", name, std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn kst_format_known_epoch() {
        assert_eq!(format_kst(0), "1970-01-01T09:00:00+09:00");
        assert_eq!(format_kst(1_766_534_400), "2025-12-24T09:00:00+09:00");
    }

    #[test]
    fn crud_masking_persistence_and_export() {
        let d = tmpdir("crud");
        let p = d.join("ledger.json");
        let mut l = Ledger::open(&p).unwrap();
        let rec = l
            .add_incident("테스트쇼핑몰", &["이메일".into(), "전화번호".into()], Some("2026-12-24"), "담당자 010-9999-8888, user@example.org")
            .unwrap();
        assert_eq!(rec.id, 1);
        assert_eq!(rec.status, "open");
        assert!(rec.memo.contains("010-****-8888"));
        assert!(rec.memo.contains("us***@example.org"));
        assert_eq!(rec.progress(), "0/5");
        assert!(l.add_incident("   ", &[], None, "").is_err());
        for (k, _, _) in DEFAULT_CHECKLIST_ITEMS.iter() {
            l.update_check(1, k, true).unwrap();
        }
        assert_eq!(l.get_incident(1).unwrap().status, "done");
        // 재적재 후 유지
        let l2 = Ledger::open(&p).unwrap();
        assert_eq!(l2.list_incidents(None).len(), 1);
        assert_eq!(l2.get_incident(1).unwrap().status, "done");
        let ej = l2.export_json();
        let parsed = json::parse(&ej).unwrap();
        assert_eq!(parsed.get("incidents").map(|x| matches!(x, Json::Array(a) if a.len() == 1)), Some(true));
        assert!(ej.contains(EXPORT_NOTICE));
        let csv = l2.export_csv();
        assert!(csv.starts_with("id,organization,leaked_items,noticed_at,progress,status,memo,updated_at\r\n"));
        assert!(csv.contains("테스트쇼핑몰"));
        assert!(csv.contains("이메일; 전화번호"));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn atomic_write_sets_0600_and_leaves_no_temp() {
        let d = tmpdir("perm");
        let p = d.join("ledger.json");
        let mut l = Ledger::open(&p).unwrap();
        l.add_incident("기관", &["이메일".into()], None, "").unwrap();
        l.add_incident("기관2", &[], None, "").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let leftovers: Vec<_> = fs::read_dir(&d).unwrap().filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().contains(".tmp-")).collect();
        assert!(leftovers.is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn repeated_overwrite_replaces_existing_ledger() {
        // 대상 파일이 이미 있는 상태에서 여러 번 저장해도 교체가 성공해야 한다(Windows 포함).
        let d = tmpdir("overwrite");
        let p = d.join("ledger.json");
        let mut l = Ledger::open(&p).unwrap();
        for i in 0..5 {
            l.add_incident(&format!("기관{}", i), &["이메일".into()], None, "").unwrap();
        }
        drop(l);
        let l2 = Ledger::open(&p).unwrap();
        assert_eq!(l2.incidents.len(), 5);
        let leftovers: Vec<_> = fs::read_dir(&d).unwrap().filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().contains(".tmp-")).collect();
        assert!(leftovers.is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn toggle_search_and_delete() {
        let d = tmpdir("toggle");
        let mut l = Ledger::open(d.join("l.json")).unwrap();
        l.add_incident("Alpha Shop", &["이메일".into()], None, "메모").unwrap();
        l.add_incident("베타몰", &["전화번호".into()], None, "").unwrap();
        let r = l.toggle(1, Some("pw_change")).unwrap();
        assert_eq!(r.progress(), "1/5");
        let r = l.toggle(1, Some("pw_change")).unwrap();
        assert_eq!(r.progress(), "0/5");
        assert!(l.toggle(1, Some("nope")).is_err());
        let r = l.toggle(2, None).unwrap();
        assert_eq!(r.status, "done");
        assert_eq!(l.search("alpha", None).len(), 1);
        assert_eq!(l.search("전화번호", None)[0].id, 2);
        assert_eq!(l.list_incidents(None)[0].id, 2);
        assert!(matches!(l.update_check(99, "pw_change", true), Err(LedgerError::NotFound(_))));
        assert!(l.delete_incident(1).unwrap());
        assert!(!l.delete_incident(1).unwrap());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn csv_quoting() {
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_field("plain"), "plain");
    }
}
