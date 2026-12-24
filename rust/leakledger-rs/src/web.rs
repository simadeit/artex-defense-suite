//! 유출장부 로컬 웹 UI 서버 (std::net::TcpListener, 127.0.0.1 루프백 강제).
//!
//! - 외부 스크립트·CDN·폰트·API 호출 0건. UI는 Python `leakledger/web.py`와 동일한 한국어 화면(요약 카드 3종·진행률·4개 탭).
//! - 보안 헤더: CSP(default-src 'self' 'unsafe-inline' ...), X-Content-Type-Options: nosniff, X-Frame-Options: DENY,
//!   Referrer-Policy: no-referrer, Cache-Control: no-store.
//! - 화면 렌더링은 textContent 기반이며, 삽입되는 데이터 JSON의 '<'는 \u003c로 이스케이프한다.
//! - 엔드포인트: GET / · GET /health · GET/POST /api/records · POST /api/records/<id>/toggle · POST /api/smallbiz
//!   · GET /api/export?format=json|csv (Python 호환 별칭 /api/incidents, /api/export.json, /api/export.csv 포함).

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::guides::list_guides;
use crate::json::{self, Json};
use crate::smallbiz::{evaluate_smallbiz_qa, questions_json};
use crate::storage::{Ledger, LedgerError, ALLOWED_LEAKED_FIELDS, DEFAULT_CHECKLIST_ITEMS};

const UI_TEMPLATE: &str = include_str!("ui.html");
const MAX_BODY: usize = 65_536;
const MAX_HEADER_BYTES: usize = 16_384;

pub const CSP: &str = "default-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

pub fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

/// 127.0.0.1 등 루프백 주소 외 바인딩을 거부한다.
pub fn ensure_loopback(host: &str) -> Result<(), String> {
    if is_loopback_host(host) {
        Ok(())
    } else {
        Err(format!("로컬 웹 UI는 루프백(127.0.0.1)에만 바인딩할 수 있습니다: '{}'", host))
    }
}

pub fn render_index_html() -> String {
    let checklist = Json::Array(
        DEFAULT_CHECKLIST_ITEMS
            .iter()
            .map(|(k, w, l)| json::obj(vec![("key", json::s(*k)), ("when", json::s(*w)), ("label", json::s(*l))]))
            .collect(),
    );
    let fields = json::arr_str(&ALLOWED_LEAKED_FIELDS.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    let safe = |s: String| s.replace('<', "\u{003c}");
    UI_TEMPLATE
        .replace("__CHECKLIST__", &safe(json::dumps(&checklist)))
        .replace("__FIELDS__", &safe(json::dumps(&fields)))
        .replace("__GUIDES__", &safe(json::dumps(&list_guides())))
        .replace("__SB_QUESTIONS__", &safe(json::dumps(&questions_json())))
}

struct Request {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let h = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|x| u8::from_str_radix(x, 16).ok());
            if let Some(v) = h {
                out.push(v);
                i += 3;
                continue;
            }
        }
        if b[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(b[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn parse_query(q: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        m.insert(percent_decode(k), percent_decode(v));
    }
    m
}

enum ReadOutcome {
    Ok(Request),
    Bad(u16, &'static str),
    Closed,
}

fn read_request(stream: &mut TcpStream) -> ReadOutcome {
    let mut reader = BufReader::new(stream);
    let mut header_bytes = 0usize;
    let mut line = String::new();
    if reader.read_line(&mut line).unwrap_or(0) == 0 {
        return ReadOutcome::Closed;
    }
    let parts: Vec<&str> = line.trim_end().split(' ').collect();
    if parts.len() < 2 {
        return ReadOutcome::Bad(400, "bad_request");
    }
    let method = parts[0].to_string();
    let target = parts[1].to_string();
    let mut headers = HashMap::new();
    loop {
        let mut h = String::new();
        let n = match reader.read_line(&mut h) {
            Ok(n) => n,
            Err(_) => return ReadOutcome::Bad(400, "bad_request"),
        };
        if n == 0 {
            break;
        }
        header_bytes += n;
        if header_bytes > MAX_HEADER_BYTES {
            return ReadOutcome::Bad(431, "headers_too_large");
        }
        let t = h.trim_end_matches(['\r', '\n']);
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let len: usize = headers.get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
    let mut body = vec![0u8; len.min(MAX_BODY)];
    if !body.is_empty() && reader.read_exact(&mut body).is_err() {
        return ReadOutcome::Bad(400, "bad_request");
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), parse_query(q)),
        None => (target.clone(), HashMap::new()),
    };
    ReadOutcome::Ok(Request { method, path, query, headers, body })
}

struct Response {
    code: u16,
    body: Vec<u8>,
    content_type: String,
    extra: Vec<(String, String)>,
}

fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        431 => "Request Header Fields Too Large",
        _ => "OK",
    }
}

fn json_resp(code: u16, v: &Json) -> Response {
    Response {
        code,
        body: json::dumps(v).into_bytes(),
        content_type: "application/json; charset=utf-8".to_string(),
        extra: vec![],
    }
}

fn err_json(code: u16, msg: &str) -> Response {
    json_resp(code, &json::obj(vec![("error", json::s(msg))]))
}

fn write_response(stream: &mut TcpStream, r: &Response) {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n",
        r.code,
        reason(r.code),
        r.content_type,
        r.body.len()
    );
    head.push_str(&format!("Content-Security-Policy: {}\r\n", CSP));
    head.push_str("X-Content-Type-Options: nosniff\r\n");
    head.push_str("X-Frame-Options: DENY\r\n");
    head.push_str("Referrer-Policy: no-referrer\r\n");
    head.push_str("Cache-Control: no-store\r\n");
    for (k, v) in &r.extra {
        head.push_str(&format!("{}: {}\r\n", k, v));
    }
    head.push_str("Connection: close\r\nServer: LeakLedger-rs\r\n\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&r.body);
    let _ = stream.flush();
}

/// Host 헤더가 루프백이 아니면 거부(DNS rebinding 방지). 포트는 무시.
fn host_header_ok(h: Option<&String>) -> bool {
    match h {
        None => true,
        Some(v) => {
            let v = v.trim();
            let host = if v.starts_with('[') {
                v.split(']').next().unwrap_or("").trim_start_matches('[').to_string()
            } else {
                v.rsplit_once(':').map(|(a, _)| a.to_string()).unwrap_or_else(|| v.to_string())
            };
            is_loopback_host(&host)
        }
    }
}

fn ledger_err(e: LedgerError) -> Response {
    match e {
        LedgerError::NotFound(m) => err_json(404, &m),
        LedgerError::Value(m) => err_json(400, &m),
        LedgerError::Io(m) => err_json(500, &m),
    }
}

fn incidents_json(list: Vec<crate::storage::Incident>) -> Json {
    let arr = Json::Array(list.iter().map(|i| i.to_json()).collect());
    json::obj(vec![("records", arr.clone()), ("incidents", arr)])
}

fn route(req: &Request, ledger: &Arc<Mutex<Ledger>>, html: &[u8]) -> Response {
    if !host_header_ok(req.headers.get("host")) {
        return err_json(403, "loopback_host_required");
    }
    let path = req.path.as_str();
    match req.method.as_str() {
        "GET" | "HEAD" => {
            if path == "/" || path == "/index.html" {
                return Response { code: 200, body: html.to_vec(), content_type: "text/html; charset=utf-8".into(), extra: vec![] };
            }
            if path == "/health" {
                return json_resp(200, &json::obj(vec![
                    ("status", json::s("ok")),
                    ("service", json::s("leakledger-rs")),
                    ("binding", json::s("loopback-only")),
                ]));
            }
            if path == "/favicon.ico" {
                return Response { code: 204, body: vec![], content_type: "image/x-icon".into(), extra: vec![] };
            }
            if path == "/api/records" || path == "/api/incidents" {
                let l = ledger.lock().unwrap();
                let status = req.query.get("status").map(|s| s.as_str()).filter(|s| *s == "open" || *s == "done");
                let list = match req.query.get("q") {
                    Some(q) => l.search(q, status),
                    None => l.list_incidents(status),
                };
                return json_resp(200, &incidents_json(list));
            }
            if path == "/api/guides" {
                return json_resp(200, &json::obj(vec![("guides", list_guides())]));
            }
            if path == "/api/smallbiz/questions" {
                return json_resp(200, &json::obj(vec![("questions", questions_json())]));
            }
            let fmt: Option<String> = if path == "/api/export" {
                Some(req.query.get("format").cloned().unwrap_or_else(|| "json".to_string()))
            } else if path == "/api/export.json" {
                Some("json".to_string())
            } else if path == "/api/export.csv" {
                Some("csv".to_string())
            } else {
                None
            };
            if let Some(f) = fmt {
                let l = ledger.lock().unwrap();
                return match f.as_str() {
                    "json" => Response {
                        code: 200,
                        body: l.export_json().into_bytes(),
                        content_type: "application/json; charset=utf-8".into(),
                        extra: vec![("Content-Disposition".into(), "attachment; filename=\"leakledger-export.json\"".into())],
                    },
                    "csv" => Response {
                        code: 200,
                        body: format!("\u{feff}{}", l.export_csv()).into_bytes(),
                        content_type: "text/csv; charset=utf-8".into(),
                        extra: vec![("Content-Disposition".into(), "attachment; filename=\"leakledger-export.csv\"".into())],
                    },
                    _ => err_json(400, "unsupported_format"),
                };
            }
            err_json(404, "not_found")
        }
        "POST" => {
            let text = String::from_utf8_lossy(&req.body).to_string();
            let body = match json::parse(if text.trim().is_empty() { "{}" } else { &text }) {
                Ok(v) => v,
                Err(_) => return err_json(400, "invalid_json"),
            };
            if !matches!(body, Json::Object(_)) {
                return err_json(400, "invalid_json_object");
            }
            if path == "/api/records" || path == "/api/incidents" {
                let org = body.get("organization").map(|v| v.py_str()).unwrap_or_default();
                let items: Vec<String> = match body.get("leaked_items") {
                    Some(Json::Array(a)) => a.iter().map(|x| x.py_str()).collect(),
                    Some(Json::Str(s)) => s.split(',').map(|x| x.to_string()).collect(),
                    _ => vec![],
                };
                let noticed = match body.get("noticed_at") {
                    Some(Json::Str(s)) => Some(s.clone()),
                    _ => None,
                };
                let memo = body.get("memo").map(|v| v.py_str()).unwrap_or_default();
                let mut l = ledger.lock().unwrap();
                return match l.add_incident(&org, &items, noticed.as_deref(), &memo) {
                    Ok(rec) => json_resp(201, &rec.to_json()),
                    Err(e) => ledger_err(e),
                };
            }
            if path == "/api/smallbiz" {
                let mut answers = HashMap::new();
                if let Json::Object(o) = &body {
                    for (k, v) in o {
                        answers.insert(k.clone(), v.py_str());
                    }
                }
                return json_resp(200, &evaluate_smallbiz_qa(&answers).to_json());
            }
            let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
            if parts.len() == 4 && parts[0] == "api" && (parts[1] == "records" || parts[1] == "incidents") && (parts[3] == "toggle" || parts[3] == "check") {
                let id: i64 = match parts[2].parse() {
                    Ok(v) => v,
                    Err(_) => return err_json(400, "invalid_id"),
                };
                let key = body.get("key").map(|v| v.py_str());
                let done = match body.get("done") {
                    Some(Json::Bool(b)) => Some(*b),
                    Some(other) => Some(!matches!(other, Json::Null) && other.py_str() != "" && other.py_str() != "0" && other.py_str() != "False"),
                    None => None,
                };
                let mut l = ledger.lock().unwrap();
                let res = match (key, done) {
                    (Some(k), Some(d)) => l.update_check(id, &k, d),
                    (Some(k), None) => l.toggle(id, Some(&k)),
                    (None, _) => l.toggle(id, None),
                };
                return match res {
                    Ok(rec) => json_resp(200, &rec.to_json()),
                    Err(e) => ledger_err(e),
                };
            }
            err_json(404, "not_found")
        }
        _ => err_json(405, "method_not_allowed"),
    }
}

fn handle(mut stream: TcpStream, ledger: Arc<Mutex<Ledger>>, html: Arc<Vec<u8>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let resp = match read_request(&mut stream) {
        ReadOutcome::Ok(req) => route(&req, &ledger, &html),
        ReadOutcome::Bad(code, msg) => err_json(code, msg),
        ReadOutcome::Closed => return,
    };
    write_response(&mut stream, &resp);
}

/// 루프백 검사 후 리스너를 만든다.
pub fn bind(ledger_path: &std::path::Path, host: &str, port: u16) -> Result<(TcpListener, Arc<Mutex<Ledger>>), String> {
    ensure_loopback(host)?;
    let ledger = Ledger::open(ledger_path).map_err(|e| e.to_string())?;
    let bind_host = if host == "localhost" { "127.0.0.1" } else { host };
    let listener = TcpListener::bind((bind_host, port)).map_err(|e| format!("바인딩 실패: {}", e))?;
    Ok((listener, Arc::new(Mutex::new(ledger))))
}

pub fn serve_on(listener: TcpListener, ledger: Arc<Mutex<Ledger>>) {
    let html = Arc::new(render_index_html().into_bytes());
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                // 루프백 이외에서 들어온 연결은 차단
                if let Ok(peer) = s.peer_addr() {
                    if !peer.ip().is_loopback() {
                        continue;
                    }
                }
                let l = Arc::clone(&ledger);
                let h = Arc::clone(&html);
                thread::spawn(move || handle(s, l, h));
            }
            Err(_) => continue,
        }
    }
}

pub fn serve(ledger_path: &std::path::Path, host: &str, port: u16) -> Result<(), String> {
    let (listener, ledger) = bind(ledger_path, host, port)?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    println!("유출장부 로컬 웹 UI 실행 중: http://{} (루프백 전용 · 종료: Ctrl+C)", addr);
    let _ = std::io::stdout().flush();
    serve_on(listener, ledger);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_enforced() {
        assert!(ensure_loopback("127.0.0.1").is_ok());
        assert!(ensure_loopback("localhost").is_ok());
        assert!(ensure_loopback("::1").is_ok());
        assert!(ensure_loopback("0.0.0.0").is_err());
        assert!(ensure_loopback("192.168.0.10").is_err());
    }

    #[test]
    fn host_header_rebinding_guard() {
        assert!(host_header_ok(Some(&"127.0.0.1:8765".to_string())));
        assert!(host_header_ok(Some(&"localhost".to_string())));
        assert!(host_header_ok(Some(&"[::1]:8765".to_string())));
        assert!(!host_header_ok(Some(&"evil.example:8765".to_string())));
    }

    #[test]
    fn ui_has_no_external_assets_and_uses_textcontent() {
        let html = render_index_html();
        assert!(html.contains("유출장부 (LeakLedger)"));
        assert!(!html.contains("https://cdn"));
        assert!(!html.contains("fonts.googleapis"));
        assert!(!html.contains("__CHECKLIST__"));
        assert!(html.contains("textContent"));
        assert!(!html.contains("innerHTML"));
        for t in ["tab-ledger", "tab-guides", "tab-smallbiz", "tab-export", "stat-total"] {
            assert!(html.contains(t), "{}", t);
        }
    }

    #[test]
    fn query_parsing() {
        let q = parse_query("format=csv&q=%EB%A9%94%EB%AA%A8");
        assert_eq!(q.get("format").unwrap(), "csv");
        assert_eq!(q.get("q").unwrap(), "메모");
    }
}
