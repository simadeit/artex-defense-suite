//! 유출장부(LeakLedger) Rust 단일 바이너리 CLI.
//!
//! 서브커맨드: --version · add · list · check · export · guide · smallbiz · serve
//! (Python `leakledger/cli.py`와 동일한 옵션 체계, 원장은 로컬 JSON 파일)

mod guides;
mod json;
mod masking;
mod smallbiz;
mod storage;
mod web;

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::exit;

use storage::{Ledger, DEFAULT_CHECKLIST_ITEMS};

const VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "유출장부(LeakLedger) Rust 단일 바이너리 — 온디바이스 개인정보 유출 대응 원장 CLI

사용법: leakledger-rs [--data <원장 JSON 경로>] <명령> [옵션]

명령:
  add       유출 사건 1건 등록 (--org <기관명> --items <쉼표 구분> [--noticed <일시>] [--memo <메모>])
  list      등록된 유출 사건 목록 조회 ([--status open|done] [--search <검색어>])
  check     조치 체크 항목 완료/해제 (--id <ID> --key <키> [--undo])
  export    원장 내보내기(JSON/CSV) ([--format json|csv] [--out <파일>])
  guide     S1·S2·S3 공식 대응 가이드 보기 ([S1|S2|S3])
  smallbiz  영세기업 문답형 체크리스트(별도 모듈) ([--band ..] [--scope ..] [--logs ..] [--sensitive ..] [--shared-pw ..] [--backup ..])
  serve     로컬 웹 UI 실행 (기본 http://127.0.0.1:8765, [--host 127.0.0.1] [--port 8765])

공통 옵션:
  --data, --db <경로>   로컬 JSON 원장 경로 (기본: ~/.leakledger/ledger.json)
  --version             버전 출력
  -h, --help            도움말 출력
";

fn default_data_path() -> PathBuf {
    // Unix는 HOME, Windows(cmd/PowerShell)는 HOME이 없고 USERPROFILE을 쓰므로 순서대로 확인한다.
    let home = ["HOME", "USERPROFILE"]
        .iter()
        .filter_map(std::env::var_os)
        .find(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".leakledger").join("ledger.json")
}

struct Args {
    positional: Vec<String>,
    opts: HashMap<String, String>,
    flags: Vec<String>,
}

/// 단순 옵션 파서: --key value / --key=value / --flag
fn parse_opts(args: &[String], value_opts: &[&str], flag_opts: &[&str]) -> Result<Args, String> {
    let mut out = Args { positional: vec![], opts: HashMap::new(), flags: vec![] };
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if let Some(rest) = a.strip_prefix("--") {
            let (name, inline) = match rest.split_once('=') {
                Some((n, v)) => (n.to_string(), Some(v.to_string())),
                None => (rest.to_string(), None),
            };
            if flag_opts.contains(&name.as_str()) {
                if inline.is_some() {
                    return Err(format!("--{} 옵션은 값을 받지 않습니다.", name));
                }
                out.flags.push(name);
            } else if value_opts.contains(&name.as_str()) {
                let v = match inline {
                    Some(v) => v,
                    None => {
                        i += 1;
                        match args.get(i) {
                            Some(v) => v.clone(),
                            None => return Err(format!("--{} 옵션에 값이 필요합니다.", name)),
                        }
                    }
                };
                out.opts.insert(name, v);
            } else {
                return Err(format!("알 수 없는 옵션입니다: --{}", name));
            }
        } else {
            out.positional.push(a.clone());
        }
        i += 1;
    }
    Ok(out)
}

fn required<'a>(a: &'a Args, k: &str) -> Result<&'a str, String> {
    a.opts.get(k).map(|s| s.as_str()).ok_or_else(|| format!("필수 옵션 --{} 이(가) 없습니다.", k))
}

fn run() -> Result<i32, String> {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    if raw.iter().any(|a| a == "--version" || a == "-V") {
        println!("leakledger-rs {}", VERSION);
        return Ok(0);
    }
    if raw.is_empty() || raw.iter().any(|a| a == "--help" || a == "-h") {
        print!("{}", USAGE);
        return Ok(if raw.is_empty() { 1 } else { 0 });
    }

    // 전역 --data/--db 추출
    let mut data_path: Option<String> = None;
    let mut rest: Vec<String> = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        let a = &raw[i];
        if a == "--data" || a == "--db" {
            i += 1;
            data_path = Some(raw.get(i).cloned().ok_or_else(|| format!("{} 옵션에 경로가 필요합니다.", a))?);
        } else if let Some(v) = a.strip_prefix("--data=").or_else(|| a.strip_prefix("--db=")) {
            data_path = Some(v.to_string());
        } else {
            rest.push(a.clone());
        }
        i += 1;
    }
    let path = data_path.map(PathBuf::from).unwrap_or_else(default_data_path);
    let command = rest.first().cloned().ok_or_else(|| "명령이 필요합니다.".to_string())?;
    let tail = &rest[1..];

    match command.as_str() {
        "add" => {
            let a = parse_opts(tail, &["org", "items", "noticed", "memo"], &[])?;
            let org = required(&a, "org")?;
            let items_raw = required(&a, "items")?;
            let items: Vec<String> = items_raw.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
            let mut l = Ledger::open(&path).map_err(|e| e.to_string())?;
            let rec = l
                .add_incident(org, &items, a.opts.get("noticed").map(|s| s.as_str()), a.opts.get("memo").map(|s| s.as_str()).unwrap_or(""))
                .map_err(|e| e.to_string())?;
            println!("{}", json::dumps_pretty(&rec.to_json()));
            Ok(0)
        }
        "list" => {
            let a = parse_opts(tail, &["status", "search"], &[])?;
            let status = a.opts.get("status").map(|s| s.as_str());
            if let Some(s) = status {
                if s != "open" && s != "done" {
                    return Err(format!("--status 는 open 또는 done 이어야 합니다: {}", s));
                }
            }
            let l = Ledger::open(&path).map_err(|e| e.to_string())?;
            let list = match a.opts.get("search") {
                Some(q) => l.search(q, status),
                None => l.list_incidents(status),
            };
            println!("{}", json::dumps_pretty(&json::Json::Array(list.iter().map(|r| r.to_json()).collect())));
            Ok(0)
        }
        "check" => {
            let a = parse_opts(tail, &["id", "key"], &["undo"])?;
            let id: i64 = required(&a, "id")?.parse().map_err(|_| "--id 는 정수여야 합니다.".to_string())?;
            let key = required(&a, "key")?;
            if !DEFAULT_CHECKLIST_ITEMS.iter().any(|(k, _, _)| *k == key) {
                let keys: Vec<&str> = DEFAULT_CHECKLIST_ITEMS.iter().map(|(k, _, _)| *k).collect();
                return Err(format!("알 수 없는 체크 항목입니다: {} (가능: {})", key, keys.join(", ")));
            }
            let undo = a.flags.iter().any(|f| f == "undo");
            let mut l = Ledger::open(&path).map_err(|e| e.to_string())?;
            let rec = l.update_check(id, key, !undo).map_err(|e| e.to_string())?;
            println!("{}", json::dumps_pretty(&rec.to_json()));
            Ok(0)
        }
        "export" => {
            let a = parse_opts(tail, &["format", "out"], &[])?;
            let fmt = a.opts.get("format").map(|s| s.as_str()).unwrap_or("json");
            let l = Ledger::open(&path).map_err(|e| e.to_string())?;
            let data = match fmt {
                "json" => l.export_json(),
                "csv" => l.export_csv(),
                other => return Err(format!("--format 은 json 또는 csv 이어야 합니다: {}", other)),
            };
            match a.opts.get("out") {
                Some(out) => {
                    std::fs::write(out, data.as_bytes()).map_err(|e| format!("파일 쓰기 실패: {}", e))?;
                    println!("내보내기 완료: {}", out);
                }
                None => print!("{}", data),
            }
            Ok(0)
        }
        "guide" => {
            let a = parse_opts(tail, &[], &[])?;
            let out = match a.positional.first() {
                Some(id) => guides::get_guide(id)?.to_json(),
                None => guides::list_guides(),
            };
            println!("{}", json::dumps_pretty(&out));
            Ok(0)
        }
        "smallbiz" => {
            let a = parse_opts(tail, &["band", "scope", "logs", "sensitive", "shared-pw", "backup"], &[])?;
            let mut answers = HashMap::new();
            let pairs = [
                ("band", "customer_records_band", "100_to_1000"),
                ("scope", "exposure_scope", "part_of_files"),
                ("logs", "has_access_logs", "no"),
                ("sensitive", "sensitive_fields_present", "unknown"),
                ("shared-pw", "shared_admin_password", "yes"),
                ("backup", "backup_available", "no"),
            ];
            for (opt, key, default) in pairs {
                answers.insert(key.to_string(), a.opts.get(opt).cloned().unwrap_or_else(|| default.to_string()));
            }
            let res = smallbiz::evaluate_smallbiz_qa(&answers);
            println!("{}", json::dumps_pretty(&res.to_json()));
            Ok(0)
        }
        "serve" => {
            let a = parse_opts(tail, &["host", "port"], &[])?;
            let host = a.opts.get("host").map(|s| s.as_str()).unwrap_or("127.0.0.1");
            let port: u16 = match a.opts.get("port") {
                Some(p) => p.parse().map_err(|_| format!("--port 는 0~65535 정수여야 합니다: {}", p))?,
                None => 8765,
            };
            web::ensure_loopback(host)?;
            web::serve(&path, host, port)?;
            Ok(0)
        }
        other => Err(format!("알 수 없는 명령입니다: {} (--help 참고)", other)),
    }
}

fn main() {
    match run() {
        Ok(code) => exit(code),
        Err(e) => {
            eprintln!("오류: {}", e);
            exit(2);
        }
    }
}
