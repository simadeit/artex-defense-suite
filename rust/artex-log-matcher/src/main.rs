//! artex-log-matcher: 순수 Rust(std 전용) 고속 로그·Sigma YAML 룰 매칭 및 ECS/Wazuh JSONL 출력 CLI.

mod ecs;
mod json;
mod crypto;
mod state_store;
mod stream;
mod matcher;
mod yaml;

use json::Json;
use matcher::{Alert, Detector};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::exit;
use std::time::Instant;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn usage() -> String {
    USAGE.replacen("{}", stream::STREAM_USAGE.trim_end(), 1).replacen("{}", stream::HITL_NOTICE, 1)
}

const USAGE: &str = "artex-log-matcher — ARTEX-Shield 고속 로그·Sigma 룰 매칭 CLI (std 전용)\n\n사용법:\n  artex-log-matcher --version\n  artex-log-matcher match --rules <dir> --events <jsonl> [--thresholds <yaml>] [--out <json>] [--ecs-out <jsonl>] [--strict] [--untrusted-input] [--trusted-input]\n  artex-log-matcher bench --rules <dir> --events <jsonl> [--thresholds <yaml>] --repeat <N>\n{}\n{}\n";

struct Args {
    rules: Option<PathBuf>,
    events: Option<PathBuf>,
    thresholds: Option<PathBuf>,
    out: Option<PathBuf>,
    ecs_out: Option<PathBuf>,
    repeat: usize,
    strict: bool,
    untrusted_input: bool,
    trusted_input: bool,
}

fn parse_args(rest: &[String]) -> Result<Args, String> {
    let mut a = Args { rules: None, events: None, thresholds: None, out: None, ecs_out: None, repeat: 1, strict: false, untrusted_input: false, trusted_input: false };
    let mut i = 0;
    while i < rest.len() {
        let key = rest[i].as_str();
        let val = || -> Result<String, String> {
            rest.get(i + 1).cloned().ok_or_else(|| format!("{} 값이 필요합니다.", key))
        };
        match key {
            "--strict" => { a.strict = true; i += 1; continue; }
            "--untrusted-input" => { a.untrusted_input = true; i += 1; continue; }
            "--trusted-input" => { a.trusted_input = true; i += 1; continue; }
            "--rules" => a.rules = Some(PathBuf::from(val()?)),
            "--events" => a.events = Some(PathBuf::from(val()?)),
            "--thresholds" => a.thresholds = Some(PathBuf::from(val()?)),
            "--out" => a.out = Some(PathBuf::from(val()?)),
            "--ecs-out" => a.ecs_out = Some(PathBuf::from(val()?)),
            "--repeat" => a.repeat = val()?.parse().map_err(|_| "--repeat 는 양의 정수여야 합니다.".to_string())?,
            other => return Err(format!("알 수 없는 옵션: {}", other)),
        }
        i += 2;
    }
    if a.rules.is_none() || a.events.is_none() {
        return Err("--rules 와 --events 는 필수입니다.".to_string());
    }
    Ok(a)
}

fn read_events(path: &Path, strict: bool) -> Result<(Vec<Json>, Vec<String>), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("이벤트 파일 읽기 실패 {}: {}", path.display(), e))?;
    if strict {
        Ok((json::parse_jsonl(&text)?, Vec::new()))
    } else {
        Ok(json::parse_jsonl_lenient(&text))
    }
}

fn write_file(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {}", parent.display(), e))?;
        }
    }
    std::fs::write(path, content).map_err(|e| format!("쓰기 실패 {}: {}", path.display(), e))
}

fn detected_ids(alerts: &[Alert]) -> Vec<String> {
    let set: BTreeSet<String> = alerts.iter().map(|a| a.rule_id.clone()).collect();
    set.into_iter().collect()
}

fn run_match(a: &Args) -> Result<(), String> {
    let mut det = Detector::new(a.rules.as_ref().unwrap(), a.thresholds.as_deref())?;
    // H7 fail-closed: 기본은 입력 approved 를 신뢰하지 않음. --trusted-input 명시 opt-in 시에만 신뢰(--untrusted-input 이 함께 오면 fail-closed 우선).
    det.trust_approved = a.trusted_input && !a.untrusted_input;
    let (events, parse_warnings) = read_events(a.events.as_ref().unwrap(), a.strict)?;
    for w in &parse_warnings {
        eprintln!("경고: {}", w);
    }
    let alerts = det.evaluate_events(&events)?;
    let ids = detected_ids(&alerts);
    let high_hitl = alerts.iter().filter(|x| matches!(x.level.to_lowercase().as_str(), "high" | "critical")).all(|x| x.requires_hitl);
    let doc = json::obj(vec![
        ("engine", Json::Str("artex-log-matcher".into())),
        ("version", Json::Str(VERSION.into())),
        ("rules_loaded", Json::Int(det.rules.len() as i128)),
        ("events_processed", Json::Int(events.len() as i128)),
        ("parse_errors", Json::Int(parse_warnings.len() as i128)),
        ("alerts_generated", Json::Int(alerts.len() as i128)),
        ("detected_rule_ids", json::arr_str(&ids)),
        ("all_high_alerts_require_hitl", Json::Bool(high_hitl)),
        ("alerts", Json::Array(alerts.iter().map(|x| x.to_json()).collect())),
    ]);
    let text = json::dumps_pretty(&doc);
    match &a.out {
        Some(p) => write_file(p, &(text.clone() + "\n"))?,
        None => println!("{}", text),
    }
    if let Some(p) = &a.ecs_out {
        write_file(p, &ecs::alerts_to_ecs_jsonl(&alerts, &det.rules))?;
    }
    Ok(())
}

fn run_bench(a: &Args) -> Result<(), String> {
    let det = Detector::new(a.rules.as_ref().unwrap(), a.thresholds.as_deref())?;
    let (events, _) = read_events(a.events.as_ref().unwrap(), a.strict)?;
    let repeat = a.repeat.max(1);
    let mut total_alerts = 0usize;
    let t0 = Instant::now();
    for _ in 0..repeat {
        let alerts = det.evaluate_events(&events)?;
        total_alerts += alerts.len();
        std::hint::black_box(&alerts);
    }
    let elapsed = t0.elapsed().as_secs_f64();
    let processed = events.len() * repeat;
    let eps = if elapsed > 0.0 { processed as f64 / elapsed } else { 0.0 };
    let doc = json::obj(vec![
        ("engine", Json::Str("artex-log-matcher".into())),
        ("events", Json::Int(events.len() as i128)),
        ("repeat", Json::Int(repeat as i128)),
        ("events_processed", Json::Int(processed as i128)),
        ("alerts_per_pass", Json::Int(if repeat > 0 { (total_alerts / repeat) as i128 } else { 0 })),
        ("elapsed_ms", Json::Float((elapsed * 1000.0 * 1000.0).round() / 1000.0)),
        ("events_per_sec", Json::Float(eps.round())),
    ]);
    println!("{}", json::dumps_pretty(&doc));
    Ok(())
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.is_empty() || argv[0] == "--help" || argv[0] == "-h" {
        print!("{}", usage());
        exit(if argv.is_empty() { 2 } else { 0 });
    }
    if argv[0] == "--version" || argv[0] == "-V" {
        println!("artex-log-matcher {}", VERSION);
        return;
    }
    let result = match argv[0].as_str() {
        "match" => parse_args(&argv[1..]).and_then(|a| run_match(&a)),
        "bench" => parse_args(&argv[1..]).and_then(|a| run_bench(&a)),
        "stream" => stream::run_stream_cli(&argv[1..]),
        other => Err(format!("알 수 없는 서브커맨드: {}\n{}", other, usage())),
    };
    if let Err(e) = result {
        eprintln!("오류: {}", e);
        exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../artex-shield/rules/sigma")
    }

    fn ev(pairs: Vec<(&str, Json)>) -> Json {
        json::obj(pairs)
    }
    fn s(x: &str) -> Json {
        Json::Str(x.into())
    }

    #[test]
    fn loads_24_rules() {
        let d = Detector::new(&rules_dir(), None).unwrap();
        assert_eq!(d.rules.len(), 24);
    }

    #[test]
    fn correlation_and_hitl() {
        let d = Detector::new(&rules_dir(), None).unwrap();
        let ip = "198.51.100.77";
        let mut events = vec![ev(vec![("event_type", s("web_access")), ("host", s("web-01")), ("src_ip", s(ip)), ("status_code", s("200")), ("user_agent", s("norma/0.4")), ("timestamp", s("t0"))])];
        for _ in 0..7 {
            events.push(ev(vec![("event_type", s("web_access")), ("host", s("web-01")), ("src_ip", s(ip)), ("status_code", s("404")), ("user_agent", s("x"))]));
        }
        events.push(ev(vec![("event_type", s("deception_hit")), ("host", s("deception-01")), ("src_ip", s(ip)), ("path", s("/.env"))]));
        let alerts = d.evaluate_events(&events).unwrap();
        let ids = detected_ids(&alerts);
        assert_eq!(ids, vec!["CORR-R16", "R03", "R06", "R16"]);
        let corr = alerts.iter().find(|a| a.rule_id == "CORR-R16").unwrap();
        assert_eq!(corr.correlated_rules, vec!["R16", "R03", "R06"]);
        assert_eq!(corr.level, "critical");
        assert!(alerts.iter().filter(|a| a.level == "high" || a.level == "critical").all(|a| a.requires_hitl));
        // R06은 저위험 보강 신호로 requires_hitl=false 유지(Python과 동일)
        assert!(alerts.iter().any(|a| a.rule_id == "R06" && !a.requires_hitl));
    }

    #[test]
    fn r18_and_numeric_thresholds() {
        let d = Detector::new(&rules_dir(), None).unwrap();
        let events = vec![
            ev(vec![("event_type", s("secret_file_read")), ("host", s("web-01")), ("src_ip", s("10.0.0.9")), ("target_path", s("/var/www/app/.env"))]),
            ev(vec![("event_type", s("db_audit")), ("host", s("web-01")), ("src_ip", s("10.0.0.9")), ("rows_returned", Json::Int(2450))]),
        ];
        let alerts = d.evaluate_events(&events).unwrap();
        let r18 = alerts.iter().find(|a| a.rule_id == "R18").expect("R18");
        assert!(r18.evidence_summary.contains("2,450행"), "{}", r18.evidence_summary);
        assert!(r18.requires_hitl);
    }

    #[test]
    fn gate1_sliding_window_and_evasion_hardening() {
        let mut d = Detector::new(&rules_dir(), None).unwrap();
        // H1: 7일간 하루 1건 404 -> R03 미발화
        let spread: Vec<Json> = (17..24).map(|day| {
            ev(vec![
                ("timestamp", s(&format!("2026-12-{:02}T00:00:00Z", day))),
                ("event_type", s("web_access")),
                ("host", s("web-01")),
                ("src_ip", s("198.51.100.50")),
                ("status_code", s("404")),
            ])
        }).collect();
        assert!(d.evaluate_events(&spread).unwrap().is_empty());

        // H2: R09 대소문자 무시 + Azure 슬래시 세그먼트
        let r09_evs: Vec<Json> = (0..5).map(|i| {
            ev(vec![
                ("timestamp", s(&format!("2026-12-24T00:00:0{}Z", i))),
                ("event_type", s("cloud_api")),
                ("host", s("cloud-01")),
                ("src_ip", s("198.51.100.51")),
                ("action", s(if i < 3 { "listBuckets" } else { "Microsoft.Compute/virtualMachines/list" })),
            ])
        }).collect();
        assert_eq!(detected_ids(&d.evaluate_events(&r09_evs).unwrap()), vec!["R09"]);

        // H3: 명령어 따옴표·탭 정규화
        let r07_ev = vec![ev(vec![
            ("timestamp", s("2026-12-24T00:00:01Z")),
            ("event_type", s("process_creation")),
            ("host", s("h1")),
            ("src_ip", s("10.0.0.2")),
            ("command", s("m'i'nidump -ma 420")),
        ])];
        assert_eq!(detected_ids(&d.evaluate_events(&r07_ev).unwrap()), vec!["R07"]);

        // H7: trust_approved=false 시 approved="true" 우회 차단
        d.trust_approved = false;
        let r22_ev = vec![ev(vec![
            ("timestamp", s("2026-12-24T00:00:01Z")),
            ("event_type", s("cloud_remote_command")),
            ("host", s("h1")),
            ("src_ip", s("198.51.100.9")),
            ("approved", s("true")),
        ])];
        assert_eq!(detected_ids(&d.evaluate_events(&r22_ev).unwrap()), vec!["R22"]);

        // H9: 관대 JSONL 파싱
        let (evs, warns) = json::parse_jsonl_lenient("{\"a\":1}\n{broken\n[1,2]\n{\"b\":2}\n");
        assert_eq!(evs.len(), 2);
        assert_eq!(warns.len(), 2);
    }
}
