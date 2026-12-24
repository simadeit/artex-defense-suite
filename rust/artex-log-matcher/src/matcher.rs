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
        Some(v) => v.py_int(),
        None => Ok(0),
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

/// 순서 보존 그룹핑(Python defaultdict 삽입 순서).
struct OrderedGroups<K> {
    keys: Vec<K>,
    groups: Vec<Vec<usize>>,
}

impl<K: PartialEq> OrderedGroups<K> {
    fn new() -> Self {
        OrderedGroups { keys: Vec::new(), groups: Vec::new() }
    }
    fn add(&mut self, key: K, idx: usize) {
        if let Some(pos) = self.keys.iter().position(|k| *k == key) {
            self.groups[pos].push(idx);
        } else {
            self.keys.push(key);
            self.groups.push(vec![idx]);
        }
    }
}

struct FiredBySrc {
    order: Vec<String>,
    sets: Vec<Vec<String>>,
}

impl FiredBySrc {
    fn new() -> Self {
        FiredBySrc { order: Vec::new(), sets: Vec::new() }
    }
    fn add(&mut self, src: &str, rule: &str) {
        let pos = match self.order.iter().position(|s| s == src) {
            Some(p) => p,
            None => {
                self.order.push(src.to_string());
                self.sets.push(Vec::new());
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

fn match_field(event: &Json, key: &str, expected: &Yaml) -> bool {
    if let Some(base) = key.strip_suffix("_contains") {
        let actual = field_str(event, base, "").to_lowercase();
        let needles: Vec<String> = match expected {
            Yaml::List(l) => l.iter().map(|n| n.py_str()).collect(),
            other => vec![other.py_str()],
        };
        return needles.iter().any(|n| actual.contains(&n.to_lowercase()));
    }
    if let Some(base) = key.strip_suffix("_prefix") {
        let actual = field_str(event, base, "");
        let prefixes: Vec<String> = match expected {
            Yaml::List(l) => l.iter().map(|n| n.py_str()).collect(),
            other => vec![other.py_str()],
        };
        return prefixes.iter().any(|p| actual.starts_with(p.as_str()));
    }
    let actual = field_str(event, key, "");
    if let Yaml::List(items) = expected {
        return items.iter().any(|item| {
            let it = item.py_str();
            actual == it || actual.ends_with(&format!("/{}", it))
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
}

impl Detector {
    pub fn new(rules_dir: &Path, thresholds_path: Option<&Path>) -> Result<Self, String> {
        Ok(Detector { rules: load_sigma_rules(rules_dir)?, thresholds: load_thresholds(thresholds_path)? })
    }

    fn th(&self, key: &str) -> i128 {
        *self.thresholds.get(key).unwrap_or(&0) as i128
    }

    pub fn evaluate_events(&self, events: &[Json]) -> Result<Vec<Alert>, String> {
        let mut alerts: Vec<Alert> = Vec::new();
        let mut fired = FiredBySrc::new();
        let mut deception_hits: Vec<(String, Vec<usize>)> = Vec::new();

        // 1) R16 1계층 디셉션 이벤트 선집계
        for (idx, ev) in events.iter().enumerate() {
            if field_or(ev, "event_type") == Some(&Json::Str("deception_hit".to_string())) {
                let src = field_str(ev, "src_ip", "unknown");
                match deception_hits.iter_mut().find(|(s, _)| *s == src) {
                    Some((_, v)) => v.push(idx),
                    None => deception_hits.push((src.clone(), vec![idx])),
                }
                fired.add(&src, "R16");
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
            let matched: Vec<usize> = (0..events.len()).filter(|&i| event_matches_rule(&events[i], rule)).collect();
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

            if rule_id == "R11" {
                let min_bytes = self.th("r11_outbound_bytes_min");
                for &i in &matched {
                    let ev = &events[i];
                    let bytes = field_int(ev, "bytes_out")?;
                    if bytes >= min_bytes {
                        fired.add(&field_str(ev, "src_ip", "unknown"), rule_id);
                        let mut a = base(ev, rule.level.clone(), 1, format!("서버 대역 대용량 외부 송신: {} bytes", thousands(bytes)), "외부 송신 세션 확인 및 아웃바운드 차단 검토(HITL 필수)", true);
                        a.host = field_str(ev, "host", "unknown");
                        a.timestamp = field_str(ev, "timestamp", "");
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
                    for &i in host_events {
                        if field_or(&events[i], "event_type") == Some(&Json::Str("db_audit".into())) && field_int(&events[i], "rows_returned")? >= min_rows {
                            bulk_dbs.push(i);
                        }
                    }
                    if !secret_reads.is_empty() && !bulk_dbs.is_empty() {
                        let first_db = &events[bulk_dbs[0]];
                        let src = match first_db.get("src_ip") {
                            Some(v) => v.py_str(),
                            None => field_str(&events[secret_reads[0]], "src_ip", "unknown"),
                        };
                        fired.add(&src, rule_id);
                        let mut total: i128 = 0;
                        for &i in &bulk_dbs {
                            total += field_int(&events[i], "rows_returned")?;
                        }
                        alerts.push(Alert {
                            rule_id: rule.id.clone(),
                            title: rule.title.clone(),
                            level: "high".into(),
                            src_ip: src,
                            host: host.clone(),
                            timestamp: field_str(first_db, "timestamp", ""),
                            matched_count: (secret_reads.len() + bulk_dbs.len()) as i128,
                            evidence_summary: format!("런타임 시크릿 열람({}건) 직후 DB 대량 조회({}행)", secret_reads.len(), thousands(total)),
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
                    let mut subnets: Vec<String> = Vec::new();
                    let mut ports: Vec<String> = Vec::new();
                    for &i in src_events {
                        let ev = &events[i];
                        if let Some(v) = ev.get("dst_subnet") {
                            if truthy(v) {
                                let s = v.py_str();
                                if !subnets.contains(&s) {
                                    subnets.push(s);
                                }
                            }
                        }
                        if let Some(v) = ev.get("dst_port") {
                            if truthy(v) {
                                let s = v.py_str();
                                if !ports.contains(&s) {
                                    ports.push(s);
                                }
                            }
                        }
                    }
                    if subnets.len() >= min_subnets && ports.len() >= min_ports {
                        fired.add(src, rule_id);
                        alerts.push(Alert {
                            rule_id: rule.id.clone(),
                            title: rule.title.clone(),
                            level: "medium".into(),
                            src_ip: src.clone(),
                            host: field_str(&events[src_events[0]], "host", "network-sensor"),
                            timestamp: field_str(&events[*src_events.last().unwrap()], "timestamp", ""),
                            matched_count: src_events.len() as i128,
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
                    let mut targets: Vec<String> = Vec::new();
                    for &i in src_events {
                        let ev = &events[i];
                        let t = match ev.get("dst_host") {
                            Some(v) => v.py_str(),
                            None => field_str(ev, "dst_ip", ""),
                        };
                        if !targets.contains(&t) {
                            targets.push(t);
                        }
                    }
                    if targets.len() >= min_targets {
                        fired.add(src, rule_id);
                        alerts.push(Alert {
                            rule_id: rule.id.clone(),
                            title: rule.title.clone(),
                            level: rule.level.clone(),
                            src_ip: src.clone(),
                            host: field_str(&events[src_events[0]], "host", "unknown"),
                            timestamp: field_str(&events[*src_events.last().unwrap()], "timestamp", ""),
                            matched_count: src_events.len() as i128,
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
                let mut grouped: OrderedGroups<(String, String)> = OrderedGroups::new();
                for &i in &matched {
                    grouped.add((field_str(&events[i], "src_ip", "unknown"), field_str(&events[i], "host", "unknown")), i);
                }
                for ((src, host), grp) in grouped.keys.iter().zip(grouped.groups.iter()) {
                    if grp.len() as i128 >= min_count {
                        fired.add(src, rule_id);
                        alerts.push(Alert {
                            rule_id: rule.id.clone(),
                            title: rule.title.clone(),
                            level: rule.level.clone(),
                            src_ip: src.clone(),
                            host: host.clone(),
                            timestamp: field_str(&events[*grp.last().unwrap()], "timestamp", ""),
                            matched_count: grp.len() as i128,
                            evidence_summary: format!("임계치({}건) 초과: {}건 탐지", min_count, grp.len()),
                            recommended_action: if rule.requires_hitl { "비파괴 증거 수집 후 격리·차단 승인 요청(HITL 필수)".into() } else { "보강 신호로 기록(단독 차단 금지)".into() },
                            requires_hitl: rule.requires_hitl,
                            correlated_rules: vec![],
                        });
                    }
                }
            } else {
                for &i in &matched {
                    let ev = &events[i];
                    let src = field_str(ev, "src_ip", "unknown");
                    fired.add(&src, rule_id);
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
                        evidence_summary: format!("단건 매칭({}): {}", field_str(ev, "event_type", ""), detail),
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
