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

fn best_count_window(events: &[Json], group: &[usize], window_seconds: i64) -> Vec<usize> {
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

fn best_r08_window(events: &[Json], group: &[usize], window_seconds: i64) -> Vec<usize> {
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

fn best_r21_window(events: &[Json], group: &[usize], window_seconds: i64, min_subnets: usize, min_ports: usize) -> Vec<usize> {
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

fn filter_r18_window(events: &[Json], secret_reads: &[usize], bulk_dbs: &[usize], window_seconds: i64) -> (Vec<usize>, Vec<usize>) {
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

fn match_field(event: &Json, key: &str, expected: &Yaml) -> bool {
    if let Some(base) = key.strip_suffix("_contains") {
        let raw_actual = field_str(event, base, "");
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
        let actual = field_str(event, base, "").to_lowercase();
        let last_seg = actual.rsplit('/').next().unwrap_or("");
        let prefixes: Vec<String> = match expected {
            Yaml::List(l) => l.iter().map(|n| n.py_str().to_lowercase()).collect(),
            other => vec![other.py_str().to_lowercase()],
        };
        return prefixes.iter().any(|p| actual.starts_with(p.as_str()) || last_seg.starts_with(p.as_str()));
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
    pub trust_approved: bool,
}

impl Detector {
    pub fn new(rules_dir: &Path, thresholds_path: Option<&Path>) -> Result<Self, String> {
        Ok(Detector {
            rules: load_sigma_rules(rules_dir)?,
            thresholds: load_thresholds(thresholds_path)?,
            trust_approved: true,
        })
    }

    fn th(&self, key: &str) -> i128 {
        *self.thresholds.get(key).unwrap_or(&0) as i128
    }

    fn window_seconds(&self, rule: &Rule) -> i64 {
        rule.window_seconds.unwrap_or_else(|| *self.thresholds.get("threshold_window_seconds").unwrap_or(&3600))
    }

    pub fn evaluate_events(&self, raw_events: &[Json]) -> Result<Vec<Alert>, String> {
        let sanitized: Vec<Json>;
        let events: &[Json] = if self.trust_approved {
            raw_events
        } else {
            sanitized = raw_events.iter().map(|ev| match ev {
                Json::Object(entries) if entries.iter().any(|(k, _)| k == "approved") => {
                    let next = entries.iter().map(|(k, v)| {
                        if k == "approved" { (k.clone(), Json::Str("false".into())) } else { (k.clone(), v.clone()) }
                    }).collect();
                    Json::Object(next)
                }
                other => other.clone(),
            }).collect();
            &sanitized
        };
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
            let win_secs = self.window_seconds(rule);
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
                        let (w_secs, w_dbs) = filter_r18_window(events, &secret_reads, &bulk_dbs, win_secs);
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
                    let win = best_r21_window(events, src_events, win_secs, min_subnets, min_ports);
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
                    let win = best_r08_window(events, src_events, win_secs);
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
                let mut grouped: OrderedGroups<(String, String)> = OrderedGroups::new();
                for &i in &matched {
                    grouped.add((field_str(&events[i], "src_ip", "unknown"), field_str(&events[i], "host", "unknown")), i);
                }
                for ((src, host), grp) in grouped.keys.iter().zip(grouped.groups.iter()) {
                    let win = best_count_window(events, grp, win_secs);
                    if win.len() as i128 >= min_count {
                        fired.add(src, rule_id);
                        alerts.push(Alert {
                            rule_id: rule.id.clone(),
                            title: rule.title.clone(),
                            level: rule.level.clone(),
                            src_ip: src.clone(),
                            host: host.clone(),
                            timestamp: field_str(&events[*win.last().unwrap()], "timestamp", ""),
                            matched_count: win.len() as i128,
                            evidence_summary: format!("임계치({}건) 초과: {}건 탐지", min_count, win.len()),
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
