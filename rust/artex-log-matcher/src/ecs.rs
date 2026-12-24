//! 경보 → ECS / Wazuh 호환 JSONL 변환 (Python `integrations/ecs_export.py` 이식).

use crate::json::{self, Json};
use crate::matcher::{Alert, Rule};

pub const ECS_VERSION: &str = "8.11.0";

pub fn level_to_wazuh(level: &str) -> i128 {
    match level {
        "informational" => 2,
        "low" => 4,
        "medium" => 7,
        "high" => 10,
        "critical" => 13,
        _ => 7,
    }
}

/// `^attack\.(t\d{4}(?:\.\d{3})?)$` (대소문자 무시) 수동 매칭.
fn technique_of(tag: &str) -> Option<String> {
    let lower = tag.to_lowercase();
    let rest = lower.strip_prefix("attack.")?;
    let b = rest.as_bytes();
    let digits = |s: &[u8]| s.iter().all(|c| c.is_ascii_digit());
    let ok = match b.len() {
        5 => b[0] == b't' && digits(&b[1..]),
        9 => b[0] == b't' && digits(&b[1..5]) && b[5] == b'.' && digits(&b[6..]),
        _ => false,
    };
    if ok {
        Some(rest.to_uppercase())
    } else {
        None
    }
}

pub fn alert_to_ecs(alert: &Alert, rules: &[Rule]) -> Json {
    let level = alert.level.to_lowercase();
    let sev = level_to_wazuh(&level);
    let rule = rules.iter().find(|r| r.id == alert.rule_id);
    let mut doc: Vec<(String, Json)> = vec![
        ("@timestamp".into(), Json::Str(alert.timestamp.clone())),
        ("ecs".into(), json::obj(vec![("version", Json::Str(ECS_VERSION.into()))])),
        (
            "event".into(),
            json::obj(vec![
                ("kind", Json::Str("alert".into())),
                ("category", json::arr_str(&["intrusion_detection".to_string()])),
                ("type", json::arr_str(&["info".to_string()])),
                ("module", Json::Str("artex_shield".into())),
                ("dataset", Json::Str("artex_shield.alert".into())),
                ("severity", Json::Int(sev)),
                ("action", Json::Str(if alert.requires_hitl { "requires_hitl_review".into() } else { "notify_only".into() })),
            ]),
        ),
        (
            "rule".into(),
            json::obj(vec![
                ("id", Json::Str(alert.rule_id.clone())),
                ("name", Json::Str(alert.title.clone())),
                ("ruleset", Json::Str("artex-shield-sigma".into())),
            ]),
        ),
        ("source".into(), json::obj(vec![("ip", Json::Str(alert.src_ip.clone()))])),
        ("host".into(), json::obj(vec![("name", Json::Str(alert.host.clone()))])),
        ("message".into(), Json::Str(alert.evidence_summary.clone())),
        (
            "artex_shield".into(),
            json::obj(vec![
                ("level", Json::Str(level.clone())),
                ("matched_count", Json::Int(alert.matched_count)),
                ("recommended_action", Json::Str(alert.recommended_action.clone())),
                ("requires_hitl", Json::Bool(alert.requires_hitl)),
                ("correlated_rules", json::arr_str(&alert.correlated_rules)),
            ]),
        ),
        ("wazuh_rule_level".into(), Json::Int(sev)),
        ("tags".into(), json::arr_str(&["artex-shield".to_string(), format!("artex-{}", alert.rule_id.to_lowercase())])),
    ];
    if let Some(r) = rule {
        let techniques: Vec<String> = r.tags.iter().filter_map(|t| technique_of(t)).collect();
        if !techniques.is_empty() {
            doc.push((
                "threat".into(),
                json::obj(vec![
                    ("framework", Json::Str("MITRE ATT&CK".into())),
                    ("technique", json::obj(vec![("id", json::arr_str(&techniques))])),
                ]),
            ));
        }
    }
    Json::Object(doc)
}

pub fn alerts_to_ecs_jsonl(alerts: &[Alert], rules: &[Rule]) -> String {
    let mut out = String::new();
    for a in alerts {
        out.push_str(&json::dumps(&alert_to_ecs(a, rules)));
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(level: &str, hitl: bool) -> Alert {
        Alert {
            rule_id: "CORR-R16".into(),
            title: "t".into(),
            level: level.into(),
            src_ip: "198.51.100.77".into(),
            host: "h".into(),
            timestamp: "2026-12-24T10:00:00+09:00".into(),
            matched_count: 3,
            evidence_summary: "증거 \"인용\"".into(),
            recommended_action: "a".into(),
            requires_hitl: hitl,
            correlated_rules: vec!["R16".into(), "R03".into()],
        }
    }

    #[test]
    fn ecs_schema_fields() {
        let doc = alert_to_ecs(&sample("critical", true), &[]);
        assert_eq!(doc.get("ecs").unwrap().get("version"), Some(&Json::Str("8.11.0".into())));
        assert_eq!(doc.get("event").unwrap().get("severity"), Some(&Json::Int(13)));
        assert_eq!(doc.get("event").unwrap().get("action"), Some(&Json::Str("requires_hitl_review".into())));
        assert_eq!(doc.get("wazuh_rule_level"), Some(&Json::Int(13)));
        let line = json::dumps(&doc);
        assert!(line.contains("\"tags\": [\"artex-shield\", \"artex-corr-r16\"]"));
        assert!(line.contains("증거 \\\"인용\\\""));
        let doc2 = alert_to_ecs(&sample("low", false), &[]);
        assert_eq!(doc2.get("event").unwrap().get("action"), Some(&Json::Str("notify_only".into())));
    }

    #[test]
    fn technique_tag_matching() {
        assert_eq!(technique_of("attack.t1190"), Some("T1190".into()));
        assert_eq!(technique_of("attack.T1059.004"), Some("T1059.004".into()));
        assert_eq!(technique_of("attack.execution"), None);
        assert_eq!(technique_of("attack.t119"), None);
    }
}
