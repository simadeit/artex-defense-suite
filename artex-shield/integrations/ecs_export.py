"""ARTEX-Shield 경보 → Elastic Common Schema(ECS) / Wazuh 호환 JSONL 내보내기.

- 외부 전송 없이 로컬 파일로만 기록한다(Filebeat·Wazuh agent의 로컬 파일 수집 입력용).
- ECS 필드: @timestamp, ecs.version, event.*, rule.*, source.ip, host.name, message,
  threat.technique.id(룰 tags의 attack.tXXXX 기반, 없으면 생략).
- Wazuh 호환: rule.level 숫자(0~15)를 wazuh_rule_level로 함께 기록한다.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable

ECS_VERSION = "8.11.0"
LEVEL_TO_WAZUH = {"informational": 2, "low": 4, "medium": 7, "high": 10, "critical": 13}
TECHNIQUE_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)


def _techniques(rule: dict[str, Any] | None) -> list[str]:
    if not rule:
        return []
    out = []
    for tag in rule.get("tags", []) or []:
        m = TECHNIQUE_RE.match(str(tag))
        if m:
            out.append(m.group(1).upper())
    return out


def alert_to_ecs(alert: dict[str, Any], rules_by_id: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
    level = str(alert.get("level", "medium")).lower()
    rule = (rules_by_id or {}).get(str(alert.get("rule_id")))
    doc: dict[str, Any] = {
        "@timestamp": alert.get("timestamp", ""),
        "ecs": {"version": ECS_VERSION},
        "event": {
            "kind": "alert",
            "category": ["intrusion_detection"],
            "type": ["info"],
            "module": "artex_shield",
            "dataset": "artex_shield.alert",
            "severity": LEVEL_TO_WAZUH.get(level, 7),
            "action": "requires_hitl_review" if alert.get("requires_hitl") else "notify_only",
        },
        "rule": {
            "id": alert.get("rule_id", ""),
            "name": alert.get("title", ""),
            "ruleset": "artex-shield-sigma",
        },
        "source": {"ip": alert.get("src_ip", "")},
        "host": {"name": alert.get("host", "")},
        "message": alert.get("evidence_summary", ""),
        "artex_shield": {
            "level": level,
            "matched_count": alert.get("matched_count", 0),
            "recommended_action": alert.get("recommended_action", ""),
            "requires_hitl": bool(alert.get("requires_hitl", True)),
            "correlated_rules": list(alert.get("correlated_rules", []) or []),
        },
        "wazuh_rule_level": LEVEL_TO_WAZUH.get(level, 7),
        "tags": ["artex-shield", f"artex-{str(alert.get('rule_id', '')).lower()}"],
    }
    techniques = _techniques(rule)
    if techniques:
        doc["threat"] = {"framework": "MITRE ATT&CK", "technique": {"id": techniques}}
    return doc


def export_alerts_ecs_jsonl(
    alerts: Iterable[dict[str, Any]],
    out_path: str | Path,
    rules: Iterable[dict[str, Any]] | None = None,
) -> int:
    rules_by_id = {str(r.get("id")): r for r in (rules or [])}
    count = 0
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as fh:
        for alert in alerts:
            fh.write(json.dumps(alert_to_ecs(alert, rules_by_id), ensure_ascii=False) + "\n")
            count += 1
    return count
