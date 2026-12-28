"""R28 클라우드 탐지 룰 합성 CloudTrail 테스트.

모든 이벤트는 100% 합성(문서용 예약 IP, 가짜 계정 ID)이며 외부 통신은 없다.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SHIELD = ROOT / "artex-shield"
RULES = SHIELD / "rules" / "sigma"
THRESHOLDS = SHIELD / "config" / "thresholds.example.yaml"

if str(SHIELD) not in sys.path:
    sys.path.insert(0, str(SHIELD))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.detector import SigmaDetector, load_sigma_rules  # noqa: E402
from engine.normalize import normalize_cloudtrail  # noqa: E402


def _rec(event_name, source, params=None, error=None):
    rec = {
        "eventTime": "2026-12-29T00:00:00Z",
        "eventName": event_name,
        "eventSource": source,
        "sourceIPAddress": "203.0.113.10",
        "userIdentity": {"arn": "arn:aws:iam::111122223333:user/synthetic-operator"},
        "recipientAccountId": "111122223333",
        "requestParameters": params or {},
    }
    if error:
        rec["errorCode"] = error
    return rec


def _detect(records):
    result = normalize_cloudtrail(json.dumps({"Records": records}))
    detector = SigmaDetector(rules_dir=RULES, thresholds_path=THRESHOLDS)
    return {a.rule_id for a in detector.evaluate_events(result.events)}


def test_rule_file_exists_and_requires_hitl():
    rules = {r["id"]: r for r in load_sigma_rules(RULES)}
    assert len(rules) == 25
    assert rules["R28"]["status"] == "experimental"
    assert rules["R28"]["requires_hitl"] is True
    assert rules["R28"]["detection"]["condition"] == "selection"


def test_health_and_triage_entries_exist():
    from artex_shield.ai_triage import RULE_PLAYBOOKS
    from artex_shield.health_report import RULE_PLAIN_TRANSLATIONS

    assert "R28" in RULE_PLAIN_TRANSLATIONS
    assert "R28" in RULE_PLAYBOOKS


def test_r28_audit_log_tamper_detected():
    ids = _detect([
        _rec("StopLogging", "cloudtrail.amazonaws.com"),
        _rec("DeleteTrail", "cloudtrail.amazonaws.com"),
        _rec("DeleteFlowLogs", "ec2.amazonaws.com"),
    ])
    assert "R28" in ids


def test_failed_tamper_not_detected():
    ids = _detect([_rec("StopLogging", "cloudtrail.amazonaws.com",
                        error="AccessDeniedException")])
    assert "R28" not in ids
