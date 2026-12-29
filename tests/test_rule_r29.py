"""R29 클라우드 MFA 해제 탐지 합성 CloudTrail 테스트. 합성 데이터만 사용."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SHIELD = ROOT / "artex-shield"
if str(SHIELD) not in sys.path:
    sys.path.insert(0, str(SHIELD))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.detector import SigmaDetector, load_sigma_rules  # noqa: E402
from engine.normalize import normalize_cloudtrail  # noqa: E402

RULES = SHIELD / "rules" / "sigma"
THRESHOLDS = SHIELD / "config" / "thresholds.example.yaml"


def _rec(name, params=None, error=None):
    rec = {
        "eventTime": "2026-12-29T00:00:00Z",
        "eventName": name,
        "eventSource": "iam.amazonaws.com",
        "sourceIPAddress": "203.0.113.10",
        "userIdentity": {"arn": "arn:aws:iam::111122223333:user/synthetic-operator"},
        "recipientAccountId": "111122223333",
        "requestParameters": params or {},
    }
    if error:
        rec["errorCode"] = error
    return rec


def _events(records):
    return normalize_cloudtrail(json.dumps({"Records": records})).events


def _detect(records):
    detector = SigmaDetector(rules_dir=RULES, thresholds_path=THRESHOLDS)
    return {a.rule_id for a in detector.evaluate_events(_events(records))}


def test_r29_rule_loads_and_requires_hitl():
    rules = {r["id"]: r for r in load_sigma_rules(RULES)}
    assert len(rules) == 25
    assert rules["R29"]["requires_hitl"] is True


def test_r29_mfa_disable_detected_with_target_user():
    records = [
        _rec("DeactivateMFADevice", {"userName": "synthetic-victim", "serialNumber": "arn:aws:iam::111122223333:mfa/synthetic"}),
        _rec("DeleteVirtualMFADevice", {"serialNumber": "arn:aws:iam::111122223333:mfa/synthetic"}),
    ]
    assert "R29" in _detect(records)
    assert _events(records)[0].get("target_user") == "synthetic-victim"


def test_r29_normal_and_failed_not_detected():
    records = [
        _rec("EnableMFADevice", {"userName": "synthetic-operator"}),
        _rec("DeactivateMFADevice", {"userName": "synthetic-victim"}, error="AccessDeniedException"),
    ]
    assert "R29" not in _detect(records)


def test_r29_health_and_triage_entries():
    from artex_shield.ai_triage import RULE_PLAYBOOKS
    from artex_shield.health_report import RULE_PLAIN_TRANSLATIONS

    assert "R29" in RULE_PLAIN_TRANSLATIONS
    assert "R29" in RULE_PLAYBOOKS
