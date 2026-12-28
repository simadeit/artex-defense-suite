"""R26 클라우드 탐지 룰 합성 CloudTrail 테스트.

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
    assert rules["R26"]["status"] == "experimental"
    assert rules["R26"]["requires_hitl"] is True
    assert rules["R26"]["detection"]["condition"] == "selection"


def test_health_and_triage_entries_exist():
    from artex_shield.ai_triage import RULE_PLAYBOOKS
    from artex_shield.health_report import RULE_PLAIN_TRANSLATIONS

    assert "R26" in RULE_PLAIN_TRANSLATIONS
    assert "R26" in RULE_PLAYBOOKS


def test_r26_defense_disable_detected():
    ids = _detect([
        _rec("DeleteDetector", "guardduty.amazonaws.com"),
        _rec("StopConfigurationRecorder", "config.amazonaws.com"),
        _rec("DisableSecurityHub", "securityhub.amazonaws.com"),
        _rec("DisassociateWebACL", "wafv2.amazonaws.com"),
    ])
    assert "R26" in ids


def test_failed_disable_not_detected():
    # 실패한 호출은 실제로 방어 도구가 꺼지지 않았으므로 미탐지
    ids = _detect([_rec("DeleteDetector", "guardduty.amazonaws.com",
                        error="AccessDeniedException")])
    assert "R26" not in ids
