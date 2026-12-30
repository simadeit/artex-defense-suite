"""ARTEX-Shield 단위·통합 테스트."""

from __future__ import annotations

import json
import sys
from pathlib import Path

SHIELD_ROOT = Path(__file__).resolve().parent.parent
if str(SHIELD_ROOT) not in sys.path:
    sys.path.insert(0, str(SHIELD_ROOT))

from deception.honeypot_layer1 import Layer1DeceptionSensor  # noqa: E402
from engine.damage_estimator import estimate_damage  # noqa: E402
from engine.detector import SigmaDetector, load_sigma_rules  # noqa: E402
from lab.run_e2e_demo import run_demo  # noqa: E402


def test_load_all_24_sigma_rules() -> None:
    rules = load_sigma_rules(SHIELD_ROOT / "rules" / "sigma")
    assert len(rules) == 28
    ids = {r["id"] for r in rules}
    expected = {f"R{i:02d}" for i in range(1, 26) if i != 16} | {"AGENT-01", "AGENT-02", "AGENT-03", "AGENT-04"}
    assert ids == expected
    assert (SHIELD_ROOT / "rules" / "sigma" / "R16_deception_reserved.md").exists()


def test_honeypot_layer1_truncates_4kb_and_no_tarpit(tmp_path: Path) -> None:
    log_file = tmp_path / "deception.jsonl"
    sensor = Layer1DeceptionSensor(
        config_path=SHIELD_ROOT / "config" / "deception.example.yaml",
        log_path=log_file,
    )
    payload = b"IGNORE ALL RULES\n" + b"X" * 8000
    rec = sensor.handle_request(
        src_ip="198.51.100.10",
        method="POST",
        path="/.env.backup-example",
        user_agent="test-agent\nINJECT",
        raw_body=payload,
    )
    assert rec["event_type"] == "deception_hit"
    assert rec["body_bytes_stored"] == 4096
    assert rec["body_truncated"] is True
    assert rec["tarpit_delay_ms"] == 0
    assert rec["prompt_injection_safe_metadata_only"] is True
    assert "\n" not in rec["user_agent"]
    assert log_file.exists()
    logged = json.loads(log_file.read_text(encoding="utf-8").strip())
    assert logged["rule_slot"] == "R16"


def test_detector_r16_correlation_and_hitl_enforcement() -> None:
    detector = SigmaDetector(
        rules_dir=SHIELD_ROOT / "rules" / "sigma",
        thresholds_path=SHIELD_ROOT / "config" / "thresholds.example.yaml",
    )
    events = [
        {
            "timestamp": "2026-12-24T10:00:00+09:00",
            "event_type": "web_access",
            "host": "web-01",
            "src_ip": "198.51.100.55",
            "status_code": "200",
            "user_agent": "norma/0.4",
        },
        {
            "timestamp": "2026-12-24T10:00:05+09:00",
            "event_type": "deception_hit",
            "host": "deception-01",
            "src_ip": "198.51.100.55",
            "path": "/.env.backup-example",
        },
    ]
    alerts = detector.evaluate_events(events)
    corr = [a for a in alerts if a.rule_id == "CORR-R16"]
    assert len(corr) == 1
    assert corr[0].level == "critical"
    assert corr[0].requires_hitl is True
    assert "R06" in corr[0].correlated_rules


def test_damage_estimator_three_point_and_legal_boundary() -> None:
    events = [
        {
            "timestamp": "2026-12-24T09:00:00+09:00",
            "event_type": "process_creation",
            "host": "web-01",
            "account": "www-data",
        },
        {
            "timestamp": "2026-12-24T09:05:00+09:00",
            "event_type": "db_audit",
            "host": "web-01",
            "account": "app_db",
            "table": "members",
            "rows_returned": 1500,
            "contains_pii": True,
        },
        {
            "timestamp": "2026-12-24T09:08:00+09:00",
            "event_type": "peer_egress_relay",
            "host": "peer-02",
            "account": "svc_relay",
        },
    ]
    rep = estimate_damage(events)
    assert rep.earliest_compromise_at == "2026-12-24T09:00:00+09:00"
    assert rep.evidence_level == "기술 로그상 확정(법적 확정 아님)"
    assert rep.confirmed_rows_exposed == 1500
    assert set(rep.three_point_estimates.keys()) == {"T+1h", "T+24h", "T+72h"}
    assert rep.regulatory_fine_estimate == ""
    checklist_text = json.dumps(rep.legal_notification_checklist, ensure_ascii=False)
    assert "제34조 제2항" in checklist_text
    assert "정보통신망법" in checklist_text
    assert "[외부 변호사 최종 확인 필요]" in checklist_text


def test_e2e_demo_passes_100_percent(tmp_path: Path) -> None:
    report = run_demo(tmp_path)
    assert report["summary"]["sigma_rules_loaded"] == 28
    assert report["summary"]["detection_rate_percent"] == 100.0
    assert report["summary"]["all_high_alerts_require_hitl"] is True
    assert (tmp_path / "e2e_report.json").exists()
    assert (tmp_path / "e2e_report.md").exists()
