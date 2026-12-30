"""v0.6.0 Phase 3 완료 TDD 테스트:
1. agent-mcp 정규화 프리셋(StreamNormalizer + normalize_file + auto-detect)
2. AGENT-01 ~ AGENT-04 탐지 룰(양성/음성, 임계치, Python↔Rust 동등성, 표준 메타데이터, 평문 번역)
3. A4 건강검진 리포트 & 대시보드 선택형 표준 식별자·ASN 표시 (기본 OFF / 데이터 존재 시 표시, 비인증 고지, 평문 IP 0건)
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SHIELD = ROOT / "artex-shield"
RULES = SHIELD / "rules" / "sigma"
THRESHOLDS = SHIELD / "config" / "thresholds.example.yaml"
FIXTURE = SHIELD / "tests" / "fixtures" / "agent_mcp_synthetic_events.jsonl"
RUST_DIR = ROOT / "rust" / "artex-log-matcher"
RUST_BIN = RUST_DIR / "target" / "release" / "artex-log-matcher"

if str(SHIELD) not in sys.path:
    sys.path.insert(0, str(SHIELD))

from engine.detector import SigmaDetector  # noqa: E402
from engine.normalize import FORMATS, detect_format, normalize_file  # noqa: E402
from engine.parsers import StreamNormalizer  # noqa: E402

from artex_shield.dashboard import make_shadow_dashboard_server  # noqa: E402
from artex_shield.health_report import (  # noqa: E402
    RULE_PLAIN_TRANSLATIONS,
    run_audit_once,
    translate_rule,
)
from artex_shield.standards import (  # noqa: E402
    NON_CERTIFICATION_NOTICE,
    load_all_rule_standards,
    validate_standards_metadata,
)


# ---------------------------------------------------------------------------
# 1. agent-mcp 정규화 프리셋
# ---------------------------------------------------------------------------

def test_agent_mcp_format_registered_and_autodetected():
    assert "agent-mcp" in FORMATS
    assert detect_format(FIXTURE) == "agent-mcp"


def test_agent_mcp_batch_and_stream_normalizers_consistent():
    batch = normalize_file(FIXTURE, source_format="agent-mcp")
    assert batch.source_format == "agent-mcp"
    assert batch.skipped_records == 0
    assert len(batch.events) == 32

    stream = StreamNormalizer(preset="agent-mcp")
    stream_events = []
    for line in FIXTURE.read_text(encoding="utf-8").splitlines():
        stream_events.extend(stream.feed_line(line))
    assert len(stream_events) == len(batch.events)
    assert [e["event_type"] for e in stream_events] == [e["event_type"] for e in batch.events]
    assert all(e["event_type"].startswith("agent_") for e in batch.events)
    assert all(e["source_format"] == "agent-mcp" for e in batch.events)


# ---------------------------------------------------------------------------
# 2. AGENT-01 ~ AGENT-04 탐지·음성·메타데이터·Rust 동등성
# ---------------------------------------------------------------------------

def test_agent_rules_positive_and_negative_cases():
    norm = normalize_file(FIXTURE, source_format="agent-mcp")
    det = SigmaDetector(RULES, THRESHOLDS)
    alerts = det.evaluate_events(norm.events)

    by_rule: dict[str, list] = {}
    for a in alerts:
        by_rule.setdefault(a.rule_id, []).append(a)

    # AGENT-01: direct + sequence = 2 alerts; all 3 negatives silent
    assert len(by_rule.get("AGENT-01", [])) == 2
    assert {a.src_ip for a in by_rule["AGENT-01"]} == {"203.0.113.41", "203.0.113.42"}

    # AGENT-02: 9 unapproved calls = 1 burst alert; 9 approved calls silent
    assert len(by_rule.get("AGENT-02", [])) == 1
    assert by_rule["AGENT-02"][0].src_ip == "203.0.113.50"
    assert by_rule["AGENT-02"][0].matched_count == 9

    # AGENT-03: CREDENTIAL_ACCESS -> NETWORK = 1 alert; reverse order silent
    assert len(by_rule.get("AGENT-03", [])) == 1
    assert by_rule["AGENT-03"][0].src_ip == "203.0.113.60"

    # AGENT-04: unapproved mcp_connect + unapproved mcp_tool_list_change = 2 alerts; approved silent
    assert len(by_rule.get("AGENT-04", [])) == 2
    assert {a.src_ip for a in by_rule["AGENT-04"]} == {"192.0.2.70", "192.0.2.71"}

    # 모든 AGENT-* 경보는 HITL 필수
    for rid in ("AGENT-01", "AGENT-02", "AGENT-03", "AGENT-04"):
        for a in by_rule[rid]:
            assert a.requires_hitl is True


def test_agent_rules_metadata_and_plain_translations():
    reg = load_all_rule_standards(RULES)
    expected_asi = {
        "AGENT-01": "ASI01",
        "AGENT-02": "ASI02",
        "AGENT-03": "ASI03",
        "AGENT-04": "ASI04",
    }
    for rid, asi in expected_asi.items():
        assert rid in reg, f"{rid} missing from standards registry"
        assert asi in reg[rid].get("owasp_agentic", [])
        assert validate_standards_metadata(reg[rid], rule_id=rid) == []
        assert rid in RULE_PLAIN_TRANSLATIONS
        tr = translate_rule(rid)
        assert tr["ko"] and tr["en"] and tr["check"]


def test_agent_rules_python_rust_parity():
    cargo = shutil.which("cargo")
    if not RUST_BIN.exists() and not cargo:
        pytest.skip("Rust 바이너리와 cargo가 없어 동등성 검증을 건너뜁니다.")
    if cargo:
        subprocess.run([cargo, "build", "--release", "--offline"], cwd=RUST_DIR, check=True, capture_output=True)

    norm = normalize_file(FIXTURE, source_format="agent-mcp")
    det = SigmaDetector(RULES, THRESHOLDS)
    py_alerts = [a.to_dict() for a in det.evaluate_events(norm.events)]

    with tempfile.TemporaryDirectory() as tmp:
        ev_file = Path(tmp) / "agent_events.jsonl"
        ev_file.write_text("\n".join(json.dumps(e) for e in norm.events) + "\n", encoding="utf-8")
        out_json = Path(tmp) / "rust.json"
        subprocess.run(
            [str(RUST_BIN), "match", "--rules", str(RULES), "--events", str(ev_file), "--thresholds", str(THRESHOLDS), "--out", str(out_json)],
            check=True,
            capture_output=True,
            text=True,
        )
        rs_payload = json.loads(out_json.read_text(encoding="utf-8"))
        rs_alerts = rs_payload["alerts"]

    assert len(rs_alerts) == len(py_alerts)
    for py_a, rs_a in zip(py_alerts, rs_alerts):
        assert rs_a["rule_id"] == py_a["rule_id"]
        assert rs_a["level"] == py_a["level"]
        assert rs_a["src_ip"] == py_a["src_ip"]
        assert rs_a["host"] == py_a["host"]
        assert rs_a["matched_count"] == py_a["matched_count"]
        assert rs_a["requires_hitl"] == py_a["requires_hitl"]


# ---------------------------------------------------------------------------
# 3. 선택형 표준 식별자 & ASN 표시 (A4 리포트 + 대시보드)
# ---------------------------------------------------------------------------

def test_health_report_optional_standards_and_asn_display(tmp_path: Path):
    asn_csv = tmp_path / "asn_sample.csv"
    asn_csv.write_text(
        "network,asn,org,country_code\n"
        "203.0.113.0/24,AS64512,Example Synthetic Transit,US\n"
        "192.0.2.0/24,AS64513,Example Synthetic Cloud,KR\n",
        encoding="utf-8",
    )

    # 기본(OFF): show_standards=False, asn_db_path=None -> 표준/ASN 섹션 미노출
    h_off = tmp_path / "off.html"
    j_off = tmp_path / "off.json"
    rep_off = run_audit_once(FIXTURE, fmt="agent-mcp", out_html=h_off, out_json=j_off, engine="python")
    html_off = h_off.read_text(encoding="utf-8")
    assert "ASI01" not in html_off
    assert "AS64512" not in html_off
    assert "standards_notice" not in rep_off

    # ON: show_standards=True + asn_db_path 지정 -> 표준 식별자·ASN·비인증 고지 노출, 평문 IP 0건
    h_on = tmp_path / "on.html"
    j_on = tmp_path / "on.json"
    rep_on = run_audit_once(
        FIXTURE,
        fmt="agent-mcp",
        out_html=h_on,
        out_json=j_on,
        engine="python",
        asn_db_path=asn_csv,
        show_standards=True,
    )
    html_on = h_on.read_text(encoding="utf-8")
    assert "ASI01" in html_on
    assert "AS64512" in html_on
    assert "Example Synthetic Transit" in html_on
    assert "인증" in html_on and "참고용" in html_on
    assert rep_on.get("standards_notice") == NON_CERTIFICATION_NOTICE
    # 평문 IP 0건 보장
    assert "203.0.113.41" not in html_on
    assert "192.0.2.70" not in html_on


def test_dashboard_inspector_optional_standards_and_asn(tmp_path: Path):
    alerts_jsonl = tmp_path / "alerts.jsonl"
    alerts_jsonl.write_text(
        json.dumps({
            "alert_id": "ALRT-AGENT-01",
            "rule_id": "AGENT-01",
            "severity": "high",
            "level": "high",
            "src_ip": "anon:1122334455667788",
            "host": "HOST-01",
            "timestamp": "2026-12-31T01:00:00Z",
            "matched_count": 1,
            "evidence_summary": "외부 콘텐츠 입력 직후 민감 도구 호출",
            "requires_hitl": True,
            "src_asn": "AS64512",
            "src_asn_org": "Example Synthetic Transit",
            "src_country": "US",
        }) + "\n",
        encoding="utf-8",
    )
    srv = make_shadow_dashboard_server(
        None,
        alerts_path=alerts_jsonl,
        host="127.0.0.1",
        port=0,
        show_standards=True,
    )
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/alerts") as resp:
            data = json.loads(resp.read().decode("utf-8"))
        assert data["show_standards"] is True
        assert data["standards_notice"] == NON_CERTIFICATION_NOTICE
        al = data["alerts"][0]
        assert "ASI01" in al["standards"]["owasp_agentic"]
        assert al["src_asn"] == "AS64512"

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/") as resp:
            page = resp.read().decode("utf-8")
        assert "참고용" in page
    finally:
        srv.shutdown()
        srv.server_close()
