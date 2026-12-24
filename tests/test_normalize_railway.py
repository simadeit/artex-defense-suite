"""Railway HTTP 액세스 로그 및 앱 런타임 로그 정규화 단위 테스트 (합성 픽스처 전용)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "artex-shield"))

from engine.normalize import NormalizeOptions, detect_format, normalize_file  # noqa: E402


def test_railway_http_autodetect_and_normalize(tmp_path: Path):
    rows = [
        {
            "timestamp": "2026-12-24T01:00:00.000Z",
            "method": "GET",
            "host": "app-example.up.railway.app",
            "path": "/api/items?token=secret123&page=2",
            "http_status": 200,
            "client_ua": "Mozilla/5.0 HeadlessChrome/157.0.0.0",
            "src_ip": "anon:0123456789abcdef",
            "request_id": "req-001",
            "total_duration_ms": 12,
            "tx_bytes": 512,
            "rx_bytes": 128,
            "upstream_errors": None,
        },
        {
            "timestamp": "2026-12-24T01:00:05.000Z",
            "method": "GET",
            "host": "app-example.up.railway.app",
            "path": "/api/items?id=1%20UNION%20SELECT%201,2",
            "http_status": 200,
            "client_ua": "Mozilla/5.0",
            "src_ip": "198.51.100.42",
            "request_id": "req-002",
            "total_duration_ms": 45,
            "tx_bytes": 120000,
            "rx_bytes": 140,
            "upstream_errors": None,
        },
    ]
    p = tmp_path / "railway_http.jsonl"
    p.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

    assert detect_format(p) == "railway-http"
    res = normalize_file(p, "railway_http")
    assert res.source_format == "railway-http"
    assert res.input_records == 2
    assert res.skipped_records == 0
    # 2 web_access + 1 sqli_response_spike
    assert len(res.events) == 3

    first = res.events[0]
    assert first["event_type"] == "web_access"
    assert first["approved"] == "false"
    assert first["src_ip"] == "anon:0123456789abcdef"
    assert first["status_code"] == "200"
    assert first["response_bytes"] == 512
    assert first["bytes_received"] == 128
    assert "secret123" not in first["query"]
    assert "[REDACTED]" in first["query"]

    spike = [e for e in res.events if e["event_type"] == "sqli_response_spike"]
    assert len(spike) == 1
    assert spike[0]["sqli_indicator"] is True


def test_railway_logs_stderr_level_quirk_and_masking(tmp_path: Path):
    rows = [
        {
            "timestamp": "2026-12-24T06:54:00.882Z",
            "service": "demo-backend",
            "level": "error",
            "message": "[2026-12-24 06:53:52,810] INFO in app: Request: GET /api/health?api_key=abc999",
        },
        {
            "timestamp": "2026-12-24T06:54:00.890Z",
            "service": "demo-backend",
            "level": "error",
            "message": "[2026-12-24 06:53:52,818] INFO in app: Response: 200 200 OK",
        },
        {
            "timestamp": "2026-12-24T06:54:10.000Z",
            "service": "demo-backend",
            "level": "error",
            "message": "[2026-12-24 06:54:10,000] ERROR in app: database timeout",
        },
    ]
    p = tmp_path / "railway_logs.jsonl"
    p.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

    assert detect_format(p) == "railway-logs"
    res = normalize_file(p, "railway_logs", NormalizeOptions())
    assert res.source_format == "railway-logs"
    assert res.input_records == 3
    assert res.skipped_records == 0
    assert len(res.events) == 3

    req_ev, resp_ev, err_ev = res.events
    assert req_ev["event_type"] == "app_log"
    assert req_ev["approved"] == "false"
    assert req_ev["level"] == "info"
    assert req_ev["stream_level"] == "error"
    assert req_ev["method"] == "GET"
    assert req_ev["path"] == "/api/health"
    assert "abc999" not in req_ev["message"]
    assert "abc999" not in req_ev.get("query", "")

    assert resp_ev["level"] == "info"
    assert resp_ev["status_code"] == "200"

    assert err_ev["level"] == "error"
    assert any("자동 보정" in w for w in res.summary()["warnings"])


def test_gate2_ifs_normalization_and_non_numeric_safe_int(tmp_path: Path):
    """Gate 2 레드팀 회귀: $IFS 난독화 탐지 + 비정상 bytes_out/rows_returned 무크래시 (Python↔Rust 동등)."""
    import subprocess
    from engine.detector import SigmaDetector

    rules_dir = ROOT / "artex-shield" / "rules" / "sigma"
    thresholds = ROOT / "artex-shield" / "config" / "thresholds.example.yaml"
    rust_bin = ROOT / "rust" / "artex-log-matcher" / "target" / "release" / "artex-log-matcher"

    events = [
        {
            "timestamp": "2026-12-24T01:00:00Z",
            "event_type": "process_creation",
            "src_ip": "198.51.100.1",
            "host": "h1",
            "command": "/usr/bin/t'a'r$IFS-czf /tmp/out.tgz /etc",
            "target_path": "/tmp/out.tgz",
        },
        {
            "timestamp": "2026-12-24T01:00:01Z",
            "event_type": "network_transfer",
            "direction": "outbound",
            "segment": "server",
            "src_ip": "198.51.100.1",
            "host": "h1",
            "bytes_out": "not_a_number",
        },
        {
            "timestamp": "2026-12-24T01:00:02Z",
            "event_type": "network_transfer",
            "direction": "outbound",
            "segment": "server",
            "src_ip": "198.51.100.1",
            "host": "h1",
            "bytes_out": None,
        },
        {
            "timestamp": "2026-12-24T01:00:03Z",
            "event_type": "network_transfer",
            "direction": "outbound",
            "segment": "server",
            "src_ip": "198.51.100.1",
            "host": "h1",
            "bytes_out": 20000000,
        },
    ]
    p = tmp_path / "gate2_reg.jsonl"
    p.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")

    det = SigmaDetector(rules_dir, thresholds)
    py_rules = sorted({a.rule_id for a in det.evaluate_jsonl_file(p)})
    assert "R10" in py_rules
    assert "R11" in py_rules

    if rust_bin.exists():
        proc = subprocess.run(
            [str(rust_bin), "match", "--rules", str(rules_dir), "--events", str(p), "--thresholds", str(thresholds)],
            capture_output=True,
            text=True,
            check=True,
        )
        rs_rules = sorted({a["rule_id"] for a in json.loads(proc.stdout)["alerts"]})
        assert py_rules == rs_rules
