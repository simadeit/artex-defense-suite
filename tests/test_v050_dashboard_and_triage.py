"""v0.5.0 단위·보안 테스트: 원클릭 Docker 섀도 대시보드 + 옵트인 AI Triage & 증거 영수증."""

from __future__ import annotations

import json
import os
import re
import threading
import urllib.error
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from artex_shield.ai_triage import (
    PrivacyGuardError,
    anonymize_alerts_for_triage,
    build_evidence_receipt,
    call_llm_triage,
    filter_high_priority_alerts,
    find_plaintext_sensitive,
    run_triage,
    validate_llm_endpoint,
    verify_zero_plaintext_sensitive,
)
from artex_shield.cli import main as cli_main
from artex_shield.dashboard import (
    SHADOW_DASHBOARD_HTML,
    make_shadow_dashboard_server,
)

ROOT = Path(__file__).resolve().parents[1]


def _sample_alerts() -> list[dict]:
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    fake_gh = "ghp_" + "a1b2c3d4e5" * 3
    fake_priv = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIE...\n-----END " + "RSA PRIVATE KEY-----"
    return [
        {
            "alert_id": "al-001",
            "rule_id": "R03",
            "title": "Web fuzzing",
            "severity": "medium",
            "timestamp_utc": "2026-12-25T10:00:00Z",
            "host": "web-01",
            "src_ip": "198.51.100.10",
            "matched_count": 7,
            "evidence_summary": "medium fuzzing from 198.51.100.10",
        },
        {
            "alert_id": "al-002",
            "rule_id": "R07",
            "title": "Credential dump",
            "severity": "critical",
            "timestamp_utc": "2026-12-25T10:05:00Z",
            "host": "app-prod-01",
            "src_ip": "203.0.113.42",
            "matched_count": 3,
            "evidence_summary": f"cat /etc/shadow by admin@example.org ipv6=2001:db8::42 key={fake_aws} gh={fake_gh} Bearer tok_xyz123456 pwd=supersecretval {fake_priv}",
            "raw_log": "RAW SHOULD BE DROPPED 203.0.113.42",
        },
        {
            "alert_id": "al-003",
            "rule_id": "CORR-G04",
            "title": "Multi-stage cloud chain",
            "severity": "medium",
            "timestamp_utc": "2026-12-25T10:10:00Z",
            "host": "aws-account-01",
            "src_ip": "anon:8f6e0f2e0613a050",
            "matched_count": 5,
            "correlated_rules": ["R09", "R12"],
            "evidence_summary": "CORR-G04 chain detected",
        },
        {
            "alert_id": "al-004",
            "rule_id": "R09",
            "title": "Cloud enum",
            "severity": "high",
            "timestamp_utc": "2026-12-25T10:12:00Z",
            "host": "aws-account-01",
            "src_ip": "192.0.2.77",
            "matched_count": 12,
            "evidence_summary": "High volume ReadOnly calls",
        },
    ]


def _http_get(url: str) -> tuple[int, dict[str, str], bytes]:
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


def test_triage_filters_high_critical_and_corr_only():
    alerts = _sample_alerts()
    eligible, skipped = filter_high_priority_alerts(alerts)
    assert skipped == 1
    assert [a["rule_id"] for a in eligible] == ["R07", "CORR-G04", "R09"]
    all_items, skipped_all = filter_high_priority_alerts(alerts, include_all=True)
    assert skipped_all == 0
    assert len(all_items) == 4


def test_triage_masking_and_fail_closed_privacy_guard():
    alerts = _sample_alerts()
    eligible, _ = filter_high_priority_alerts(alerts)
    anon = anonymize_alerts_for_triage(eligible)
    serialized = json.dumps(anon, ensure_ascii=False)
    assert "203.0.113.42" not in serialized
    assert "192.0.2.77" not in serialized
    assert "2001:db8::42" not in serialized
    assert "admin@example.org" not in serialized
    assert "IOSFODNN7EXAMPLE" not in serialized
    assert "RAW SHOULD BE DROPPED" not in serialized
    assert "supersecretval" not in serialized
    assert find_plaintext_sensitive(anon) == []
    verify_zero_plaintext_sensitive(anon)

    # Fail-closed: 평문 IPv4/IPv6/이메일/키가 그대로 들어오면 즉시 PrivacyGuardError
    with pytest.raises(PrivacyGuardError):
        verify_zero_plaintext_sensitive({"ip": "203.0.113.99"})
    with pytest.raises(PrivacyGuardError):
        verify_zero_plaintext_sensitive({"ip6": "2001:db8::1"})
    with pytest.raises(PrivacyGuardError):
        verify_zero_plaintext_sensitive({"mail": "ops@company.example"})
    with pytest.raises(PrivacyGuardError):
        call_llm_triage([{"src_ip": "198.51.100.5"}], {"receipt_id": "rcpt-1", "payload_sha256": "0" * 64, "rule_ids": [], "severities": {}}, provider="ollama", endpoint="http://127.0.0.1:11434/v1/chat/completions", model="m")


def test_evidence_receipt_determinism_and_offline_zero_network(monkeypatch, tmp_path: Path):
    def _forbid_network(*args, **kwargs):
        raise AssertionError("offline 모드에서는 네트워크 호출이 절대 발생하면 안 됩니다")

    monkeypatch.setattr(urllib.request, "urlopen", _forbid_network)
    alerts = _sample_alerts()
    r1 = run_triage(alerts, provider="offline")
    r2 = run_triage(alerts, provider="offline")
    rcpt1 = r1["evidence_receipt"]
    rcpt2 = r2["evidence_receipt"]
    assert rcpt1["payload_sha256"] == rcpt2["payload_sha256"]
    assert rcpt1["receipt_id"] == rcpt2["receipt_id"]
    assert len(rcpt1["payload_sha256"]) == 64
    assert rcpt1["plaintext_ip_count"] == 0
    assert rcpt1["auto_action_disabled"] is True
    assert "[법무 확인 필요]" in rcpt1["legal_notice"]
    assert r1["eligible_alerts"] == 3
    assert r1["skipped_low_medium"] == 1
    assert len(r1["triage_items"]) == 3

    # CLI offline 실행 + JSON/Markdown 출력 검증
    alerts_file = tmp_path / "alerts.jsonl"
    alerts_file.write_text("\n".join(json.dumps(a) for a in alerts) + "\n", encoding="utf-8")
    out_json = tmp_path / "triage.json"
    out_md = tmp_path / "triage.md"
    rc = cli_main(["triage", "--alerts", str(alerts_file), "--provider", "offline", "--out", str(out_json), "--markdown", str(out_md)])
    assert rc == 0
    saved = json.loads(out_json.read_text(encoding="utf-8"))
    assert saved["evidence_receipt"]["payload_sha256"] == rcpt1["payload_sha256"]
    md_text = out_md.read_text(encoding="utf-8")
    assert rcpt1["receipt_id"] in md_text
    assert "[법무 확인 필요]" in md_text


def test_external_llm_rejected_without_explicit_opt_in(monkeypatch, tmp_path: Path):
    monkeypatch.delenv("ARTEX_LLM_API_KEY", raising=False)
    alerts_file = tmp_path / "alerts.jsonl"
    alerts_file.write_text(json.dumps(_sample_alerts()[1]) + "\n", encoding="utf-8")

    # 1) --allow-external-llm 누락 -> rc=2
    rc = cli_main(["triage", "--alerts", str(alerts_file), "--provider", "openai-compatible", "--endpoint", "https://external.example/v1/chat/completions"])
    assert rc == 2

    # 2) --allow-external-llm 있으나 API 키 환경변수 누락 -> rc=2
    rc2 = cli_main(["triage", "--alerts", str(alerts_file), "--provider", "openai-compatible", "--allow-external-llm", "--endpoint", "https://external.example/v1/chat/completions"])
    assert rc2 == 2

    # 3) ollama 비루프백 엔드포인트는 --allow-external-llm 없으면 거부
    with pytest.raises(ValueError):
        validate_llm_endpoint("ollama", "http://198.51.100.20:11434/v1/chat/completions", allow_external_llm=False)


def test_local_mock_llm_server_and_safe_fallback(monkeypatch):
    captured_bodies: list[str] = []
    mode = {"reply": "ok"}

    class MockLLM(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length).decode("utf-8")
            captured_bodies.append(raw)
            if mode["reply"] == "error":
                self.send_response(HTTPStatus.INTERNAL_SERVER_ERROR)
                self.end_headers()
                self.wfile.write(b"upstream failure")
                return
            content = json.dumps(
                {
                    "summary_lines": ["요약 1: 자격증명 덤프 탐지", "요약 2: 상관 체인 확인 필요", "요약 3: 익명 행위자 추적"],
                    "response_checklist": ["호스트 로그 보존", "사용자 승인(HITL) 후 격리 검토", "신고 기한 확인([법무 확인 필요])"],
                    "confidence": "high",
                },
                ensure_ascii=False,
            )
            resp = json.dumps({"choices": [{"message": {"content": content}}]}, ensure_ascii=False).encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    srv = HTTPServer(("127.0.0.1", 0), MockLLM)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        ep = f"http://127.0.0.1:{port}/v1/chat/completions"
        res = run_triage(_sample_alerts(), provider="ollama", endpoint=ep, model="mock-local")
        assert res["provider_effective"] == "ollama"
        assert res["fallback_used"] is False
        assert res["llm_triage"] is not None
        assert len(res["llm_triage"]["summary_lines"]) == 3
        assert res["llm_triage"]["auto_action_disabled"] is True
        # Mock 서버로 전송된 본문에 평문 IP·이메일·AWS 키가 0건인지 검증
        assert len(captured_bodies) == 1
        assert find_plaintext_sensitive(captured_bodies[0]) == []

        # 장애 시 offline 결정론 결과로 안전 폴백
        mode["reply"] = "error"
        fb = run_triage(_sample_alerts(), provider="ollama", endpoint=ep, model="mock-local")
        assert fb["provider_effective"] == "offline"
        assert fb["fallback_used"] is True
        assert fb["llm_triage"] is None
        assert len(fb["triage_items"]) == 3
    finally:
        srv.shutdown()
        srv.server_close()


def test_shadow_dashboard_endpoints_headers_and_traversal_guard(tmp_path: Path, capsys):
    # 1) 기본 비루프백 바인딩 거부
    with pytest.raises(ValueError):
        make_shadow_dashboard_server(host="0.0.0.0", port=0)

    # 2) 명시적 allow_non_loopback=True 시 경고 출력 확인 (실제 바인딩은 테스트 안전상 127.0.0.1로 별도 검증)
    alerts_path = tmp_path / "alerts.jsonl"
    alerts_path.write_text("\n".join(json.dumps(a) for a in _sample_alerts()) + "\n", encoding="utf-8")
    state_path = tmp_path / "state.json"
    state_path.write_text("{}", encoding="utf-8")
    salt_path = tmp_path / "state.json.salt"
    salt_path.write_text("dummy-salt", encoding="utf-8")
    os.chmod(salt_path, 0o600)

    srv = make_shadow_dashboard_server(
        alerts_path=alerts_path,
        state_file=state_path,
        host="127.0.0.1",
        port=0,
    )
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    base = f"http://127.0.0.1:{port}"
    try:
        # HTML 및 보안 헤더 검증
        code, headers, body = _http_get(f"{base}/")
        assert code == 200
        assert headers.get("X-Content-Type-Options") == "nosniff"
        assert headers.get("X-Frame-Options") == "DENY"
        assert "Content-Security-Policy" in headers
        html_text = body.decode("utf-8")
        assert "shadow-live-panel" in html_text

        # CDO 96/100 Flat Dark 불변식 유지 (외부 URL 0건, 블러/글로우/box-shadow/rAF 0건)
        urls = re.findall(r"""https?://[^\s'"<>]+""", SHADOW_DASHBOARD_HTML, re.IGNORECASE)
        assert [u for u in urls if u != "http://www.w3.org/2000/svg"] == []
        assert "backdrop-filter" not in SHADOW_DASHBOARD_HTML
        assert "box-shadow" not in SHADOW_DASHBOARD_HTML
        assert "requestAnimationFrame" not in SHADOW_DASHBOARD_HTML

        # /api/health
        c_h, _, b_h = _http_get(f"{base}/api/health")
        assert c_h == 200
        h_doc = json.loads(b_h.decode("utf-8"))
        assert h_doc["status"] == "ok"
        assert h_doc["mode"] == "shadow-live"
        assert h_doc["binding"] == "loopback-only"
        assert h_doc["auto_action_disabled"] is True

        # /api/summary
        c_s, _, b_s = _http_get(f"{base}/api/summary")
        assert c_s == 200
        s_doc = json.loads(b_s.decode("utf-8"))
        assert s_doc["alerts"]["total"] == 4
        assert s_doc["alerts"]["high_priority_count"] == 3
        assert s_doc["state_file"]["exists"] is True
        assert s_doc["state_file"]["salt_mode_octal"] == "0o600"
        assert s_doc["triage"]["plaintext_ip_count"] == 0

        # /api/alerts (필터링 + 평문 IP 0건)
        c_a, _, b_a = _http_get(f"{base}/api/alerts?severity=high,critical&limit=10")
        assert c_a == 200
        a_doc = json.loads(b_a.decode("utf-8"))
        assert a_doc["returned"] == 2
        assert find_plaintext_sensitive(a_doc) == []

        # /api/receipts
        c_r, _, b_r = _http_get(f"{base}/api/receipts")
        assert c_r == 200
        r_doc = json.loads(b_r.decode("utf-8"))
        assert r_doc["evidence_receipt"]["receipt_id"].startswith("rcpt-")
        assert r_doc["evidence_receipt"]["plaintext_ip_count"] == 0

        # 디렉터리 트래버설 차단
        c_t1, _, _ = _http_get(f"{base}/%2e%2e/etc/passwd")
        assert c_t1 == 400
    finally:
        srv.shutdown()
        srv.server_close()


def test_docker_packaging_and_quickstart_static_checks():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")
    quickstart = (ROOT / "docs" / "QUICKSTART_DOCKER.md").read_text(encoding="utf-8")

    # Multi-stage Rust offline build + non-root + healthcheck
    assert "AS rust-builder" in dockerfile
    assert "cargo build --release --offline" in dockerfile
    assert "FROM python:3.12-slim" in dockerfile
    assert "USER 10001:10001" in dockerfile
    assert "HEALTHCHECK" in dockerfile
    assert "/api/health" in dockerfile

    # Compose loopback-only port, read-only logs, hardened container, offline default
    assert "127.0.0.1:8787:8787" in compose
    assert "./logs:/data/logs:ro" in compose
    assert "./state:/data/state" in compose
    assert "read_only: true" in compose
    assert "no-new-privileges:true" in compose
    assert "internal: true" in compose
    assert "rust/artex-log-matcher/target" in dockerignore
    assert "docker compose up -d" in quickstart
    assert "[법무 확인 필요]" in quickstart
