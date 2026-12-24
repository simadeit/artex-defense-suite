"""Phase 2 (v0.3.0) 모듈 3 — 실시간 SSE 라이브 대시보드 & CDO 스펙 검증 테스트."""

from __future__ import annotations

import json
import re
import sys
import threading
import time
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SHIELD_ROOT = ROOT / "artex-shield"
if str(SHIELD_ROOT) not in sys.path:
    sys.path.insert(0, str(SHIELD_ROOT))

from dashboard.server import HTML, make_dashboard_server  # noqa: E402
from engine.realtime import IngestServerState, create_ingest_server  # noqa: E402

RULES_DIR = SHIELD_ROOT / "rules" / "sigma"
THRESHOLDS = SHIELD_ROOT / "config" / "thresholds.example.yaml"


def test_cdo_spec_html_contract_and_zero_external_assets() -> None:
    # 외부 CDN/폰트/스크립트 로드 0건
    assert not re.search(r'(?i)(?:src|href)\s*=\s*["\']https?://', HTML)
    assert "fonts.googleapis.com" not in HTML
    assert "cdn.jsdelivr.net" not in HTML

    # CDO 상단 단일 상태 스트립 + 상태 3종 + tabular-nums
    assert 'id="st-badge"' in HTML
    assert "● LIVE" in HTML
    assert "RECONNECTING" in HTML
    assert "BATCH" in HTML
    assert "tabular-nums" in HTML
    assert 'id="st-eps"' in HTML
    assert 'id="st-drop"' in HTML
    assert 'id="st-last"' in HTML

    # 1000ms 배치 DOM 플러시 + 최대 200행 캡 + Auto-Pause + 수동 토글
    assert "setInterval(flushLive,1000)" in HTML
    assert "MAX_ROWS=200" in HTML
    assert "AUTO-PAUSE" in HTML
    assert "y>8||sy>8" in HTML
    assert 'id="btn-pause"' in HTML

    # 시각 피드백 절제: 2px 좌측 보더 1.5s, 깜빡임·글로우·토스트 금지
    assert "tr.row-new td:first-child{border-left:2px solid var(--accent)}" in HTML
    assert "1500" in HTML
    assert "@keyframes" not in HTML
    assert "box-shadow" not in HTML

    # 하단 1줄 메타 바: Webhook Opt-in + HITL 1줄 고지
    assert "Webhook Opt-in: OFF (기본)" in HTML
    assert "마스킹 적용" in HTML
    assert "HITL 필수" in HTML


def test_serve_sse_live_dashboard_and_200_row_cap() -> None:
    state = IngestServerState(
        rules_dir=RULES_DIR,
        thresholds_path=THRESHOLDS,
        preset="falco",
        dry_run=True,
        mask_pii=True,
    )
    server = create_ingest_server("127.0.0.1", 0, state)
    port = server.server_address[1]
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    try:
        # 1) GET / returns dashboard HTML with security headers
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
            assert r.status == 200
            body = r.read().decode("utf-8")
            assert "ARTEX Shield" in body
            assert r.headers.get("X-Frame-Options") == "DENY"
            assert r.headers.get("X-Content-Type-Options") == "nosniff"
            assert "default-src 'self'" in (r.headers.get("Content-Security-Policy") or "")

        # 2) GET /api/report returns live mode snapshot
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/report", timeout=5) as r:
            doc = json.loads(r.read().decode("utf-8"))
            assert doc["mode"] == "live"
            assert doc["available"] is True
            assert doc["webhook_enabled"] is False
            assert doc["preset"] == "falco"

        # 3) Connect to SSE /events and receive snapshot + live alert after POST /ingest
        received: list[str] = []

        def read_sse() -> None:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/events", timeout=8) as r:
                assert "text/event-stream" in (r.headers.get("Content-Type") or "")
                deadline = time.time() + 5.0
                while time.time() < deadline:
                    line = r.readline().decode("utf-8", errors="replace")
                    if not line:
                        break
                    received.append(line)
                    if any("event: alert" in x for x in received) and any("event: metrics" in x for x in received):
                        break

        sse_th = threading.Thread(target=read_sse, daemon=True)
        sse_th.start()
        time.sleep(0.25)

        falco_payload = json.dumps([
            {
                "time": "2026-12-25T02:10:00Z",
                "rule": "Terminal shell in container",
                "priority": "Critical",
                "output_fields": {
                    "proc.pname": "php-fpm",
                    "proc.name": "bash",
                    "proc.exepath": "/bin/bash",
                    "proc.cmdline": "bash -c id",
                    "k8s.pod.name": "web-pod-live",
                },
            },
            {
                "time": "2026-12-25T02:10:02Z",
                "rule": "Unauthorized proxy listener",
                "priority": "Critical",
                "output_fields": {
                    "proc.name": "socat",
                    "proc.cmdline": "socat TCP-LISTEN:8888,fork TCP:10.0.0.5:3306",
                    "fd.lport": "8888",
                    "k8s.pod.name": "web-pod-live",
                },
            },
        ]).encode("utf-8")
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/ingest",
            data=falco_payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            assert r.status == 202
            res = json.loads(r.read().decode("utf-8"))
            assert res["ingested"] == 2
            assert res["alerts"] >= 2

        sse_th.join(timeout=5)
        joined = "".join(received)
        assert "event: snapshot" in joined
        assert "event: alert" in joined
        assert "event: metrics" in joined
        assert "R17" in joined or "R20" in joined

        # 4) /metrics includes live eps and last_event_at
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as r:
            m = json.loads(r.read().decode("utf-8"))
            assert m["ingested"] == 2
            assert m["eps"] > 0
            assert m["last_event_at"] == "2026-12-25T02:10:02Z"
            assert m["webhook_enabled"] is False
    finally:
        server.shutdown()
        server.server_close()


def test_batch_dashboard_mode_preserved(tmp_path: Path) -> None:
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"alerts": [], "summary": {"detection_rate_percent": 100}}), encoding="utf-8")
    srv = make_dashboard_server(report, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/report", timeout=5) as r:
            d = json.loads(r.read().decode("utf-8"))
            assert d["mode"] == "batch"
            assert d["available"] is True
    finally:
        srv.shutdown()
        srv.server_close()
