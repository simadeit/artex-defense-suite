"""Phase 2 제3자 QA · 레드팀 P0/P1 수정 회귀 테스트."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SHIELD = REPO / "artex-shield"
if str(SHIELD) not in sys.path:
    sys.path.insert(0, str(SHIELD))

from dashboard.server import HTML  # noqa: E402
from engine.realtime import AsyncPriorityWebhookDispatcher, run_watch_stream  # noqa: E402

RULES = SHIELD / "rules" / "sigma"
THRESH = SHIELD / "config" / "thresholds.example.yaml"


def test_p0_rust_watch_no_pipe_deadlock_on_alert_burst() -> None:
    """P0-1: 대량 경보 스트림에서 watch --engine rust 파이프 교착 없이 정상 종료해야 한다."""
    lines = []
    # 120 distinct IPs each hitting deception_hit -> 120+ high alerts (>64KB stdout)
    for i in range(180):
        lines.append(
            json.dumps(
                {
                    "timestamp": "2026-12-24T20:00:00Z",
                    "event_type": "deception_hit",
                    "host": f"web-{i % 5}",
                    "src_ip": f"198.51.100.{(i % 250) + 1}",
                    "path": f"/.env.{i}",
                }
            )
            + "\n"
        )
    buf = io.StringIO()
    alerts, summary = run_watch_stream(
        lines,
        rules_dir=RULES,
        thresholds_path=THRESH,
        preset="jsonl",
        dry_run=True,
        out_stream=buf,
        use_rust=True,
        shield_root=SHIELD,
    )
    assert summary.engine_used == "rust"
    assert summary.processed == 180
    assert len(alerts) >= 180
    assert len([l for l in buf.getvalue().splitlines() if l.strip()]) == len(alerts)


def test_p1_async_priority_webhook_delivers_high_ahead_of_medium() -> None:
    """P1-1: AsyncPriorityWebhookDispatcher가 MEDIUM 백로그보다 HIGH/CRITICAL을 우선 전송한다."""
    received: list[str] = []
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            doc = json.loads(body.decode("utf-8"))
            time.sleep(0.03)
            with lock:
                received.append(doc.get("rule_id", ""))
            self.send_response(200)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        disp = AsyncPriorityWebhookDispatcher(f"http://127.0.0.1:{port}/hook", mask_pii=True)
        for i in range(15):
            disp.enqueue({"rule_id": f"R03-{i}", "level": "medium", "host": "h", "src_ip": "198.51.100.1"}, i + 1)
        disp.enqueue({"rule_id": "R22-HIGH", "level": "high", "host": "h", "src_ip": "198.51.100.9"}, 100)
        disp.enqueue({"rule_id": "R99-CRIT", "level": "critical", "host": "h", "src_ip": "198.51.100.9"}, 101)
        sent, failures = disp.close(timeout=15.0)
        assert failures == 0
        assert sent == 17
        # CRITICAL과 HIGH가 15개 MEDIUM 전체 뒤가 아니라 초반(앞쪽 5건 이내)에 도착해야 함
        assert received.index("R99-CRIT") < 5
        assert received.index("R22-HIGH") < 5
    finally:
        srv.shutdown()
        srv.server_close()


def test_ui_p1_sample_falco_onboarding_and_empty_stdin_notice() -> None:
    """UI-P1-1: samples/falco_events.jsonl이 존재하고 README 명령 그대로 동작하며, 빈 입력 시 안내를 출력한다."""
    sample = REPO / "samples" / "falco_events.jsonl"
    assert sample.is_file()
    p = subprocess.run(
        [sys.executable, "-m", "artex_shield", "watch", "--preset", "falco", "--dry-run"],
        input=sample.read_text(encoding="utf-8"),
        capture_output=True,
        text=True,
        cwd=str(REPO),
    )
    assert p.returncode == 0
    assert len([l for l in p.stdout.splitlines() if l.strip()]) >= 1

    p_empty = subprocess.run(
        [sys.executable, "-m", "artex_shield", "watch", "--stdin", "--preset", "falco", "--dry-run"],
        input="",
        capture_output=True,
        text=True,
        cwd=str(REPO),
    )
    assert p_empty.returncode == 0
    assert "안내: 입력된 로그가 0줄입니다" in p_empty.stderr


def test_ui_p1_p2_dashboard_sticky_mobile_cards_and_cdo_polish() -> None:
    """UI-P1-2/3 + CDO P2 2건: sticky 상태 스트립, 640px 모바일 카드+44px 터치, CRITICAL 0 중립색, KST 시각."""
    assert "position:sticky;top:0;z-index:20" in HTML
    assert "@media(max-width:640px)" in HTML
    assert "min-height:44px" in HTML
    assert "has-crit" in HTML
    assert "KST" in HTML
    assert "empty-row" in HTML
