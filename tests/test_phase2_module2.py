"""Phase 2 (v0.3.0) 모듈 2 단위·통합 테스트.

대상:
  1) Falco JSONL / Linux auditd JSONL·KV / Railway 프리셋 클린룸 파서
  2) POSIX 경로 정규화·헤더/키 대소문자 정규화·제어문자 이스케이프·교차 호스트 상관
  3) watch / serve CLI 및 로컬 127.0.0.1 목 서버 대상 Opt-in 마스킹 웹훅 검증
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SHIELD_ROOT = ROOT / "artex-shield"
if str(SHIELD_ROOT) not in sys.path:
    sys.path.insert(0, str(SHIELD_ROOT))

from engine.detector import (  # noqa: E402
    SigmaDetector,
    escape_control_chars,
    normalize_event_for_ingest,
    normalize_posix_path,
)
from engine.parsers import (  # noqa: E402
    FALCO_TRADEMARK_NOTICE,
    StreamNormalizer,
    normalize_auditd,
    normalize_falco,
)
from engine.realtime import (  # noqa: E402
    IngestServerState,
    build_startup_banner,
    create_ingest_server,
    run_watch_stream,
)
from engine.webhook import (  # noqa: E402
    ALLOWED_WEBHOOK_FIELDS,
    format_masked_webhook_payload,
    mask_ip_24,
)

RULES_DIR = SHIELD_ROOT / "rules" / "sigma"
THRESHOLDS = SHIELD_ROOT / "config" / "thresholds.example.yaml"


def test_falco_trademark_notice_and_rule_mapping() -> None:
    assert "CNCF" in FALCO_TRADEMARK_NOTICE
    assert "Falco" in FALCO_TRADEMARK_NOTICE

    falco_lines = [
        # R17: webapp child shell
        {
            "time": "2026-12-25T01:00:00Z",
            "rule": "Terminal shell in container",
            "priority": "Notice",
            "output_fields": {
                "proc.pname": "php-fpm",
                "proc.name": "bash",
                "proc.exepath": "/bin/bash",
                "proc.cmdline": "bash -c id",
                "container.id": "abc123456789",
                "k8s.pod.name": "web-pod-1",
            },
        },
        # R07: credential dump
        {
            "time": "2026-12-25T01:00:05Z",
            "rule": "Credential dump attempt",
            "priority": "Critical",
            "output_fields": {
                "proc.name": "python3",
                "proc.cmdline": "python3 dump.py --target lsass minidump",
                "k8s.pod.name": "web-pod-1",
            },
        },
        # R13: privilege change
        {
            "time": "2026-12-25T01:00:10Z",
            "rule": "Privilege escalation via sudoers",
            "priority": "Critical",
            "output_fields": {
                "proc.name": "usermod",
                "proc.cmdline": "usermod -aG sudo www-data",
                "k8s.pod.name": "web-pod-1",
            },
        },
        # R19b: webroot script write with relative traversal path
        {
            "time": "2026-12-25T01:00:15Z",
            "rule": "Write below webroot",
            "priority": "Error",
            "output_fields": {
                "evt.type": "openat",
                "evt.arg.flags": "O_WRONLY|O_CREAT",
                "proc.cwd": "/var/tmp",
                "fd.name": "../www/shell.php",
                "k8s.pod.name": "web-pod-1",
            },
        },
        # R19a: persistence authorized_keys
        {
            "time": "2026-12-25T01:00:20Z",
            "rule": "Modify SSH authorized_keys",
            "priority": "Error",
            "output_fields": {
                "evt.type": "openat",
                "evt.arg.flags": "O_WRONLY",
                "fd.name": "/root/.ssh/authorized_keys",
                "k8s.pod.name": "web-pod-1",
            },
        },
        # R18a: secret file read
        {
            "time": "2026-12-25T01:00:25Z",
            "rule": "Read runtime secret file",
            "priority": "Warning",
            "output_fields": {
                "evt.type": "openat",
                "evt.arg.flags": "O_RDONLY",
                "fd.name": "/app/.env",
                "k8s.pod.name": "web-pod-1",
            },
        },
        # R20: proxy listener
        {
            "time": "2026-12-25T01:00:30Z",
            "rule": "Unauthorized proxy listener",
            "priority": "Critical",
            "output_fields": {
                "proc.name": "socat",
                "proc.cmdline": "socat TCP-LISTEN:8888,fork TCP:10.0.0.5:3306",
                "fd.lport": "8888",
                "k8s.pod.name": "web-pod-1",
            },
        },
    ]
    text = "\n".join(json.dumps(r) for r in falco_lines) + "\n"
    events, total, skipped = normalize_falco(text)
    assert total == 7 and skipped == 0 and len(events) == 7
    assert any(e.get("event_type") == "secret_file_read" for e in events)
    assert any(e.get("target_path") == "/var/www/shell.php" for e in events)

    det = SigmaDetector(RULES_DIR, THRESHOLDS)
    # Add a db_audit event so R18 chain completes with R18a
    events.append({
        "timestamp": "2026-12-25T01:00:35Z",
        "event_type": "db_audit",
        "host": "web-pod-1",
        "src_ip": "local",
        "rows_returned": 2500,
    })
    rule_ids = {a.rule_id for a in det.evaluate_events(events)}
    for expected_id in ("R07", "R13", "R17", "R18", "R19", "R20"):
        assert expected_id in rule_ids, f"Missing {expected_id} in {rule_ids}"


def test_auditd_kv_and_jsonl_parsers() -> None:
    kv_log = "\n".join([
        'type=SYSCALL msg=audit(1766624400.100:101): arch=c000003e syscall=257 uid=33 auid=4294967295 comm="php-fpm" exe="/usr/sbin/php-fpm"',
        'type=CWD msg=audit(1766624400.100:101): cwd="/var/tmp"',
        'type=PATH msg=audit(1766624400.100:101): item=0 name="../www/backdoor.php" nametype=CREATE',
        'type=SYSCALL msg=audit(1766624405.200:102): arch=c000003e syscall=59 uid=33 auid=1000 comm="bash" exe="/bin/bash" parent_comm="nginx"',
        'type=EXECVE msg=audit(1766624405.200:102): argc=3 a0="bash" a1="-c" a2=6375726C20687474703A2F2F3132372E302E302E31',
    ]) + "\n"
    events, total, skipped = normalize_auditd(kv_log)
    assert total == 5 and skipped == 0 and len(events) == 2
    assert events[0]["target_path"] == "/var/www/backdoor.php"
    assert events[0]["event_type"] == "file_write"
    assert events[1]["event_type"] == "process_creation"
    assert "curl" in events[1]["command"]

    jsonl_log = json.dumps({
        "type": "EXECVE",
        "timestamp": "2026-12-25T01:05:00Z",
        "exe": "/bin/sh",
        "comm": "sh",
        "parent_comm": "node",
        "uid": 1000,
        "auid": 1000,
        "cwd": "/srv/app",
        "a0": "sh",
        "a1": "-c",
        "a2": "wget http://127.0.0.1/x",
    }) + "\n"
    j_events, j_total, j_skipped = normalize_auditd(jsonl_log)
    assert j_total == 1 and j_skipped == 0 and len(j_events) == 1

    det = SigmaDetector(RULES_DIR, THRESHOLDS)
    rule_ids = {a.rule_id for a in det.evaluate_events(events + j_events)}
    assert "R19" in rule_ids
    assert "R17" in rule_ids


def test_railway_preset_stderr_info_and_ignore_path() -> None:
    norm = StreamNormalizer(preset="railway", ignore_paths=["/metrics"])
    lines = [
        json.dumps({"timestamp": "2026-12-25T01:00:00Z", "service": "api", "level": "error", "message": "INFO: Gunicorn worker booted"}),
        json.dumps({"timestamp": "2026-12-25T01:00:01Z", "method": "GET", "host": "api.up.railway.app", "path": "/api/health", "http_status": 200, "src_ip": "198.51.100.1"}),
        json.dumps({"timestamp": "2026-12-25T01:00:02Z", "method": "GET", "host": "api.up.railway.app", "path": "/metrics", "http_status": 200, "src_ip": "198.51.100.1"}),
        json.dumps({"timestamp": "2026-12-25T01:00:03Z", "method": "GET", "host": "api.up.railway.app", "path": "/api/items", "http_status": 200, "src_ip": "198.51.100.1"}),
    ]
    out = []
    for ln in lines:
        out.extend(norm.feed_line(ln))
    assert norm.stderr_reclassified == 1
    assert norm.ignored_count == 2
    assert len(out) == 2
    assert out[0]["level"] == "info"
    assert out[0]["stream_level"] == "error"
    assert out[1]["path"] == "/api/items"


def test_posix_path_header_normalization_and_cross_host_correlation() -> None:
    assert normalize_posix_path("/var/tmp/../www//shell.php/") == "/var/www/shell.php"
    assert normalize_posix_path("/var/tmp/%252e%252e/www/./x.php") == "/var/www/x.php"
    assert normalize_posix_path("../www/a.php", cwd="/var/tmp") == "/var/www/a.php"
    assert escape_control_chars("ok\n\x1b[31mred\r\t") == "ok red  "

    ev = normalize_event_for_ingest({
        "Host": "web-01\nINJECT",
        "User-Agent": "TestUA\r\n",
        "headers": {"X-Forwarded-Proto": "https", "User-Agent": "AltUA"},
    })
    assert ev["host"] == "web-01 INJECT"
    assert ev["user_agent"] == "TestUA  "
    assert "x-forwarded-proto" in ev["headers"]

    det = SigmaDetector(RULES_DIR, THRESHOLDS)
    events = [
        {
            "timestamp": f"2026-12-25T01:00:{i*2:02d}Z",
            "event_type": "web_access",
            "status_code": "404",
            "host": "edge-01",
            "target_host": "shop.example.local",
            "src_ip": f"198.51.100.{i+1}",
        }
        for i in range(8)
    ]
    events.append({
        "timestamp": "2026-12-25T01:01:00Z",
        "event_type": "deception_hit",
        "host": "edge-01",
        "target_host": "shop.example.local",
        "src_ip": "203.0.113.55",
        "path": "/.env.backup",
    })
    alerts = det.evaluate_events(events)
    assert any(a.rule_id == "R03" and a.src_ip.startswith("distributed:") for a in alerts)
    assert any(a.rule_id == "CORR-R16" and a.level == "high" and a.src_ip.startswith("cross-ip:") for a in alerts)


def test_webhook_allowlist_masking_and_local_mock_delivery() -> None:
    assert mask_ip_24("198.51.100.42") == "198.51.100.0/24"
    sample_alert = {
        "alert_id": "a-1",
        "rule_id": "R17",
        "level": "high",
        "timestamp": "2026-12-25T01:00:00Z",
        "host": "prod-web-01",
        "src_ip": "198.51.100.42",
        "matched_count": 1,
        "command": "curl -H 'Authorization: Bearer super_live_value_999' http://example",
        "raw_line": "SENSITIVE RAW LINE user@example.com 010-1234-5678",
    }
    payload = format_masked_webhook_payload(sample_alert, mask_pii=True)
    assert tuple(payload.keys()) == ALLOWED_WEBHOOK_FIELDS
    dumped = json.dumps(payload)
    assert "198.51.100.0/24" == payload["masked_ip"]
    assert "198.51.100.42" not in dumped
    assert "super_live_value" not in dumped
    assert "SENSITIVE RAW LINE" not in dumped
    assert "user@example.com" not in dumped

    received: list[dict] = []

    class MockHook(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_POST(self) -> None:  # noqa: N802
            n = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(n)
            received.append(json.loads(raw.decode("utf-8")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), MockHook)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        falco_attack = json.dumps({
            "time": "2026-12-25T01:00:00Z",
            "rule": "Terminal shell in container",
            "priority": "Critical",
            "output_fields": {
                "proc.pname": "php-fpm",
                "proc.name": "bash",
                "proc.exepath": "/bin/bash",
                "proc.cmdline": "bash -c 'echo secret_payload_xyz'",
                "fd.rip": "198.51.100.77",
                "k8s.pod.name": "app-pod",
            },
        }) + "\n"

        # 1) dry-run must NOT call webhook
        buf = io.StringIO()
        _, sum_dry = run_watch_stream(
            [falco_attack],
            rules_dir=RULES_DIR,
            thresholds_path=THRESHOLDS,
            preset="falco",
            dry_run=True,
            mask_pii=True,
            webhook_url=f"http://127.0.0.1:{port}/hook",
            out_stream=buf,
            shield_root=SHIELD_ROOT,
        )
        assert sum_dry.alerts_emitted >= 1
        assert sum_dry.webhooks_sent == 0
        assert len(received) == 0

        # 2) Opt-in live delivery to 127.0.0.1 mock server sends allowlist-only masked fields
        buf2 = io.StringIO()
        _, sum_live = run_watch_stream(
            [falco_attack],
            rules_dir=RULES_DIR,
            thresholds_path=THRESHOLDS,
            preset="falco",
            dry_run=False,
            mask_pii=True,
            webhook_url=f"http://127.0.0.1:{port}/hook",
            out_stream=buf2,
            shield_root=SHIELD_ROOT,
        )
        assert sum_live.webhooks_sent >= 1
        assert len(received) >= 1
        hook_msg = received[0]
        assert set(hook_msg.keys()) == set(ALLOWED_WEBHOOK_FIELDS)
        assert hook_msg["masked_ip"] == "198.51.100.0/24"
        assert "secret_payload_xyz" not in json.dumps(hook_msg)
    finally:
        srv.shutdown()
        srv.server_close()


def test_serve_loopback_auth_ingest_formats_and_banner() -> None:
    auth_val = "demo-" + "bearer-1"
    hmac_val = "demo-" + "hmac-1"

    # Non-loopback host must be rejected
    state = IngestServerState(
        rules_dir=RULES_DIR,
        thresholds_path=THRESHOLDS,
        preset="falco",
        bearer_token=auth_val,
        hmac_secret=hmac_val,
    )
    with pytest.raises(ValueError):
        create_ingest_server("0.0.0.0", 0, state)

    srv = create_ingest_server("127.0.0.1", 0, state)
    port = srv.server_address[1]
    banner = build_startup_banner("127.0.0.1", port, preset="falco", token=auth_val, hmac_enabled=True)
    assert "curl " in banner and "/ingest" in banner and "HITL" in banner and "CNCF" in banner

    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        url = f"http://127.0.0.1:{port}/ingest"
        single_body = json.dumps({
            "time": "2026-12-25T01:00:00Z",
            "rule": "Terminal shell",
            "priority": "Critical",
            "output_fields": {
                "proc.pname": "nginx",
                "proc.name": "sh",
                "proc.exepath": "/bin/sh",
                "proc.cmdline": "sh -c id",
                "k8s.pod.name": "edge-1",
            },
        }).encode("utf-8")

        # 1) Unauthorized without Bearer/HMAC -> 401
        req_unauth = urllib.request.Request(url, data=single_body, method="POST")
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(req_unauth, timeout=5)
        assert exc_info.value.code == 401

        # 2) Valid Bearer + HMAC single JSON -> 202 Accepted
        def signed_post(payload_bytes: bytes) -> tuple[int, dict]:
            ts = str(int(time.time()))
            sig = hmac.new(hmac_val.encode("utf-8"), ts.encode("utf-8") + b"." + payload_bytes, hashlib.sha256).hexdigest()
            req = urllib.request.Request(
                url,
                data=payload_bytes,
                headers={
                    "Authorization": f"Bearer {auth_val}",
                    "X-Artex-Timestamp": ts,
                    "X-Artex-Signature": f"sha256={sig}",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))

        st1, d1 = signed_post(single_body)
        assert st1 == 202 and d1["ingested"] == 1 and d1["alerts"] >= 1

        # 3) JSON array -> 202 Accepted
        arr_body = json.dumps([json.loads(single_body.decode()), json.loads(single_body.decode())]).encode("utf-8")
        st2, d2 = signed_post(arr_body)
        assert st2 == 202 and d2["ingested"] == 2

        # 4) NDJSON -> 202 Accepted
        nd_body = single_body + b"\n" + single_body + b"\n"
        st3, d3 = signed_post(nd_body)
        assert st3 == 202 and d3["ingested"] == 2

        # 5) /health and /metrics -> 200
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as r:
            assert r.status == 200
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as r:
            metrics = json.loads(r.read().decode("utf-8"))
            assert metrics["ingested"] == 5 and metrics["dropped"] == 0
    finally:
        srv.shutdown()
        srv.server_close()


def test_cli_watch_help_and_wodybody_smoke() -> None:
    sample = Path("/workspace/artex-verify/wodybody-sample/railway-http-masked.jsonl")
    if not sample.exists():
        pytest.skip("WodyBody sample not present in environment")
    text = sample.read_text(encoding="utf-8")

    # 1) 기본 --preset railway: 헬스체크 경로 자동 제외, 오류 0 · 드롭 0 · HIGH/CRITICAL 오탐 0
    proc_default = subprocess.run(
        [sys.executable, "-m", "artex_shield", "watch", "--stdin", "--preset", "railway", "--dry-run"],
        input=text,
        capture_output=True,
        text=True,
        cwd=str(ROOT),
        timeout=30,
    )
    assert proc_default.returncode == 0, proc_default.stderr
    assert "processed=2000" in proc_default.stderr
    assert "dropped=0" in proc_default.stderr
    assert "parse_errors=0" in proc_default.stderr
    for ln in proc_default.stdout.splitlines():
        if ln.strip():
            al = json.loads(ln)
            assert al["severity"] not in ("high", "critical"), f"Unexpected high/critical alert: {al}"

    # 2) QA 스모크 404 경로 --ignore-path 제외 시 전체 경보 0건
    proc_clean = subprocess.run(
        [
            sys.executable, "-m", "artex_shield", "watch", "--stdin", "--preset", "railway",
            "--ignore-path", "/api/rooms/smoke-check-nonexistent",
            "--ignore-path", "/api/rooms/nonexistent-smoke-qa",
            "--dry-run",
        ],
        input=text,
        capture_output=True,
        text=True,
        cwd=str(ROOT),
        timeout=30,
    )
    assert proc_clean.returncode == 0, proc_clean.stderr
    assert proc_clean.stdout.strip() == "", f"Unexpected alerts after --ignore-path: {proc_clean.stdout[:300]}"
    assert "processed=2000" in proc_clean.stderr
    assert "dropped=0" in proc_clean.stderr
    assert "parse_errors=0" in proc_clean.stderr
    assert "alerts=0" in proc_clean.stderr
