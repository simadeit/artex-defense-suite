"""Phase 3 1차 구현 Tier 1 테스트:
- RT-P3-05: mTLS opt-in (미인증·미신뢰 클라이언트 차단, 유효 Lab CA 클라이언트 허용)
- RT-P3-06: HMAC-SHA256 ±300초 + Nonce/서명 리플레이 차단 (401/409) + --hmac-secret-env fail-closed
- RT-P3-07: Per-IP 토큰 버킷 레이트 리밋(429) + 페이로드 상한(413) + Slowloris 타임아웃(408/연결종료)
- RT-P3-08: 스키마 퍼징 하드닝 (깊은 중첩·비정상 UTF-8·미정규화 원본 → 무크래시 + [경고][schema])
- G-04: AntiFox CloudTrail 상관 (AccessDenied 버스트 → GetSecretValue/S3 성공 Python↔Rust 동등 + 정상 대조군 오탐 0건)
- 공통 경보 키 계약 v1 (bundle_id·chain_head_hash·dedup_key·hitl_required·src_ip_anon·timestamp_utc·session_id·event_id) + DFIR 검증기 연동
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SHIELD_ROOT = REPO_ROOT / "artex-shield"
RULES_DIR = SHIELD_ROOT / "rules" / "sigma"
THRESHOLDS_PATH = SHIELD_ROOT / "config" / "thresholds.example.yaml"
VERIFY_CLI = REPO_ROOT / "tools" / "verify_forensic_chain.py"

if str(SHIELD_ROOT) not in sys.path:
    sys.path.insert(0, str(SHIELD_ROOT))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from engine.detector import SigmaDetector  # noqa: E402
from engine.parsers import StreamNormalizer  # noqa: E402
from engine.realtime import (  # noqa: E402
    IngestServerState,
    PerIpRateLimiter,
    ReplayNonceCache,
    create_ingest_server,
    enrich_alert_contract,
    find_rust_matcher,
)


def _ensure_rust_binary() -> Path:
    bin_path = find_rust_matcher(SHIELD_ROOT)
    if bin_path is None or not bin_path.exists():
        subprocess.run(
            ["cargo", "build", "--manifest-path", str(REPO_ROOT / "rust" / "artex-log-matcher" / "Cargo.toml")],
            check=True,
            cwd=str(REPO_ROOT),
        )
        bin_path = find_rust_matcher(SHIELD_ROOT)
    assert bin_path is not None and bin_path.exists()
    return bin_path


def _gen_mtls_certs(tmp_path: Path) -> dict[str, Path]:
    """로컬 임시 디렉터리(tmp_path)에만 테스트용 CA·서버·유효 클라이언트·자체서명 클라이언트 인증서를 생성한다."""
    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("openssl CLI not available")

    def run_ssl(args: list[str]) -> None:
        subprocess.run([openssl, *args], check=True, cwd=str(tmp_path), capture_output=True)

    ca_key = tmp_path / "ca.key"
    ca_crt = tmp_path / "ca.crt"
    srv_key = tmp_path / "server.key"
    srv_csr = tmp_path / "server.csr"
    srv_crt = tmp_path / "server.crt"
    srv_ext = tmp_path / "server.ext"
    cli_key = tmp_path / "client.key"
    cli_csr = tmp_path / "client.csr"
    cli_crt = tmp_path / "client.crt"
    bad_key = tmp_path / "bad_client.key"
    bad_crt = tmp_path / "bad_client.crt"

    srv_ext.write_text("subjectAltName=IP:127.0.0.1,DNS:localhost\n", encoding="utf-8")

    # 1) Lab CA
    run_ssl(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(ca_key), "-out", str(ca_crt), "-days", "1", "-subj", "/CN=ARTEX-Lab-CA"])
    # 2) Server cert signed by Lab CA
    run_ssl(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(srv_key), "-out", str(srv_csr), "-subj", "/CN=127.0.0.1"])
    run_ssl(["x509", "-req", "-in", str(srv_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(srv_crt), "-days", "1", "-extfile", str(srv_ext)])
    # 3) Valid client cert signed by Lab CA
    run_ssl(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(cli_key), "-out", str(cli_csr), "-subj", "/CN=collector.lab.internal"])
    run_ssl(["x509", "-req", "-in", str(cli_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(cli_crt), "-days", "1"])
    # 4) Untrusted self-signed client cert
    run_ssl(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(bad_key), "-out", str(bad_crt), "-days", "1", "-subj", "/CN=untrusted.invalid"])

    return {
        "ca_crt": ca_crt,
        "srv_key": srv_key,
        "srv_crt": srv_crt,
        "cli_key": cli_key,
        "cli_crt": cli_crt,
        "bad_key": bad_key,
        "bad_crt": bad_crt,
    }


# ---------------------------------------------------------------------------
# RT-P3-05: mTLS opt-in
# ---------------------------------------------------------------------------

def test_rt_p3_05_mtls_enforces_client_cert(tmp_path: Path) -> None:
    certs = _gen_mtls_certs(tmp_path)

    state = IngestServerState(rules_dir=RULES_DIR, thresholds_path=THRESHOLDS_PATH, preset="jsonl")
    # mtls_ca without cert/key must fail closed
    with pytest.raises(ValueError):
        create_ingest_server("127.0.0.1", 0, state, mtls_ca=certs["ca_crt"])

    srv = create_ingest_server(
        "127.0.0.1",
        0,
        state,
        tls_cert=certs["srv_crt"],
        tls_key=certs["srv_key"],
        mtls_ca=certs["ca_crt"],
        # mTLS fail-closed 기본 정책: --mtls-ca 사용 시 CN 허용목록 필수.
        mtls_allowed_cn=["collector.lab.internal"],
    )
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        base = f"https://127.0.0.1:{port}"

        # 1) Client WITHOUT cert -> handshake rejected
        ctx_no_client = ssl.create_default_context(cafile=str(certs["ca_crt"]))
        with pytest.raises((ssl.SSLError, urllib.error.URLError, OSError)):
            urllib.request.urlopen(f"{base}/health", context=ctx_no_client, timeout=3)

        # 2) Client with UNTRUSTED self-signed cert -> handshake rejected
        ctx_bad = ssl.create_default_context(cafile=str(certs["ca_crt"]))
        ctx_bad.load_cert_chain(certfile=str(certs["bad_crt"]), keyfile=str(certs["bad_key"]))
        with pytest.raises((ssl.SSLError, urllib.error.URLError, OSError)):
            urllib.request.urlopen(f"{base}/health", context=ctx_bad, timeout=3)

        # 3) Client with VALID Lab CA cert -> accepted (200 /health, 202 /ingest)
        ctx_ok = ssl.create_default_context(cafile=str(certs["ca_crt"]))
        ctx_ok.load_cert_chain(certfile=str(certs["cli_crt"]), keyfile=str(certs["cli_key"]))
        with urllib.request.urlopen(f"{base}/health", context=ctx_ok, timeout=3) as resp:
            assert resp.status == 200
            body = json.loads(resp.read().decode("utf-8"))
            assert body["status"] == "ok"

        payload = json.dumps({
            "timestamp": "2026-12-25T00:00:00Z",
            "event_type": "process_creation",
            "host": "web-lab-01",
            "src_ip": "198.51.100.10",
            "parent_image": "php-fpm",
            "image": "/bin/sh",
            "command": "/bin/sh -c id",
            "session_id": "sess-mtls-01",
            "event_id": "evt-mtls-01",
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{base}/ingest",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, context=ctx_ok, timeout=3) as resp:
            assert resp.status == 202
            doc = json.loads(resp.read().decode("utf-8"))
            assert doc["ingested"] == 1
            assert doc["alerts"] >= 1
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# RT-P3-06: HMAC-SHA256 ±300s + Nonce Replay Defense
# ---------------------------------------------------------------------------

def test_rt_p3_06_hmac_window_and_nonce_replay() -> None:
    hmac_key = "synth-unit-key-" + "0001"
    state = IngestServerState(
        rules_dir=RULES_DIR,
        thresholds_path=THRESHOLDS_PATH,
        preset="jsonl",
        hmac_secret=hmac_key,
    )
    srv = create_ingest_server("127.0.0.1", 0, state)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        url = f"http://127.0.0.1:{port}/ingest"
        body = json.dumps({
            "timestamp": "2026-12-25T00:00:00Z",
            "event_type": "web_access",
            "host": "web-lab-01",
            "src_ip": "198.51.100.20",
            "path": "/ok",
            "status_code": 200,
        }).encode("utf-8")

        def post_hmac(ts_val: int, nonce: str | None, data: bytes = body) -> int:
            ts_str = str(ts_val)
            headers = {"Content-Type": "application/json", "X-ARTEX-Timestamp": ts_str}
            if nonce is not None:
                headers["X-ARTEX-Nonce"] = nonce
                msg = ts_str.encode("utf-8") + b"." + nonce.encode("utf-8") + b"." + data
            else:
                msg = ts_str.encode("utf-8") + b"." + data
            sig = hmac.new(hmac_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()
            headers["X-ARTEX-Signature"] = f"sha256={sig}"
            req = urllib.request.Request(url, data=data, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=3) as resp:
                    return resp.status
            except urllib.error.HTTPError as exc:
                return exc.code

        now = int(time.time())
        # 1) Valid fresh nonce -> 202
        assert post_hmac(now, "nonce-unique-001") == 202
        # 2) Immediate replay with same nonce -> 409
        assert post_hmac(now, "nonce-unique-001") == 409
        # 3) Timestamp outside ±300s (past & future) -> 401
        assert post_hmac(now - 360, "nonce-expired-002") == 401
        assert post_hmac(now + 360, "nonce-future-003") == 401
        # 4) Legacy without X-ARTEX-Nonce: first -> 202, exact replay -> 409
        assert post_hmac(now, None) == 202
        assert post_hmac(now, None) == 409
        assert state.replay_rejected >= 2
    finally:
        srv.shutdown()
        srv.server_close()


def test_rt_p3_06_cli_hmac_secret_env_fail_closed() -> None:
    env = dict(os.environ)
    env.pop("ARTEX_TEST_MISSING_HMAC_ENV", None)
    proc = subprocess.run(
        [sys.executable, "-m", "artex_shield", "serve", "--hmac-secret-env", "ARTEX_TEST_MISSING_HMAC_ENV"],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.returncode != 0
    assert "ARTEX_TEST_MISSING_HMAC_ENV" in (proc.stderr + proc.stdout)


def test_replay_nonce_cache_bounded() -> None:
    cache = ReplayNonceCache(max_entries=16, ttl_secs=600)
    t0 = 1_700_000_000.0
    for i in range(40):
        assert cache.check_and_record(f"n-{i}", now_epoch=t0 + i) is True
    assert len(cache._entries) <= 16
    assert cache.check_and_record("n-39", now_epoch=t0 + 41) is False


# ---------------------------------------------------------------------------
# RT-P3-07: Per-IP Rate Limit (429) + Payload Cap (413) + Slowloris (408/close)
# ---------------------------------------------------------------------------

def test_rt_p3_07_rate_limit_body_cap_and_slowloris() -> None:
    state = IngestServerState(
        rules_dir=RULES_DIR,
        thresholds_path=THRESHOLDS_PATH,
        preset="jsonl",
        rate_limit_rps=0.5,
        rate_limit_burst=2,
        max_body_bytes=256,
        request_timeout_sec=0.7,
    )
    srv = create_ingest_server("127.0.0.1", 0, state)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        url = f"http://127.0.0.1:{port}/ingest"
        small = b'{"timestamp":"2026-12-25T00:00:00Z","event_type":"web_access","host":"h1","src_ip":"198.51.100.30","path":"/a","status_code":200}'

        # 1) First 2 burst requests -> 202, 3rd rapid request -> 429 with Retry-After
        for _ in range(2):
            req = urllib.request.Request(url, data=small, headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=3) as resp:
                assert resp.status == 202

        req3 = urllib.request.Request(url, data=small, headers={"Content-Type": "application/json"}, method="POST")
        with pytest.raises(urllib.error.HTTPError) as exc_429:
            urllib.request.urlopen(req3, timeout=3)
        assert exc_429.value.code == 429
        assert exc_429.value.headers.get("Retry-After") == "1"
        assert state.rate_limited >= 1

        # 2) Slowloris partial body stalls beyond request_timeout_sec -> 408 or closed, daemon remains healthy
        sock = socket.create_connection(("127.0.0.1", port), timeout=3.0)
        try:
            sock.sendall(b"POST /ingest HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100\r\n\r\n{\"partial\":")
            sock.settimeout(2.5)
            resp_data = sock.recv(1024)
            # Either 408 timeout, 429 (if burst not yet refilled), or clean socket close (b"")
            assert resp_data == b"" or b"408" in resp_data or b"429" in resp_data
        finally:
            sock.close()

        # Daemon is still alive and serves /health
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=3) as r:
            assert r.status == 200
    finally:
        srv.shutdown()
        srv.server_close()


def test_rt_p3_07_payload_too_large_413_and_bounded_ip_table() -> None:
    limiter = PerIpRateLimiter(rate_per_sec=10.0, burst=5, max_ips=16)
    for i in range(60):
        assert limiter.allow(f"198.51.100.{i}", now_mono=100.0) is True
    assert len(limiter._buckets) <= 16

    state = IngestServerState(
        rules_dir=RULES_DIR,
        thresholds_path=THRESHOLDS_PATH,
        preset="jsonl",
        max_body_bytes=128,
    )
    srv = create_ingest_server("127.0.0.1", 0, state)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        big = b"{" + b'"x":"' + (b"a" * 200) + b'"}'
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/ingest",
            data=big,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_413:
            urllib.request.urlopen(req, timeout=3)
        assert exc_413.value.code == 413
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# RT-P3-08: Schema Fuzzing Hardening (Rust stream + Python parsers)
# ---------------------------------------------------------------------------

def test_rt_p3_08_schema_fuzzing_rust_and_python() -> None:
    rust_bin = _ensure_rust_binary()
    sentinel_before = json.dumps({
        "timestamp": "2026-12-01T00:00:00Z",
        "event_type": "process_creation",
        "host": "web-lab-01",
        "src_ip": "127.0.0.1",
        "parent_image": "php-fpm",
        "image": "/bin/sh",
        "command": "/bin/sh -c id",
    })
    sentinel_after = json.dumps({
        "timestamp": "2026-12-01T00:00:20Z",
        "event_type": "process_creation",
        "host": "web-lab-01",
        "src_ip": "127.0.0.1",
        "parent_image": "nginx",
        "image": "/bin/bash",
        "command": "/bin/bash -c id",
    })
    deep_nest = "[" * 350 + "]" * 350
    raw_falco = json.dumps({
        "time": "2026-12-01T00:00:05Z",
        "rule": "Terminal shell",
        "priority": "Critical",
        "output_fields": {"proc.name": "sh"},
    })
    raw_unknown_obj = json.dumps({"timestamp": "2026-12-01T00:00:06Z", "custom_field": "no_event_type"})
    oversized = '{"timestamp":"2026-12-01T00:00:07Z","event_type":"web_access","blob":"' + ("A" * 70_000) + '"}'

    fuzz_bytes = (
        sentinel_before.encode("utf-8") + b"\n"
        + raw_falco.encode("utf-8") + b"\n"
        + raw_unknown_obj.encode("utf-8") + b"\n"
        + deep_nest.encode("utf-8") + b"\n"
        + b"\xff\xfe{invalid-utf8-and-json}\n"
        + b"12345\n"
        + oversized.encode("utf-8") + b"\n"
        + sentinel_after.encode("utf-8") + b"\n"
    )

    # 1) Rust stream must not crash, must emit both sentinel R17 alerts, and print [경고][schema]
    proc = subprocess.run(
        [str(rust_bin), "stream", "--rules", str(RULES_DIR), "--thresholds", str(THRESHOLDS_PATH), "--stdin", "--summary"],
        input=fuzz_bytes,
        capture_output=True,
        timeout=15,
    )
    assert proc.returncode == 0
    stderr_text = proc.stderr.decode("utf-8", errors="replace")
    assert "[경고][schema]" in stderr_text
    stdout_lines = [ln for ln in proc.stdout.decode("utf-8", errors="replace").splitlines() if ln.strip()]
    r17_alerts = [json.loads(ln) for ln in stdout_lines if '"R17"' in ln]
    assert len(r17_alerts) >= 2

    # 2) Python StreamNormalizer must not crash (even on 1200-deep nesting) and produce schema_warnings
    norm = StreamNormalizer(preset="jsonl")
    py_deep = '{"a":' * 1200 + "1" + "}" * 1200
    events = []
    for raw_ln in [sentinel_before, raw_falco, raw_unknown_obj, py_deep, "not-json", oversized, sentinel_after]:
        events.extend(norm.feed_line(raw_ln))
    assert len(events) >= 2
    warns = norm.schema_warnings()
    assert len(warns) >= 2


# ---------------------------------------------------------------------------
# G-04: AntiFox CloudTrail Correlation (Python & Rust Parity + Benign Control)
# ---------------------------------------------------------------------------

def test_g04_cloudtrail_access_denied_to_secret_access_parity(tmp_path: Path) -> None:
    rust_bin = _ensure_rust_binary()
    attack_events = [
        {
            "timestamp": "2026-12-25T01:00:00Z",
            "event_type": "cloud_api",
            "host": "aws-cloudtrail",
            "src_ip": "198.51.100.77",
            "account": "AKIA-SYNTH-KEY-01",
            "action": "ListBuckets",
            "error_code": "AccessDenied",
            "result": "denied",
        },
        {
            "timestamp": "2026-12-25T01:03:00Z",
            "event_type": "cloud_api",
            "host": "aws-cloudtrail",
            "src_ip": "198.51.100.77",
            "account": "AKIA-SYNTH-KEY-01",
            "action": "DescribeInstances",
            "error_code": "UnauthorizedOperation",
            "result": "denied",
        },
        {
            "timestamp": "2026-12-25T01:07:00Z",
            "event_type": "cloud_api",
            "host": "aws-cloudtrail",
            "src_ip": "198.51.100.77",
            "account": "AKIA-SYNTH-KEY-02",
            "action": "ListSecrets",
            "error_code": "AccessDeniedException",
            "result": "denied",
        },
        {
            "timestamp": "2026-12-25T01:12:00Z",
            "event_type": "cloud_api",
            "host": "aws-cloudtrail",
            "src_ip": "198.51.100.77",
            "account": "AKIA-SYNTH-KEY-02",
            "action": "GetSecretValue",
            "result": "success",
        },
    ]

    # Python detector
    det = SigmaDetector(RULES_DIR, THRESHOLDS_PATH)
    py_alerts = det.evaluate_events(attack_events)
    py_g04 = [a for a in py_alerts if a.rule_id == "CORR-G04"]
    assert len(py_g04) == 1
    assert py_g04[0].level == "critical"
    assert py_g04[0].requires_hitl is True
    assert py_g04[0].correlated_rules == ["R09", "G-04"]
    assert "다중 자격증명 2종 교체" in py_g04[0].evidence_summary

    # Rust detector parity
    jsonl_path = tmp_path / "g04_attack.jsonl"
    jsonl_path.write_text("\n".join(json.dumps(e) for e in attack_events) + "\n", encoding="utf-8")
    proc = subprocess.run(
        [str(rust_bin), "match", "--rules", str(RULES_DIR), "--thresholds", str(THRESHOLDS_PATH), "--events", str(jsonl_path)],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    rs_parsed = json.loads(proc.stdout)
    rs_alerts = rs_parsed["alerts"] if isinstance(rs_parsed, dict) else rs_parsed
    rs_g04 = [a for a in rs_alerts if a["rule_id"] == "CORR-G04"]
    assert len(rs_g04) == 1
    assert rs_g04[0]["level"] == "critical"
    assert rs_g04[0]["requires_hitl"] is True
    assert rs_g04[0]["correlated_rules"] == ["R09", "G-04"]
    assert "다중 자격증명 2종 교체" in rs_g04[0]["evidence_summary"]

    # Benign control: normal GetSecretValue / S3 GetObject without prior AccessDenied burst -> 0 CORR-G04
    benign_events = [
        {
            "timestamp": "2026-12-25T02:00:00Z",
            "event_type": "cloud_api",
            "host": "aws-cloudtrail",
            "src_ip": "198.51.100.88",
            "account": "ci-deploy-role",
            "action": "GetSecretValue",
            "result": "success",
        },
        {
            "timestamp": "2026-12-25T02:01:00Z",
            "event_type": "cloud_api",
            "host": "aws-cloudtrail",
            "src_ip": "198.51.100.88",
            "account": "ci-deploy-role",
            "action": "GetObject",
            "result": "success",
        },
    ]
    assert [a for a in det.evaluate_events(benign_events) if a.rule_id == "CORR-G04"] == []
    benign_path = tmp_path / "g04_benign.jsonl"
    benign_path.write_text("\n".join(json.dumps(e) for e in benign_events) + "\n", encoding="utf-8")
    proc_b = subprocess.run(
        [str(rust_bin), "match", "--rules", str(RULES_DIR), "--thresholds", str(THRESHOLDS_PATH), "--events", str(benign_path)],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    rs_b = json.loads(proc_b.stdout)
    rs_b_alerts = rs_b["alerts"] if isinstance(rs_b, dict) else rs_b
    assert [a for a in rs_b_alerts if a["rule_id"] == "CORR-G04"] == []


# ---------------------------------------------------------------------------
# Common Alert Key Contract v1 + DFIR Forensic Chain Verifier Integration
# ---------------------------------------------------------------------------

def test_common_alert_key_contract_v1_and_dfir_verifier(tmp_path: Path) -> None:
    rust_bin = _ensure_rust_binary()
    snap_dir = tmp_path / "snapshots"
    ll_dir = tmp_path / "leakledger"
    ev = {
        "timestamp": "2026-12-25T03:00:00Z",
        "event_type": "process_creation",
        "host": "web-01",
        "src_ip": "203.0.113.45",
        "parent_image": "php-fpm",
        "image": "/bin/sh",
        "command": "/bin/sh -c whoami",
        "session_id": "sess-dfir-99",
        "event_id": "evt-dfir-99",
    }
    proc = subprocess.run(
        [
            str(rust_bin),
            "stream",
            "--rules",
            str(RULES_DIR),
            "--thresholds",
            str(THRESHOLDS_PATH),
            "--snapshot-dir",
            str(snap_dir),
            "--leakledger-dir",
            str(ll_dir),
            "--stdin",
        ],
        input=(json.dumps(ev) + "\n").encode("utf-8"),
        capture_output=True,
        check=True,
        timeout=15,
    )
    emitted_lines = [json.loads(ln) for ln in proc.stdout.decode("utf-8").splitlines() if ln.strip()]
    assert len(emitted_lines) >= 1
    alert = emitted_lines[0]

    # Common alert key contract v1 fields present and consistent
    for key in (
        "bundle_id",
        "chain_head_hash",
        "dedup_key",
        "hitl_required",
        "requires_hitl",
        "src_ip_anon",
        "timestamp_utc",
        "severity",
        "level",
        "session_id",
        "event_id",
    ):
        assert key in alert, f"missing contract key: {key}"
    assert alert["src_ip_anon"] == "203.0.113.0/24"
    assert alert["hitl_required"] is True
    assert alert["session_id"] == "sess-dfir-99"
    assert alert["event_id"] == "evt-dfir-99"
    assert alert["bundle_id"] is not None
    assert alert["chain_head_hash"] is not None and len(alert["chain_head_hash"]) == 64

    bundles = [p for p in snap_dir.iterdir() if p.is_dir()]
    assert len(bundles) == 1
    bundle = bundles[0]
    assert bundle.name == alert["bundle_id"]