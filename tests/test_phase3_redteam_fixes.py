"""Phase 3 레드팀 b815dfa 독립 검증 결함 보강 회귀 테스트.

- P0: Rust stream --listen HMAC 리플레이 409
- P1-1: Rust stream --listen 비루프백 바인드 fail-closed
- P1-2: Python serve --mtls-allowed-cn/--mtls-allowed-san 불일치 403
- P1-3: Rust stream --listen Per-IP 429 + 동시 연결 상한(스레드 폭증 방지)
- P1-4: watch --engine python/rust [경고][schema] stderr 전달
- P2: drip Slowloris 절대 기한 408, HMAC 헤더명 상호 호환, TLS 배너 https://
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
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SHIELD_ROOT = REPO_ROOT / "artex-shield"
RULES_DIR = SHIELD_ROOT / "rules" / "sigma"
THRESHOLDS_PATH = SHIELD_ROOT / "config" / "thresholds.example.yaml"
FUZZ_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "rt_p3_schema_fuzz.jsonl"

if str(SHIELD_ROOT) not in sys.path:
    sys.path.insert(0, str(SHIELD_ROOT))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from engine.realtime import IngestServerState, create_ingest_server, find_rust_matcher  # noqa: E402

ENV = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(REPO_ROOT))
EVENT = json.dumps({
    "timestamp": "2026-12-25T00:00:00Z",
    "event_type": "web_access",
    "host": "web-lab-01",
    "src_ip": "198.51.100.20",
    "path": "/ok",
    "status_code": "200",
}).encode("utf-8")


def _rust_bin() -> Path:
    b = find_rust_matcher(SHIELD_ROOT)
    if b is None:
        subprocess.run(["cargo", "build", "--release", "--manifest-path", str(REPO_ROOT / "rust/artex-log-matcher/Cargo.toml")], check=True)
        b = find_rust_matcher(SHIELD_ROOT)
    assert b is not None
    return b


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _wait_port(port: int, timeout: float = 10.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.5).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


class _Proc:
    def __init__(self, cmd: list[str], port: int) -> None:
        self.p = subprocess.Popen(cmd, cwd=str(REPO_ROOT), env=ENV, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
        self.port = port
        assert _wait_port(port), "server did not start"

    def stop(self) -> str:
        import signal
        try:
            os.killpg(self.p.pid, signal.SIGINT)
            out, _ = self.p.communicate(timeout=5)
        except Exception:
            os.killpg(self.p.pid, signal.SIGKILL)
            out, _ = self.p.communicate(timeout=5)
        return (out or b"").decode("utf-8", errors="replace")

    def threads(self) -> int:
        return len(os.listdir(f"/proc/{self.p.pid}/task"))


def _raw_http(port: int, data: bytes, timeout: float = 5.0, tls_ctx: ssl.SSLContext | None = None) -> bytes:
    s = socket.create_connection(("127.0.0.1", port), timeout)
    if tls_ctx is not None:
        s = tls_ctx.wrap_socket(s, server_hostname="127.0.0.1")
    s.settimeout(timeout)
    s.sendall(data)
    buf = b""
    try:
        while True:
            c = s.recv(65536)
            if not c:
                break
            buf += c
    except (socket.timeout, TimeoutError, ConnectionResetError, ssl.SSLError):
        pass
    s.close()
    return buf


def _status(resp: bytes) -> int:
    try:
        return int(resp.split(b" ")[1])
    except (IndexError, ValueError):
        return 0


def _post(port: int, body: bytes, headers: dict[str, str]) -> int:
    h = "".join(f"{k}: {v}\r\n" for k, v in headers.items())
    req = f"POST /ingest HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {len(body)}\r\n{h}Connection: close\r\n\r\n".encode() + body
    return _status(_raw_http(port, req))


def _sign(hmac_key: str, ts: int, body: bytes, nonce: str | None = None) -> str:
    msg = str(ts).encode() + b"." + ((nonce.encode() + b".") if nonce else b"") + body
    return hmac.new(hmac_key.encode(), msg, hashlib.sha256).hexdigest()


def _rust_listen(extra: list[str] | None = None) -> _Proc:
    port = _free_port()
    cmd = [str(_rust_bin()), "stream", "--rules", str(RULES_DIR), "--listen", f"127.0.0.1:{port}"] + (extra or [])
    return _Proc(cmd, port)


def _py_serve(extra: list[str] | None = None) -> _Proc:
    port = _free_port()
    cmd = [sys.executable, "-m", "artex_shield", "serve", "--port", str(port), "--dry-run"] + (extra or [])
    return _Proc(cmd, port)


# ---------------- P0 ----------------

def test_p0_rust_listen_hmac_replay_409() -> None:
    hmac_key = "synth-rt-key-" + "0001"
    srv = _rust_listen(["--hmac-secret", hmac_key])
    try:
        now = int(time.time())
        hdr = {"X-Timestamp": str(now), "X-Signature-256": "sha256=" + _sign(hmac_key, now, EVENT)}
        assert _post(srv.port, EVENT, hdr) == 202
        assert _post(srv.port, EVENT, hdr) == 409
        assert _post(srv.port, EVENT, hdr) == 409
        other = EVENT.replace(b"/ok", b"/other")
        hdr2 = {"X-Timestamp": str(now), "X-Signature-256": _sign(hmac_key, now, other)}
        assert _post(srv.port, other, hdr2) == 202
        # nonce 재사용
        b3 = EVENT.replace(b"/ok", b"/n1")
        hn = {"X-Timestamp": str(now), "X-Nonce": "abc-1", "X-Signature-256": _sign(hmac_key, now, b3, "abc-1")}
        assert _post(srv.port, b3, hn) == 202
        assert _post(srv.port, b3, hn) == 409
        b4 = EVENT.replace(b"/ok", b"/n2")
        hn2 = {"X-Timestamp": str(now), "X-Nonce": "abc-1", "X-Signature-256": _sign(hmac_key, now, b4, "abc-1")}
        assert _post(srv.port, b4, hn2) == 409
    finally:
        srv.stop()


# ---------------- P1-1 ----------------

@pytest.mark.parametrize("addr", ["0.0.0.0", "[::]", "192.0.2.10"])
def test_p1_rust_listen_rejects_non_loopback(addr: str) -> None:
    port = _free_port()
    r = subprocess.run(
        [str(_rust_bin()), "stream", "--rules", str(RULES_DIR), "--listen", f"{addr}:{port}"],
        cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=10,
    )
    assert r.returncode != 0
    assert "루프백" in r.stderr and "TLS/mTLS" in r.stderr
    h = subprocess.run([str(_rust_bin()), "stream", "--help"], capture_output=True, text=True, timeout=10)
    assert "루프백" in (h.stdout + h.stderr)


# ---------------- P1-2 ----------------

def _gen_certs(d: Path) -> None:
    if not shutil.which("openssl"):
        pytest.skip("openssl CLI not available")

    def run(*a: str) -> None:
        subprocess.run(["openssl", *a], check=True, cwd=str(d), capture_output=True)

    (d / "server.ext").write_text("subjectAltName=IP:127.0.0.1,DNS:localhost\n")
    (d / "san.ext").write_text("subjectAltName=DNS:collector.lab.internal\n")
    run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.crt", "-days", "1", "-subj", "/CN=ARTEX-Lab-CA")
    run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "server.key", "-out", "server.csr", "-subj", "/CN=127.0.0.1")
    run("x509", "-req", "-in", "server.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-out", "server.crt", "-days", "1", "-extfile", "server.ext")
    for name, cn in (("client", "collector.lab.internal"), ("mismatch", "other.example.invalid")):
        run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={cn}")
        run("x509", "-req", "-in", f"{name}.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-out", f"{name}.crt", "-days", "1")
    # CN 은 다르지만 SAN 에 collector.lab.internal 이 있는 클라이언트
    run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "sancli.key", "-out", "sancli.csr", "-subj", "/CN=other.example.invalid")
    run("x509", "-req", "-in", "sancli.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-out", "sancli.crt", "-days", "1", "-extfile", "san.ext")


def _mtls_get(port: int, d: Path, name: str) -> int:
    ctx = ssl.create_default_context(cafile=str(d / "ca.crt"))
    ctx.load_cert_chain(certfile=str(d / f"{name}.crt"), keyfile=str(d / f"{name}.key"))
    return _status(_raw_http(port, b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", tls_ctx=ctx))


def test_p1_mtls_cn_san_allowlist(tmp_path: Path) -> None:
    _gen_certs(tmp_path)
    base = ["--tls-cert", str(tmp_path / "server.crt"), "--tls-key", str(tmp_path / "server.key"), "--mtls-ca", str(tmp_path / "ca.crt")]
    srv = _py_serve(base + ["--mtls-allowed-cn", "collector.lab.internal"])
    try:
        assert _mtls_get(srv.port, tmp_path, "client") == 200
        assert _mtls_get(srv.port, tmp_path, "mismatch") == 403
    finally:
        log = srv.stop()
    assert "https://" in log and "listening on http://" not in log
    assert "[경고][mtls]" in log

    srv = _py_serve(base + ["--mtls-allowed-san", "collector.lab.internal"])
    try:
        assert _mtls_get(srv.port, tmp_path, "sancli") == 200
        assert _mtls_get(srv.port, tmp_path, "client") == 403  # SAN 없음
    finally:
        srv.stop()

    # 쉼표 구분 허용목록
    srv = _py_serve(base + ["--mtls-allowed-cn", "a.invalid,collector.lab.internal"])
    try:
        assert _mtls_get(srv.port, tmp_path, "client") == 200
        assert _mtls_get(srv.port, tmp_path, "mismatch") == 403
    finally:
        srv.stop()

    # 허용목록만 있고 --mtls-ca 없음 → fail-closed
    r = subprocess.run([sys.executable, "-m", "artex_shield", "serve", "--port", str(_free_port()), "--mtls-allowed-cn", "x"],
                       cwd=str(REPO_ROOT), env=ENV, capture_output=True, text=True, timeout=10)
    assert r.returncode == 2


# ---------------- P1-3 ----------------

def test_p1_rust_listen_rate_limit_and_conn_cap() -> None:
    srv = _rust_listen()
    try:
        codes: dict[int, int] = {}
        lock = threading.Lock()

        def worker() -> None:
            for _ in range(25):
                c = _post(srv.port, EVENT, {})
                with lock:
                    codes[c] = codes.get(c, 0) + 1

        ths = [threading.Thread(target=worker) for _ in range(16)]
        for t in ths:
            t.start()
        for t in ths:
            t.join()
        assert codes.get(429, 0) > 0, codes
        assert codes.get(202, 0) >= 200, codes

        time.sleep(2.5)  # 토큰 보충
        idle = []
        for _ in range(512):
            try:
                idle.append(socket.create_connection(("127.0.0.1", srv.port), 3))
            except OSError:
                pass
        time.sleep(1.0)
        assert srv.threads() <= 64 + 8, srv.threads()
        assert _status(_raw_http(srv.port, b"GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")) == 200
        assert _post(srv.port, EVENT, {}) == 202
        for s in idle:
            s.close()
    finally:
        srv.stop()


# ---------------- P1-4 ----------------

def _fuzz_bytes() -> bytes:
    if FUZZ_FIXTURE.exists():
        return FUZZ_FIXTURE.read_bytes()
    lines = [
        json.dumps({"timestamp": "2026-12-01T00:00:00Z", "event_type": "process_creation", "host": "web-lab-01", "src_ip": "127.0.0.1", "parent_image": "php-fpm", "image": "/bin/sh", "command": "/bin/sh -c id"}),
        json.dumps({"time": "2026-12-01T00:00:05Z", "rule": "Terminal shell", "priority": "Critical", "output_fields": {"proc.name": "sh"}}),
        "type=SYSCALL msg=audit(1700000000.0:1): syscall=59",
        json.dumps({"timestamp": "2026-12-01T00:00:06Z", "custom_field": "no_event_type"}),
        "not-json",
        json.dumps({"timestamp": "2026-12-01T00:00:07Z", "event_type": "web_access", "blob": "A" * 70_000}),
        json.dumps({"timestamp": "2026-12-01T00:00:20Z", "event_type": "process_creation", "host": "web-lab-01", "src_ip": "127.0.0.1", "parent_image": "nginx", "image": "/bin/bash", "command": "/bin/bash -c id"}),
    ]
    return ("\n".join(lines) + "\n").encode()


@pytest.mark.parametrize("engine", ["python", "rust"])
def test_p1_watch_emits_schema_warnings(engine: str) -> None:
    _rust_bin()
    r = subprocess.run([sys.executable, "-m", "artex_shield", "watch", "--engine", engine, "--stdin", "--dry-run"],
                       input=_fuzz_bytes(), cwd=str(REPO_ROOT), env=ENV, capture_output=True, timeout=30)
    assert r.returncode == 0, r.stderr.decode(errors="replace")
    err = r.stderr.decode("utf-8", errors="replace")
    assert "[경고][schema]" in err, err
    assert "R17" in r.stdout.decode("utf-8", errors="replace")


def test_p1_watch_rust_state_file_path_emits_schema_warnings(tmp_path: Path) -> None:
    _rust_bin()
    r = subprocess.run([sys.executable, "-m", "artex_shield", "watch", "--engine", "rust", "--stdin", "--dry-run",
                        "--state-file", str(tmp_path / "state.json")],
                       input=_fuzz_bytes(), cwd=str(REPO_ROOT), env=ENV, capture_output=True, timeout=30)
    assert r.returncode == 0, r.stderr.decode(errors="replace")
    assert "[경고][schema]" in r.stderr.decode("utf-8", errors="replace")


# ---------------- P2 ----------------

def _drip(port: int, mode: str, observe: float = 14.0) -> tuple[bytes, float]:
    s = socket.create_connection(("127.0.0.1", port), 5)
    s.settimeout(0.2)
    if mode == "headers":
        s.sendall(b"POST /ingest HTTP/1.1\r\nHost: 127.0.0.1\r\n")
    else:
        s.sendall(b"POST /ingest HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 500\r\n\r\n{")
    t0 = time.time()
    resp = b""
    while time.time() - t0 < observe:
        try:
            s.sendall(b"X-Drip: a\r\n" if mode == "headers" else b" ")
        except OSError:
            pass
        try:
            d = s.recv(4096)
            if d == b"":
                break
            resp += d
            break
        except (socket.timeout, TimeoutError):
            pass
        except OSError:
            break
        time.sleep(0.8)
    el = time.time() - t0
    s.close()
    return resp, el


@pytest.mark.parametrize("mode,limit", [("headers", 7.0), ("body", 12.0)])
def test_p2_python_serve_drip_absolute_deadline(mode: str, limit: float) -> None:
    srv = _py_serve()
    try:
        resp, el = _drip(srv.port, mode)
        assert el < limit, (el, resp)
        assert b"408" in resp, resp
    finally:
        srv.stop()


@pytest.mark.parametrize("mode,limit", [("headers", 7.0), ("body", 12.0)])
def test_p2_rust_listen_drip_absolute_deadline(mode: str, limit: float) -> None:
    srv = _rust_listen()
    try:
        resp, el = _drip(srv.port, mode)
        assert el < limit, (el, resp)
        assert b"408" in resp, resp
    finally:
        srv.stop()


def test_p2_hmac_header_names_interoperable() -> None:
    hmac_key = "synth-rt-key-" + "0002"
    py = _py_serve(["--hmac-secret", hmac_key])
    rs = _rust_listen(["--hmac-secret", hmac_key])
    try:
        now = int(time.time())
        for i, (ts_h, sig_h) in enumerate((("X-Timestamp", "X-Signature-256"), ("X-Artex-Timestamp", "X-Artex-Signature"))):
            for srv in (py, rs):
                body = EVENT.replace(b"/ok", f"/h{i}{srv.port}".encode())
                hdr = {ts_h: str(now), sig_h: "sha256=" + _sign(hmac_key, now, body)}
                assert _post(srv.port, body, hdr) == 202, (ts_h, srv.port)
                assert _post(srv.port, body, hdr) == 409, (ts_h, srv.port)
    finally:
        py.stop()
        rs.stop()


def test_p2_python_banner_scheme() -> None:
    from engine.realtime import build_startup_banner
    assert "listening on http://127.0.0.1:1 " in build_startup_banner("127.0.0.1", 1, preset="jsonl")
    b = build_startup_banner("127.0.0.1", 1, preset="jsonl", tls_enabled=True)
    assert "listening on https://127.0.0.1:1 " in b
    assert "http://" not in b
