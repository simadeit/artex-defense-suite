"""Phase 3 보강: P1-1 --state-file 단독 사용 경고, mTLS fail-closed, P1-2 고카디널리티 회귀."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from test_phase3_persistent_store import REPO_ROOT, RULES_DIR, THRESHOLDS_YAML, _rust_bin
from test_phase3_redteam_fixes import ENV, _free_port, _gen_certs, _mtls_get, _py_serve

STATE_WARN = "[경고][state-store] --state-file 단독 사용 시 재시작마다 임시 솔트가 바뀌어"
ANY_WARN = "[경고][mtls] --mtls-allow-any-client-cert 활성화: 신뢰 CA가 발급한 모든 클라이언트 인증서를 CN/SAN 제한 없이 허용합니다."


def _ev(i: int) -> dict:
    return {
        "timestamp": "2026-12-01T00:00:00Z",
        "event_type": "auth_failed",
        "host": "bastion-hc",
        "src_ip": f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}",
        "user": f"u{i}",
    }


def _rust(args: list[str], n: int = 1, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env.update(env_extra or {})
    data = "".join(json.dumps(_ev(i)) + "\n" for i in range(n))
    return subprocess.run(
        [str(_rust_bin()), "stream", "--rules", str(RULES_DIR), "--thresholds", str(THRESHOLDS_YAML), "--stdin", *args],
        input=data, capture_output=True, text=True, cwd=str(REPO_ROOT), env=env, timeout=60,
    )


# ---------------- P1-1 ----------------

def test_p1_state_file_alone_warns_on_stderr(tmp_path: Path) -> None:
    p = _rust(["--state-file", str(tmp_path / "alone.json")])
    assert p.returncode == 0, p.stderr
    assert STATE_WARN in p.stderr
    assert "--anon-salt-env(권장)" in p.stderr and "--persist-anon-salt" in p.stderr


def test_p1_state_file_with_salt_continuity_no_warning(tmp_path: Path) -> None:
    p = _rust(["--state-file", str(tmp_path / "persist.json"), "--persist-anon-salt"])
    assert p.returncode == 0, p.stderr
    assert STATE_WARN not in p.stderr
    p = _rust(["--state-file", str(tmp_path / "env.json"), "--anon-salt-env", "ARTEX_TEST_SALT_P11"],
              env_extra={"ARTEX_TEST_SALT_P11": "synthetic-test-salt"})
    assert p.returncode == 0, p.stderr
    assert STATE_WARN not in p.stderr
    # --state-file 미지정 시에도 경고 없음
    p = _rust([])
    assert p.returncode == 0, p.stderr
    assert STATE_WARN not in p.stderr


def test_p1_state_file_help_mentions_continuity() -> None:
    h = subprocess.run([str(_rust_bin()), "stream", "--help"], capture_output=True, text=True, timeout=10)
    assert "--state-file 단독 사용 시" in (h.stdout + h.stderr)
    h = subprocess.run([sys.executable, "-m", "artex_shield", "watch", "--help"], capture_output=True, text=True, cwd=str(REPO_ROOT))
    assert "--state-file 단독 사용 시" in " ".join(h.stdout.split())


def test_p1_watch_wrapper_forwards_state_store_warning_even_quiet(tmp_path: Path) -> None:
    ev = json.dumps(_ev(1)) + "\n"
    for quiet in ([], ["--quiet"]):
        r = subprocess.run(
            [sys.executable, "-m", "artex_shield", "watch", "--stdin", "--dry-run", *quiet,
             "--state-file", str(tmp_path / f"w{len(quiet)}.json")],
            input=ev, capture_output=True, text=True, cwd=str(REPO_ROOT), check=False, timeout=60,
        )
        assert r.returncode == 0, r.stderr
        assert STATE_WARN in r.stderr, (quiet, r.stderr)


# ---------------- mTLS fail-closed ----------------

def _serve_rc(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "artex_shield", "serve", "--port", str(_free_port()), *args],
        cwd=str(REPO_ROOT), env=ENV, capture_output=True, text=True, timeout=10,
    )


def test_mtls_ca_without_allowlist_rejected(tmp_path: Path) -> None:
    _gen_certs(tmp_path)
    base = ["--tls-cert", str(tmp_path / "server.crt"), "--tls-key", str(tmp_path / "server.key"), "--mtls-ca", str(tmp_path / "ca.crt")]
    r = _serve_rc(base)
    assert r.returncode == 2, r.stderr
    assert "fail-closed" in r.stderr
    for empty in ("", "   ", ","):
        r = _serve_rc(base + ["--mtls-allowed-cn", empty])
        assert r.returncode == 2, (empty, r.stderr)
        r = _serve_rc(base + ["--mtls-allowed-san", empty, "--mtls-allowed-cn", " "])
        assert r.returncode == 2, (empty, r.stderr)


def test_mtls_allow_any_client_cert_opt_out_allows_with_warning(tmp_path: Path) -> None:
    _gen_certs(tmp_path)
    base = ["--tls-cert", str(tmp_path / "server.crt"), "--tls-key", str(tmp_path / "server.key"), "--mtls-ca", str(tmp_path / "ca.crt")]
    srv = _py_serve(base + ["--mtls-allow-any-client-cert"])
    try:
        assert _mtls_get(srv.port, tmp_path, "client") == 200
        assert _mtls_get(srv.port, tmp_path, "mismatch") == 200
    finally:
        log = srv.stop()
    assert ANY_WARN in log

    # opt-out 은 --mtls-ca 없이 단독 사용 불가
    r = _serve_rc(["--mtls-allow-any-client-cert"])
    assert r.returncode == 2


def test_mtls_cn_san_or_matching_and_help(tmp_path: Path) -> None:
    _gen_certs(tmp_path)
    base = ["--tls-cert", str(tmp_path / "server.crt"), "--tls-key", str(tmp_path / "server.key"), "--mtls-ca", str(tmp_path / "ca.crt")]
    # CN 허용목록에는 없지만 SAN 이 일치 → OR 매칭으로 허용, 둘 다 불일치 → 403
    srv = _py_serve(base + ["--mtls-allowed-cn", "nobody.invalid", "--mtls-allowed-san", "collector.lab.internal"])
    try:
        assert _mtls_get(srv.port, tmp_path, "sancli") == 200
        assert _mtls_get(srv.port, tmp_path, "mismatch") == 403
    finally:
        log = srv.stop()
    assert ANY_WARN not in log
    h = subprocess.run([sys.executable, "-m", "artex_shield", "serve", "--help"], capture_output=True, text=True, cwd=str(REPO_ROOT))
    ht = " ".join(h.stdout.split())
    assert "OR 매칭" in ht and "--mtls-allow-any-client-cert" in ht


# ---------------- P1-2 고카디널리티 회귀 ----------------

@pytest.mark.parametrize("n", [10_000, 20_000])
def test_p1_high_cardinality_auth_failed_under_3s(tmp_path: Path, n: int) -> None:
    # release 빌드가 있으면 release 로 측정(디버그 빌드는 성능 기준 대상이 아님).
    from test_phase3_persistent_store import RUST_RELEASE_BIN
    if not RUST_RELEASE_BIN.is_file():
        pytest.skip("release binary not built")
    data = "".join(json.dumps(_ev(i)) + "\n" for i in range(n))
    best = float("inf")
    for _ in range(2):  # 공유 박스 부하 변동을 고려해 2회 중 최솟값
        t0 = time.monotonic()
        p = subprocess.run(
            [str(RUST_RELEASE_BIN), "stream", "--rules", str(RULES_DIR), "--thresholds", str(THRESHOLDS_YAML),
             "--stdin", "--state-file", str(tmp_path / f"hc{n}.json")],
            input=data, capture_output=True, text=True, cwd=str(REPO_ROOT), timeout=60,
        )
        best = min(best, time.monotonic() - t0)
        assert p.returncode == 0, p.stderr
    assert best < 3.0, f"{n} keys took {best:.2f}s"
