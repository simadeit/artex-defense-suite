"""Phase 3 장기 영속 스토어(RT-P3-01~04, KC-P3-1) Tier 1 회귀·통합 테스트."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = REPO_ROOT / "artex-shield" / "rules" / "sigma"
THRESHOLDS_YAML = REPO_ROOT / "artex-shield" / "config" / "thresholds.example.yaml"
RUST_RELEASE_BIN = REPO_ROOT / "rust" / "artex-log-matcher" / "target" / "release" / "artex-log-matcher"
RUST_DEBUG_BIN = REPO_ROOT / "rust" / "artex-log-matcher" / "target" / "debug" / "artex-log-matcher"


def _rust_bin() -> Path:
    if RUST_RELEASE_BIN.is_file():
        return RUST_RELEASE_BIN
    if RUST_DEBUG_BIN.is_file():
        return RUST_DEBUG_BIN
    pytest.skip("artex-log-matcher binary not built")


def _run_stream(
    lines: list[dict | str],
    extra_args: list[str] | None = None,
    env_extra: dict[str, str] | None = None,
) -> tuple[subprocess.CompletedProcess[str], list[dict]]:
    bin_path = _rust_bin()
    cmd = [
        str(bin_path),
        "stream",
        "--rules",
        str(RULES_DIR),
        "--thresholds",
        str(THRESHOLDS_YAML),
        "--stdin",
        "--summary",
    ]
    if extra_args:
        cmd.extend(extra_args)
    payload = "\n".join(ln if isinstance(ln, str) else json.dumps(ln, ensure_ascii=False) for ln in lines) + "\n"
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    proc = subprocess.run(cmd, input=payload, capture_output=True, text=True, encoding="utf-8", env=env, check=False)
    alerts = [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip().startswith("{")]
    return proc, alerts


def _parse_summary(stderr: str) -> dict:
    for ln in reversed(stderr.splitlines()):
        s = ln.strip()
        if s.startswith("{") and s.endswith("}"):
            return json.loads(s)
    raise AssertionError(f"summary JSON not found in stderr: {stderr!r}")


def test_rt_p3_01_r02_20h_slow_distributed_without_control_fp(tmp_path: Path) -> None:
    """RT-P3-01: 2시간 간격 10회(18h) 저속 로그인 실패는 R02 탐지, 대조군 2종은 오탐 0건."""
    events: list[dict] = []
    # Attack: 10 events spaced 2h apart (span 18h <= 20h)
    for idx in range(10):
        events.append({
            "timestamp": f"2026-12-01T{idx * 2:02d}:00:00Z",
            "event_type": "auth_failed",
            "host": "bastion-lab-01",
            "src_ip": "203.0.113.20",
            "user": f"synth_user_{idx + 1:02d}",
            "reason": "invalid_password",
        })
    # Control 1: below threshold (4 events)
    for hr in (0, 6, 12, 18):
        events.append({
            "timestamp": f"2026-12-01T{hr:02d}:00:00Z",
            "event_type": "auth_failed",
            "host": "bastion-lab-01",
            "src_ip": "192.0.2.20",
            "user": "synth_ops_01",
            "reason": "invalid_password",
        })
    # Control 2: 10 events spaced 6h apart (max 4 in any 20h window)
    for idx in range(10):
        day = 3 + (idx * 6) // 24
        hr = (idx * 6) % 24
        events.append({
            "timestamp": f"2026-12-{day:02d}T{hr:02d}:00:00Z",
            "event_type": "auth_failed",
            "host": "bastion-lab-02",
            "src_ip": "192.0.2.21",
            "user": "synth_ops_02",
            "reason": "invalid_password",
        })

    state_file = tmp_path / "r02_state.json"
    proc, alerts = _run_stream(
        events,
        extra_args=["--long-window-sec", "72000", "--state-file", str(state_file), "--eval-every", "1"],
    )
    assert proc.returncode == 0, proc.stderr
    r02_srcs = {a["src_ip"] for a in alerts if a["rule_id"] == "R02"}
    assert "203.0.113.20" in r02_srcs
    assert "192.0.2.20" not in r02_srcs
    assert "192.0.2.21" not in r02_srcs

    # 상태 파일에 원본 IP 평문이 절대 없어야 함
    raw_state = state_file.read_text(encoding="utf-8")
    for ip in ("203.0.113.20", "192.0.2.20", "192.0.2.21"):
        assert ip not in raw_state


def test_rt_p3_02_r12_3day_restart_persistence_and_no_plaintext_ip(tmp_path: Path) -> None:
    """RT-P3-02: 3일(259,200s) 분산 CreateAccessKey + 프로세스 2회 재시작 후 R12 탐지 및 평문 IP 비저장."""
    state_file = tmp_path / "r12_state.json"
    run1 = [
        {"timestamp": "2026-12-01T00:00:00Z", "event_type": "cloud_api", "host": "cloud-audit-lab", "src_ip": "203.0.113.30", "action_name": "CreateAccessKey", "user": "actor1"},
        {"timestamp": "2026-12-01T01:00:00Z", "event_type": "cloud_api", "host": "cloud-audit-lab", "src_ip": "192.0.2.30", "action_name": "CreateAccessKey", "user": "actor2"},
    ]
    run2 = [
        {"timestamp": "2026-12-02T00:00:00Z", "event_type": "cloud_api", "host": "cloud-audit-lab", "src_ip": "192.0.2.31", "action_name": "DescribeInstances", "user": "actor3"},
        {"timestamp": "2026-12-02T12:00:00Z", "event_type": "cloud_api", "host": "cloud-audit-lab", "src_ip": "203.0.113.30", "action_name": "CreateAccessKey", "user": "actor1"},
    ]
    run3 = [
        {"timestamp": "2026-12-03T01:00:00Z", "event_type": "cloud_api", "host": "cloud-audit-lab", "src_ip": "192.0.2.30", "action_name": "CreateAccessKey", "user": "actor2"},
        {"timestamp": "2026-12-04T00:00:00Z", "event_type": "cloud_api", "host": "cloud-audit-lab", "src_ip": "203.0.113.30", "action_name": "CreateAccessKey", "user": "actor1"},
    ]

    args = ["--state-file", str(state_file), "--persist-anon-salt"]
    p1, a1 = _run_stream(run1, extra_args=args)
    assert p1.returncode == 0, p1.stderr
    assert not any(a["rule_id"] == "R12" for a in a1)

    p2, a2 = _run_stream(run2, extra_args=args)
    assert p2.returncode == 0, p2.stderr
    assert not any(a["rule_id"] == "R12" for a in a2)

    p3, a3 = _run_stream(run3, extra_args=args)
    assert p3.returncode == 0, p3.stderr
    r12_srcs = {a["src_ip"] for a in a3 if a["rule_id"] == "R12"}
    assert r12_srcs == {"203.0.113.30"}

    # 원본 IP 평문 비저장 검증
    state_text = state_file.read_text(encoding="utf-8")
    for ip in ("203.0.113.30", "192.0.2.30", "192.0.2.31"):
        assert ip not in state_text


def test_rt_p3_03_file_write_denied_and_exec_denied_zero_fp() -> None:
    """RT-P3-03: 읽기전용 컨테이너 file_write_denied(R19) 및 exec_denied(R17) 탐지, 정상 빌드 권한오류는 FP=0."""
    events = [
        {"timestamp": "2026-12-01T00:00:00Z", "event_type": "file_write_denied", "host": "web-ro-lab-01", "src_ip": "10.0.10.21", "account": "www-data", "target_path": "/var/www/html/cache_helper.php", "errno": "EROFS"},
        {"timestamp": "2026-12-01T00:09:00Z", "event_type": "file_write_denied", "host": "web-ro-lab-01", "src_ip": "10.0.10.21", "account": "www-data", "target_path": "/root/.ssh/authorized_keys", "errno": "EROFS"},
        {"timestamp": "2026-12-01T00:12:00Z", "event_type": "file_write_denied", "host": "web-ro-lab-01", "src_ip": "10.0.10.21", "account": "www-data", "target_path": "/etc/cron.d/lab-persist", "errno": "EROFS"},
        {"timestamp": "2026-12-01T00:15:00Z", "event_type": "file_write_denied", "host": "web-ro-lab-01", "src_ip": "10.0.10.21", "account": "www-data", "target_path": "/etc/systemd/system/lab-persist.service", "errno": "EROFS"},
        {"timestamp": "2026-12-01T00:16:00Z", "event_type": "process_creation_denied", "host": "web-ro-lab-01", "src_ip": "10.0.10.21", "parent_image": "nginx", "image": "/bin/sh", "errno": "EACCES"},
        # Controls (must produce 0 alerts)
        {"timestamp": "2026-12-01T01:00:00Z", "event_type": "file_write_denied", "host": "build-lab-01", "src_ip": "10.0.10.22", "account": "synth_builder", "target_path": "/var/cache/apt/archives/partial/pkg-lab.deb", "errno": "EACCES"},
        {"timestamp": "2026-12-01T01:02:00Z", "event_type": "file_write_denied", "host": "build-lab-01", "src_ip": "10.0.10.22", "account": "synth_builder", "target_path": "/usr/lib/python3/dist-packages/labpkg", "errno": "EACCES"},
        {"timestamp": "2026-12-01T01:04:00Z", "event_type": "file_write_denied", "host": "build-lab-01", "src_ip": "10.0.10.22", "account": "synth_builder", "target_path": "/tmp/build-lab/output.o", "errno": "EACCES"},
        {"timestamp": "2026-12-01T01:06:00Z", "event_type": "file_write_denied", "host": "build-lab-01", "src_ip": "10.0.10.22", "account": "synth_builder", "target_path": "/var/cache/apt/archives/lock", "errno": "EACCES"},
    ]
    proc, alerts = _run_stream(events)
    assert proc.returncode == 0, proc.stderr
    assert any(a["rule_id"] == "R19" and a["host"] == "web-ro-lab-01" for a in alerts)
    assert any(a["rule_id"] == "R17" and a["host"] == "web-ro-lab-01" for a in alerts)
    assert not any(a["host"] == "build-lab-01" for a in alerts)


def test_rt_p3_04_corr_r16_anon_continuity_env_persist_and_ephemeral(tmp_path: Path) -> None:
    """RT-P3-04: --anon-salt-env / --persist-anon-salt 재시작 연속성 vs 기본 비영속 솔트 분리 + fail-closed."""
    r03_burst = [
        {"timestamp": f"2026-12-01T00:0{m}:00Z", "event_type": "web_access", "host": "deception-lab-01", "src_ip": "203.0.113.77", "status_code": "404", "path": f"/probe-{m}.php"}
        for m in range(6)
    ]
    r16_hit = [
        {"timestamp": "2026-12-01T00:08:00Z", "event_type": "deception_hit", "host": "deception-lab-01", "src_ip": "203.0.113.77", "path": "/.env.backup-example"},
    ]

    # 1) --anon-salt-env 지정 시 재시작 후 CORR-R16 탐지 & 상태 파일에 솔트/평문 IP 미저장
    env_state = tmp_path / "env_state.json"
    env_cfg = {"ARTEX_TEST_ANON_SALT": "daily-lab-salt-2026-12-01"}
    p1, _ = _run_stream(r03_burst, extra_args=["--state-file", str(env_state), "--anon-salt-env", "ARTEX_TEST_ANON_SALT"], env_extra=env_cfg)
    assert p1.returncode == 0, p1.stderr
    p2, a2 = _run_stream(r16_hit, extra_args=["--state-file", str(env_state), "--anon-salt-env", "ARTEX_TEST_ANON_SALT"], env_extra=env_cfg)
    assert p2.returncode == 0, p2.stderr
    assert any(a["rule_id"] == "CORR-R16" and a["level"] == "critical" for a in a2)

    env_doc = json.loads(env_state.read_text(encoding="utf-8"))
    assert "anon_salt" not in env_doc["payload"]
    assert not Path(str(env_state) + ".salt").exists(), "--anon-salt-env 사용 시 .salt 파일을 생성하면 안 됨"
    assert "203.0.113.77" not in env_state.read_text(encoding="utf-8")

    # 2) --anon-salt-env 미설정 시 fail-closed
    p_fail, _ = _run_stream(r16_hit, extra_args=["--anon-salt-env", "ARTEX_UNSET_SALT_VAR_XYZ"])
    assert p_fail.returncode != 0

    # 3) 기본(ephemeral salt): 재시작 시 익명 ID가 변경되어 동일 출발지 CORR-R16 미연결 & 솔트 비저장
    ephem_state = tmp_path / "ephem_state.json"
    p3, _ = _run_stream(r03_burst, extra_args=["--state-file", str(ephem_state)])
    assert p3.returncode == 0, p3.stderr
    p4, a4 = _run_stream(r16_hit, extra_args=["--state-file", str(ephem_state)])
    assert p4.returncode == 0, p4.stderr
    assert not any(a["rule_id"] == "CORR-R16" for a in a4)
    ephem_doc = json.loads(ephem_state.read_text(encoding="utf-8"))
    assert "anon_salt" not in ephem_doc["payload"]
    assert not Path(str(ephem_state) + ".salt").exists(), "기본 모드에서 .salt 파일을 생성하면 안 됨"

    # 4) 대조군: 서로 다른 호스트·익명 ID 간에는 CORR-R16 미발생
    ctrl_state = tmp_path / "ctrl_state.json"
    ctrl_r03 = [
        {"timestamp": f"2026-12-01T04:0{m}:00Z", "event_type": "web_access", "host": "deception-lab-02", "src_ip": "anon:bbbbbbbbbbbbbbbb", "status_code": "404", "path": f"/missing-{m}"}
        for m in range(6)
    ]
    ctrl_r16 = [
        {"timestamp": "2026-12-01T04:08:00Z", "event_type": "deception_hit", "host": "deception-lab-03", "src_ip": "anon:cccccccccccccccc", "path": "/.env.backup-example"},
    ]
    _run_stream(ctrl_r03, extra_args=["--state-file", str(ctrl_state)])
    pc, ac = _run_stream(ctrl_r16, extra_args=["--state-file", str(ctrl_state)])
    assert pc.returncode == 0
    assert not any(a["rule_id"] == "CORR-R16" for a in ac)


def test_corrupted_state_file_recovers_safely_without_crash(tmp_path: Path) -> None:
    """손상/변조된 상태 파일 로드 시 크래시 없이 경고 후 안전 초기화하고 탐지를 계속 수행한다."""
    state_file = tmp_path / "corrupt_state.json"
    state_file.write_text("{corrupted-json-not-valid", encoding="utf-8")

    ev = [{"timestamp": "2026-12-01T00:00:00Z", "event_type": "deception_hit", "host": "web-01", "src_ip": "203.0.113.99", "path": "/.env"}]
    proc, alerts = _run_stream(ev, extra_args=["--state-file", str(state_file)])
    assert proc.returncode == 0, proc.stderr
    assert "[경고][state-store]" in proc.stderr
    summary = _parse_summary(proc.stderr)
    assert summary["state_recovered_from_corruption"] is True
    assert any(a["rule_id"] == "R16" for a in alerts)
    # 저장 후에는 정상 복구된 체크섬 봉투로 덮어쓰여야 함
    doc = json.loads(state_file.read_text(encoding="utf-8"))
    assert doc["schema"] == "artex.state_store.v1"
    assert len(doc["payload_sha256"]) == 64


def test_disk_cap_deterministic_eviction_kc_p3_1(tmp_path: Path) -> None:
    """KC-P3-1: --max-state-bytes 초과 시 오래된 버킷부터 결정적 eviction으로 상한을 엄수한다."""
    state_file = tmp_path / "capped_state.json"
    events = [
        {
            "timestamp": f"2026-12-01T{i // 60:02d}:{i % 60:02d}:00Z",
            "event_type": "auth_failed",
            "host": "bastion-cap",
            "src_ip": f"203.0.113.{10 + i}",
            "user": f"u{i}",
        }
        for i in range(50)
    ]
    cap = 2048
    proc, _ = _run_stream(
        events,
        extra_args=["--state-file", str(state_file), "--max-state-bytes", str(cap)],
    )
    assert proc.returncode == 0, proc.stderr
    size = state_file.stat().st_size
    assert size <= cap, f"state file {size} exceeded cap {cap}"
    doc = json.loads(state_file.read_text(encoding="utf-8"))
    assert doc["payload"]["state_evictions"] > 0
    assert "203.0.113." not in state_file.read_text(encoding="utf-8")


def test_cli_watch_forwards_state_file_and_long_window_sec(tmp_path: Path) -> None:
    """artex_shield watch CLI가 --state-file / --long-window-sec / --persist-anon-salt 를 정상 전달한다."""
    state_file = tmp_path / "cli_state.json"
    ev1 = json.dumps({"timestamp": "2026-12-01T00:00:00Z", "event_type": "cloud_api", "host": "cli-lab", "src_ip": "203.0.113.88", "action_name": "CreateAccessKey"}) + "\n"
    ev2 = (
        json.dumps({"timestamp": "2026-12-02T12:00:00Z", "event_type": "cloud_api", "host": "cli-lab", "src_ip": "203.0.113.88", "action_name": "CreateAccessKey"}) + "\n"
        + json.dumps({"timestamp": "2026-12-04T00:00:00Z", "event_type": "cloud_api", "host": "cli-lab", "src_ip": "203.0.113.88", "action_name": "CreateAccessKey"}) + "\n"
    )
    base_cmd = [
        sys.executable, "-m", "artex_shield", "watch",
        "--stdin", "--dry-run", "--quiet",
        "--state-file", str(state_file),
        "--long-window-sec", "72000",
        "--persist-anon-salt",
    ]
    r1 = subprocess.run(base_cmd, input=ev1, capture_output=True, text=True, cwd=str(REPO_ROOT), check=False)
    assert r1.returncode == 0, r1.stderr
    assert state_file.is_file()

    r2 = subprocess.run(base_cmd, input=ev2, capture_output=True, text=True, cwd=str(REPO_ROOT), check=False)
    assert r2.returncode == 0, r2.stderr
    out_alerts = [json.loads(ln) for ln in r2.stdout.splitlines() if ln.strip().startswith("{")]
    assert any(a["rule_id"] == "R12" for a in out_alerts)


def test_zero_external_rust_crates_preserved() -> None:
    """Zero-Dep 원칙: rust/artex-log-matcher/Cargo.toml [dependencies]는 비어 있어야 한다."""
    cargo_text = (REPO_ROOT / "rust" / "artex-log-matcher" / "Cargo.toml").read_text(encoding="utf-8")
    in_deps = False
    deps: list[str] = []
    for raw in cargo_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            in_deps = line == "[dependencies]"
            continue
        if in_deps:
            deps.append(line)
    assert deps == [], f"Unexpected Rust external crates: {deps}"

# ───────────── RT-P3-04 법무 가드레일: 분리 솔트 파일 · 3일 자동 순환 · 안내 문구 ─────────────

SALT_NOTICE_TOKENS = (".salt", "0600", "3일(259,200초)", "재식별", "[외부 변호사 최종 확인 필요]")


def _salt_path(state_file: Path) -> Path:
    return Path(str(state_file) + ".salt")


def _r03_burst(src: str = "203.0.113.77", host: str = "deception-lab-01") -> list[dict]:
    return [
        {"timestamp": f"2026-12-01T00:0{m}:00Z", "event_type": "web_access", "host": host, "src_ip": src, "status_code": "404", "path": f"/probe-{m}.php"}
        for m in range(6)
    ]


def _r16_hit(src: str = "203.0.113.77", host: str = "deception-lab-01") -> list[dict]:
    return [
        {"timestamp": "2026-12-01T00:08:00Z", "event_type": "deception_hit", "host": host, "src_ip": src, "path": "/.env.backup-example"},
    ]


def test_rt_p3_04_salt_stored_only_in_separate_0600_file(tmp_path: Path) -> None:
    """--persist-anon-salt: 솔트는 <state-file>.salt(0600)에만 저장되고 상태 파일에는 기록되지 않으며 재시작 연속성은 유지된다."""
    state_file = tmp_path / "sep_state.json"
    salt_file = _salt_path(state_file)
    args = ["--state-file", str(state_file), "--persist-anon-salt"]

    p1, _ = _run_stream(_r03_burst(), extra_args=args)
    assert p1.returncode == 0, p1.stderr
    assert salt_file.is_file()
    salt_doc = json.loads(salt_file.read_text(encoding="utf-8"))
    assert isinstance(salt_doc["created_at_epoch_sec"], int)
    assert salt_doc["salt"]
    if os.name == "posix":
        assert salt_file.stat().st_mode & 0o777 == 0o600

    state_text = state_file.read_text(encoding="utf-8")
    state_doc = json.loads(state_text)
    assert "anon_salt" not in state_doc["payload"]
    assert salt_doc["salt"] not in state_text
    assert "203.0.113.77" not in state_text
    assert "203.0.113.77" not in salt_file.read_text(encoding="utf-8")

    p2, a2 = _run_stream(_r16_hit(), extra_args=args)
    assert p2.returncode == 0, p2.stderr
    assert any(a["rule_id"] == "CORR-R16" and a["level"] == "critical" for a in a2)
    # 유효 기간 내 재시작은 동일 솔트·생성 시각을 유지한다.
    assert json.loads(salt_file.read_text(encoding="utf-8")) == salt_doc
    assert "[경고][anon-salt]" not in p2.stderr
    # 임시 파일 잔존 없음
    assert not [q for q in tmp_path.iterdir() if ".tmp." in q.name]


def test_rt_p3_04_salt_rotates_after_three_days_and_on_corruption(tmp_path: Path) -> None:
    """분리 솔트 파일이 3일(259,200초) 이상 경과했거나 손상되면 새 솔트로 자동 순환하고 [경고][anon-salt] 를 출력한다."""
    import time

    args_for = lambda st: ["--state-file", str(st), "--persist-anon-salt"]  # noqa: E731

    # 1) 만료: created_at 을 259,200초 이전으로 되돌림
    st = tmp_path / "expired_state.json"
    salt = _salt_path(st)
    p1, _ = _run_stream(_r03_burst(), extra_args=args_for(st))
    assert p1.returncode == 0, p1.stderr
    doc = json.loads(salt.read_text(encoding="utf-8"))
    doc["created_at_epoch_sec"] = int(time.time()) - 259_200 - 5
    salt.write_text(json.dumps(doc), encoding="utf-8")

    p2, a2 = _run_stream(_r16_hit(), extra_args=args_for(st))
    assert p2.returncode == 0, p2.stderr
    assert "[경고][anon-salt]" in p2.stderr
    rotated = json.loads(salt.read_text(encoding="utf-8"))
    assert rotated["salt"] != doc["salt"]
    assert rotated["created_at_epoch_sec"] > doc["created_at_epoch_sec"]
    # 솔트 순환으로 이전 익명 ID 연속성이 끊겨 CORR-R16 미연결
    assert not any(a["rule_id"] == "CORR-R16" for a in a2)
    if os.name == "posix":
        assert salt.stat().st_mode & 0o777 == 0o600

    # 2) 손상
    st2 = tmp_path / "corrupt_salt_state.json"
    salt2 = _salt_path(st2)
    p3, _ = _run_stream(_r03_burst(), extra_args=args_for(st2))
    assert p3.returncode == 0, p3.stderr
    before = json.loads(salt2.read_text(encoding="utf-8"))["salt"]
    salt2.write_text("{broken-salt-file", encoding="utf-8")
    p4, a4 = _run_stream(_r16_hit(), extra_args=args_for(st2))
    assert p4.returncode == 0, p4.stderr
    assert "[경고][anon-salt]" in p4.stderr and "손상" in p4.stderr
    after = json.loads(salt2.read_text(encoding="utf-8"))
    assert after["salt"] != before
    assert not any(a["rule_id"] == "CORR-R16" for a in a4)


def test_rt_p3_04_persist_with_env_salt_does_not_create_salt_file(tmp_path: Path) -> None:
    """--anon-salt-env 가 함께 지정되면 --persist-anon-salt 여도 .salt 파일을 생성하지 않는다."""
    st = tmp_path / "env_persist_state.json"
    p, _ = _run_stream(
        _r03_burst(),
        extra_args=["--state-file", str(st), "--persist-anon-salt", "--anon-salt-env", "ARTEX_TEST_ANON_SALT"],
        env_extra={"ARTEX_TEST_ANON_SALT": "daily-lab-salt-2026-12-01"},
    )
    assert p.returncode == 0, p.stderr
    assert not _salt_path(st).exists()
    assert "daily-lab-salt-2026-12-01" not in st.read_text(encoding="utf-8")


def test_rt_p3_04_legacy_state_with_embedded_salt_is_dropped_on_save(tmp_path: Path) -> None:
    """레거시 상태 파일에 anon_salt 가 있어도 무시하고, 저장 시 상태 파일에서 제거한다."""
    import hashlib

    st = tmp_path / "legacy_state.json"
    payload = {
        "buckets": {},
        "cooldowns": {},
        "watermark": None,
        "alert_seq": 0,
        "prev_bundle_hash": "0" * 64,
        "anon_salt": "legacy-embedded-salt-value",
        "state_evictions": 0,
    }
    # Rust json::dumps 와 동일한 직렬화(키 정렬·구분자)인지 확인하기 위해 저장 후 로드 성공 여부로 판단한다.
    payload_str = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    env = {
        "schema": "artex.state_store.v1",
        "version": 1,
        "saved_at_utc": "2026-12-25T00:00:00Z",
        "payload_sha256": hashlib.sha256(payload_str.encode("utf-8")).hexdigest(),
        "payload": payload,
    }
    st.write_text(json.dumps(env, sort_keys=True, separators=(",", ":"), ensure_ascii=False), encoding="utf-8")
    p, _ = _run_stream(_r16_hit(), extra_args=["--state-file", str(st), "--persist-anon-salt"])
    assert p.returncode == 0, p.stderr
    text = st.read_text(encoding="utf-8")
    assert "legacy-embedded-salt-value" not in text
    assert "anon_salt" not in json.loads(text)["payload"]
    salt_doc = json.loads(_salt_path(st).read_text(encoding="utf-8"))
    assert salt_doc["salt"] != "legacy-embedded-salt-value"


def test_rt_p3_04_notices_in_rust_stderr_and_cli_help(tmp_path: Path) -> None:
    """--persist-anon-salt 실행 시 stderr 안내 및 CLI 도움말에 분리 저장·3일 순환·재식별 리스크 문구가 포함된다."""
    st = tmp_path / "notice_state.json"
    p, _ = _run_stream(_r16_hit(), extra_args=["--state-file", str(st), "--persist-anon-salt"])
    assert p.returncode == 0, p.stderr
    notice = [ln for ln in p.stderr.splitlines() if "[안내][anon-salt]" in ln]
    assert notice, p.stderr
    for tok in SALT_NOTICE_TOKENS:
        assert tok in notice[0], tok

    # 기본 모드에서는 안내를 출력하지 않는다.
    p0, _ = _run_stream(_r16_hit(), extra_args=["--state-file", str(tmp_path / "plain_state.json")])
    assert "[anon-salt]" not in p0.stderr

    h = subprocess.run([sys.executable, "-m", "artex_shield", "watch", "--help"], capture_output=True, text=True, cwd=str(REPO_ROOT), check=False)
    assert h.returncode == 0, h.stderr
    help_text = " ".join(h.stdout.split())
    for tok in SALT_NOTICE_TOKENS:
        assert tok in help_text, tok

    # Python watch 래퍼(--quiet)도 Rust 의 [anon-salt] 안내를 stderr 로 전달한다.
    st2 = tmp_path / "cli_notice_state.json"
    ev = json.dumps(_r16_hit()[0]) + "\\n"
    r = subprocess.run(
        [sys.executable, "-m", "artex_shield", "watch", "--stdin", "--dry-run", "--quiet",
         "--state-file", str(st2), "--persist-anon-salt"],
        input=ev, capture_output=True, text=True, cwd=str(REPO_ROOT), check=False,
    )
    assert r.returncode == 0, r.stderr
    assert "[안내][anon-salt]" in r.stderr
    assert _salt_path(st2).is_file()
