"""Python `detector.py` ↔ Rust `artex-log-matcher` 동등성(Parity) 검증 및 벤치마크.

- E2E 데모(`lab/run_e2e_demo.py`)의 합성 이벤트 18건 + 24종 룰 전 분기를 건드리는 확장 합성 이벤트로
  경보 전체(순서·필드 값), 룰 ID 집합, 경보 수, requires_hitl, ECS JSONL을 비교한다.
- Rust 바이너리가 없으면 `cargo build --release --offline`로 빌드하고, cargo가 없으면 skip한다.
- 100% 로컬 합성 로그만 사용하며 외부 통신은 없다.
"""

from __future__ import annotations

import importlib.util
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SHIELD = ROOT / "artex-shield"
RULES = SHIELD / "rules" / "sigma"
THRESHOLDS = SHIELD / "config" / "thresholds.example.yaml"
RUST_DIR = ROOT / "rust" / "artex-log-matcher"
BIN = RUST_DIR / "target" / "release" / "artex-log-matcher"

if str(SHIELD) not in sys.path:
    sys.path.insert(0, str(SHIELD))

from deception.honeypot_layer1 import Layer1DeceptionSensor  # noqa: E402
from engine.detector import SigmaDetector  # noqa: E402
from integrations.ecs_export import export_alerts_ecs_jsonl  # noqa: E402


def _rust_bin() -> Path:
    if not BIN.exists():
        cargo = shutil.which("cargo")
        if not cargo:
            pytest.skip("Rust 바이너리와 cargo가 없어 동등성 검증을 건너뜁니다.")
        subprocess.run([cargo, "build", "--release", "--offline"], cwd=RUST_DIR, check=True, capture_output=True)
    return BIN


def _e2e_events() -> list[dict]:
    spec = importlib.util.spec_from_file_location("run_e2e_demo", SHIELD / "lab" / "run_e2e_demo.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    with tempfile.TemporaryDirectory() as tmp:
        sensor = Layer1DeceptionSensor(
            config_path=SHIELD / "config" / "deception.example.yaml",
            log_path=Path(tmp) / "deception.jsonl",
            host_name="deception-01",
        )
        hit = sensor.handle_request(
            src_ip="198.51.100.77",
            method="POST",
            path="/.env.backup-example",
            user_agent="norma/0.4",
            raw_body=b"test",
        )
    events, _ = mod.build_synthetic_scenarios(hit)
    return events


def _extended_events(seed: int = 20261224, n_random: int = 600) -> list[dict]:
    """24종 룰의 모든 분기(임계치·R08·R11·R18·R21·단건·상관)를 건드리는 합성 이벤트."""
    rng = random.Random(seed)
    ev: list[dict] = []

    def add(**kw):
        kw.setdefault("timestamp", f"2026-12-24T11:{len(ev) // 60:02d}:{len(ev) % 60:02d}+09:00")
        ev.append(kw)

    for i in range(6):  # R01 burst
        add(event_type="process_creation", host="web-01", src_ip="203.0.113.10", parent_image="/usr/bin/bash", image="/bin/ls", command="ls")
    for i in range(5):  # R02
        add(event_type="auth_failed", host="db-01", src_ip="203.0.113.11", account="root")
    for i in range(3):  # R04
        add(event_type="process_creation", host="web-01", src_ip="203.0.113.12", command=["whoami", "uname -a", "netstat -an"][i])
    add(event_type="dns_query", host="web-01", src_ip="203.0.113.13", query_category="llm_api_endpoint", approved_segment=False)
    add(event_type="dns_query", host="web-01", src_ip="203.0.113.13", query_category="llm_api_endpoint", approved_segment="false")
    add(event_type="process_creation", host="db-01", src_ip="203.0.113.14", command="procdump -ma lsass")
    for h in ("srv-a", "srv-b", "srv-c", "srv-a"):  # R08
        add(event_type="network_connection", host="peer-02", src_ip="203.0.113.15", dst_port="3389", dst_host=h)
    add(event_type="network_connection", host="peer-02", src_ip="203.0.113.16", dst_port=22, dst_ip="10.0.0.5")
    for i in range(5):  # R09
        add(event_type="cloud_api", host="cloud", src_ip="203.0.113.17", action_prefix=None, action=["ListBuckets", "DescribeInstances", "GetObject"][i % 3])
    add(event_type="process_creation", host="web-01", src_ip="203.0.113.18", command="tar czf /tmp/a.tgz /var", target_path="/tmp/a.tgz")
    add(event_type="network_transfer", host="db-01", src_ip="203.0.113.19", direction="outbound", segment="server", bytes_out=20_000_000)
    add(event_type="network_transfer", host="db-01", src_ip="203.0.113.19", direction="outbound", segment="server", bytes_out="10485760")
    add(event_type="network_transfer", host="db-01", src_ip="203.0.113.19", direction="outbound", segment="server", bytes_out=100)
    for i in range(3):  # R12
        add(event_type="cloud_api", host="cloud", src_ip="203.0.113.20", action_name=["CreateUser", "CreateAccessKey", "CreateLoginProfile"][i])
    add(event_type="privilege_change", host="db-01", src_ip="203.0.113.21", privilege_tier="ADMIN")
    add(event_type="process_creation", host="web-01", src_ip="203.0.113.22", command="/opt/artex/run")
    add(event_type="trust_change", host="cloud", src_ip="203.0.113.23", actor_type="partner_or_msp")
    add(event_type="secret_file_read", host="db-01", src_ip="203.0.113.24", target_path="/srv/.env")  # R18 no bulk -> none
    add(event_type="db_audit", host="web-02", src_ip="203.0.113.25", rows_returned=5000)  # bulk without secret
    add(event_type="proxy_listener", host="peer-02", src_ip="10.0.10.12")
    add(event_type="network_scan", host="net", src_ip="203.0.113.26", dst_subnet="10.0.1.0/24", dst_port="22")  # R21 below threshold
    add(event_type="deception_hit", host="deception-01", src_ip="203.0.113.27", path="/.git/config")  # R16 alone, no corr
    add(event_type="deception_hit", host="deception-01", src_ip="203.0.113.28", path="/backup.zip")
    for subnet, port in (("10.1.0.0/24", 22), ("10.2.0.0/24", 80), ("10.3.0.0/24", 443), ("10.3.0.0/24", 8080)):
        add(event_type="network_scan", host="net", src_ip="203.0.113.28", dst_subnet=subnet, dst_port=port)
    add(event_type="process_creation", host="web-01", src_ip="203.0.113.29", parent_image="/usr/sbin/nginx", image="/usr/bin/curl", command="curl \"x\" \\ y\nz\t한글")
    add(event_type="file_write", host="web-01", src_ip="203.0.113.30", target_path="/home/u/.ssh/authorized_keys")
    add(event_type="web_access", host="web-01", src_ip="203.0.113.31", status_code=403, user_agent="Mozilla/5.0 Nikto")

    kinds = ["process_creation", "auth_failed", "web_access", "dns_query", "network_connection", "cloud_api", "file_write", "network_scan", "db_audit"]
    for _ in range(n_random):
        k = rng.choice(kinds)
        e = {
            "event_type": k,
            "host": rng.choice(["web-01", "db-01", "peer-02"]),
            "src_ip": rng.choice([f"198.51.100.{rng.randint(1, 20)}", "203.0.113.77"]),
            "status_code": rng.choice(["200", "403", "404", 404]),
            "user_agent": rng.choice(["Mozilla/5.0", "sqlmap/1.7", "ffuf", "curl/8"]),
            "command": rng.choice(["ls", "id", "tar cf /tmp/x", "zip /dev/shm/a.zip", "echo"]),
            "parent_image": rng.choice(["/bin/sh", "php-fpm", "systemd"]),
            "image": rng.choice(["/bin/bash", "wget", "ls"]),
            "dst_port": rng.choice(["22", "445", "80", 3389]),
            "dst_host": rng.choice(["a", "b", "c", "d"]),
            "dst_subnet": rng.choice(["10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"]),
            "action_name": rng.choice(["CreateUser", "ListBuckets"]),
            "target_path": rng.choice(["/tmp/x", "/var/www/a.php", "/etc/cron.d/j"]),
            "rows_returned": rng.choice([10, 1500]),
        }
        add(**e)
    return ev


def _write_jsonl(path: Path, events: list[dict]) -> None:
    path.write_text("".join(json.dumps(e, ensure_ascii=False) + "\n" for e in events), encoding="utf-8")


def _python_alerts(events: list[dict]) -> tuple[SigmaDetector, list[dict]]:
    det = SigmaDetector(rules_dir=RULES, thresholds_path=THRESHOLDS)
    return det, [a.to_dict() for a in det.evaluate_events(events)]


def _rust_run(binary: Path, events_path: Path, out_dir: Path) -> tuple[dict, list[str]]:
    out = out_dir / "rust.json"
    ecs = out_dir / "rust.ecs.jsonl"
    subprocess.run(
        [str(binary), "match", "--rules", str(RULES), "--events", str(events_path), "--thresholds", str(THRESHOLDS),
         "--out", str(out), "--ecs-out", str(ecs)],
        check=True, capture_output=True,
    )
    return json.loads(out.read_text(encoding="utf-8")), ecs.read_text(encoding="utf-8").splitlines()


def _assert_parity(events: list[dict], tmp_path: Path) -> tuple[list[dict], dict]:
    binary = _rust_bin()
    src = tmp_path / "events.jsonl"
    _write_jsonl(src, events)
    det, py_alerts = _python_alerts(events)
    rs, rs_ecs = _rust_run(binary, src, tmp_path)
    rs_alerts = rs["alerts"]

    assert {a["rule_id"] for a in py_alerts} == set(rs["detected_rule_ids"])
    assert len(py_alerts) == rs["alerts_generated"] == len(rs_alerts)
    assert [a["requires_hitl"] for a in py_alerts] == [a["requires_hitl"] for a in rs_alerts]
    assert all(a["requires_hitl"] for a in rs_alerts if a["level"] in ("high", "critical"))
    assert py_alerts == rs_alerts, "경보 전체(순서·필드)가 Python과 달라야 하지 않습니다"

    py_ecs_path = tmp_path / "py.ecs.jsonl"
    count = export_alerts_ecs_jsonl(py_alerts, py_ecs_path, det.rules)
    assert count == len(rs_ecs)
    assert py_ecs_path.read_text(encoding="utf-8").splitlines() == rs_ecs
    return py_alerts, rs


def test_rust_version_and_rules_loaded() -> None:
    binary = _rust_bin()
    v = subprocess.run([str(binary), "--version"], check=True, capture_output=True, text=True).stdout.strip()
    from artex_shield import __version__
    assert v == f"artex-log-matcher {__version__}"


def test_parity_e2e_demo_events(tmp_path: Path) -> None:
    events = _e2e_events()
    assert len(events) == 18
    py_alerts, rs = _assert_parity(events, tmp_path)
    assert set(rs["detected_rule_ids"]) == {"R03", "R06", "R16", "CORR-R16", "R17", "R18", "R19", "R20", "R21"}
    assert rs["rules_loaded"] == 24
    assert rs["all_high_alerts_require_hitl"] is True


def test_parity_extended_all_rule_branches(tmp_path: Path) -> None:
    events = _extended_events()
    py_alerts, rs = _assert_parity(events, tmp_path)
    ids = set(rs["detected_rule_ids"])
    expected = {f"R{i:02d}" for i in range(1, 22) if i != 16} | {"R16", "CORR-R16"}
    assert expected <= ids, f"미탐지 룰: {sorted(expected - ids)}"
    assert len(py_alerts) > 50


def test_parity_repeat_10k_events(tmp_path: Path) -> None:
    base = _e2e_events()
    events = (base * ((10_000 // len(base)) + 1))[:10_008]
    _assert_parity(events, tmp_path)


def test_rust_bench_reports_throughput(tmp_path: Path) -> None:
    binary = _rust_bin()
    base = _e2e_events()
    src = tmp_path / "bench.jsonl"
    _write_jsonl(src, (base * 600)[:10_008])
    out = subprocess.run(
        [str(binary), "bench", "--rules", str(RULES), "--events", str(src), "--repeat", "2"],
        check=True, capture_output=True, text=True,
    ).stdout
    data = json.loads(out)
    assert data["events"] == 10_008 and data["repeat"] == 2
    assert data["events_per_sec"] > 0 and data["elapsed_ms"] >= 0


def test_rust_rejects_malformed_jsonl(tmp_path: Path) -> None:
    binary = _rust_bin()
    bad = tmp_path / "bad.jsonl"
    bad.write_text('{"a": 1}\n{"b": }\n', encoding="utf-8")
    # 기본(관대 모드): 깨진 줄을 건너뛰고 parse_errors=1 기록, 정상 종료
    lenient = subprocess.run([str(binary), "match", "--rules", str(RULES), "--events", str(bad)], capture_output=True, text=True)
    assert lenient.returncode == 0 and "2행" in lenient.stderr
    doc = json.loads(lenient.stdout)
    assert doc["events_processed"] == 1 and doc["parse_errors"] == 1
    # --strict 모드: 기존과 동일하게 종료 코드 1로 거부
    strict = subprocess.run([str(binary), "match", "--rules", str(RULES), "--events", str(bad), "--strict"], capture_output=True, text=True)
    assert strict.returncode == 1 and "2행" in strict.stderr
