"""디셉션 모듈 출발지 IP 기본 익명화(anon:<16hex>) 및 명시적 opt-in 검증. 루프백·RFC 5737 IP만 사용."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SHIELD = ROOT / "artex-shield"
if str(SHIELD) not in sys.path:
    sys.path.insert(0, str(SHIELD))

from deception.honeypot_layer1 import Layer1DeceptionSensor, anonymize_src_ip  # noqa: E402
from deception.http_server import DeceptionHTTPServer  # noqa: E402

CFG = SHIELD / "config" / "deception.example.yaml"
DECOY = "/.env.backup-example"
ANON_RE = re.compile(r"^anon:[0-9a-f]{16}$")


def test_default_sensor_anonymizes_src_ip(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("ARTEX_DECEPTION_RECORD_RAW_SRC_IP", raising=False)
    log = tmp_path / "d.jsonl"
    sensor = Layer1DeceptionSensor(CFG, log)
    assert sensor.record_raw_src_ip is False
    a = sensor.handle_request(src_ip="198.51.100.77", method="GET", path=DECOY)
    b = sensor.handle_request(src_ip="198.51.100.77", method="GET", path=DECOY)
    c = sensor.handle_request(src_ip="203.0.113.5", method="GET", path=DECOY)
    assert ANON_RE.match(a["src_ip"]) and a["src_ip_anonymized"] is True
    assert a["src_ip"] == b["src_ip"], "같은 프로세스에서는 같은 IP가 같은 익명 ID여야 상관 분석이 유지된다"
    assert a["src_ip"] != c["src_ip"]
    logged = log.read_text(encoding="utf-8")
    assert "198.51.100.77" not in logged and "203.0.113.5" not in logged


def test_anonymized_id_depends_on_salt():
    assert anonymize_src_ip("198.51.100.77", b"salt-a") != anonymize_src_ip("198.51.100.77", b"salt-b")
    assert ANON_RE.match(anonymize_src_ip("198.51.100.77", b"salt-a"))


def test_opt_in_records_raw_src_ip(tmp_path: Path):
    sensor = Layer1DeceptionSensor(CFG, tmp_path / "d.jsonl", record_raw_src_ip=True)
    rec = sensor.handle_request(src_ip="198.51.100.77", method="GET", path=DECOY)
    assert rec["src_ip"] == "198.51.100.77" and rec["src_ip_anonymized"] is False


def test_env_opt_in(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ARTEX_DECEPTION_RECORD_RAW_SRC_IP", "1")
    assert Layer1DeceptionSensor(CFG, tmp_path / "d.jsonl").record_raw_src_ip is True
    monkeypatch.setenv("ARTEX_DECEPTION_RECORD_RAW_SRC_IP", "true")
    assert Layer1DeceptionSensor(CFG, tmp_path / "d.jsonl").record_raw_src_ip is False


def _serve_and_hit(tmp_path: Path, sensor: Layer1DeceptionSensor) -> tuple[str, str]:
    access = tmp_path / "access.jsonl"
    srv = DeceptionHTTPServer(sensor, access).start()
    try:
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{srv.port}{DECOY}", timeout=5).read()
        except urllib.error.HTTPError as e:
            assert e.code == 404
    finally:
        srv.stop()
    return sensor.log_path.read_text(encoding="utf-8"), access.read_text(encoding="utf-8")


def test_http_server_logs_anonymized_by_default_and_correlates(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("ARTEX_DECEPTION_RECORD_RAW_SRC_IP", raising=False)
    sensor = Layer1DeceptionSensor(CFG, tmp_path / "d.jsonl")
    dlog, alog = _serve_and_hit(tmp_path, sensor)
    d = json.loads(dlog.splitlines()[0])
    a = json.loads(alog.splitlines()[0])
    assert ANON_RE.match(d["src_ip"]) and ANON_RE.match(a["src_ip"])
    assert d["src_ip"] == a["src_ip"], "디셉션 로그와 접근 로그가 같은 익명 ID를 써야 R16 상관이 유지된다"
    assert "127.0.0.1" not in dlog and "127.0.0.1" not in alog


def test_http_server_opt_in_raw(tmp_path: Path):
    sensor = Layer1DeceptionSensor(CFG, tmp_path / "d.jsonl", record_raw_src_ip=True)
    dlog, alog = _serve_and_hit(tmp_path, sensor)
    assert json.loads(dlog.splitlines()[0])["src_ip"] == "127.0.0.1"
    assert json.loads(alog.splitlines()[0])["src_ip"] == "127.0.0.1"


def test_cli_check_path_default_and_opt_in(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("ARTEX_DECEPTION_RECORD_RAW_SRC_IP", raising=False)
    base = [sys.executable, "-m", "artex_shield", "deception", "--check-path", DECOY, "--log", str(tmp_path / "d.jsonl")]
    rec = json.loads(subprocess.run(base, cwd=ROOT, check=True, capture_output=True, text=True).stdout)
    assert ANON_RE.match(rec["src_ip"])
    rec2 = json.loads(subprocess.run(base + ["--record-raw-src-ip"], cwd=ROOT, check=True, capture_output=True, text=True).stdout)
    assert rec2["src_ip"] == "127.0.0.1"
