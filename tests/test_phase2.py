"""제품화 2단계 테스트: 패키지·CLI·유출장부 UI·샌드박스 랩·대시보드·ECS·배포 매니페스트·보안 점검."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SHIELD = ROOT / "artex-shield"
if str(SHIELD) not in sys.path:
    sys.path.insert(0, str(SHIELD))

from dashboard.server import make_dashboard_server  # noqa: E402
from deception.honeypot_layer1 import Layer1DeceptionSensor  # noqa: E402
from deception.http_server import DeceptionHTTPServer  # noqa: E402
from integrations.ecs_export import alert_to_ecs  # noqa: E402
from lab.run_sandbox_lab import run_sandbox_lab  # noqa: E402
from leakledger.db import LedgerDB  # noqa: E402
from leakledger.web import make_server  # noqa: E402

PY = sys.executable


def run_cli(*args: str, cwd: Path = ROOT) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env.pop("ARTEX_ALLOW_CONTAINER_BIND", None)
    return subprocess.run([PY, *args], cwd=cwd, capture_output=True, text=True, timeout=120, env=env)


def get(url: str):
    return urllib.request.urlopen(url, timeout=5)


def post(url: str, payload: dict):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    return urllib.request.urlopen(req, timeout=5)


def test_module_entrypoints_and_cli_help() -> None:
    for mod in ("leakledger", "artex_shield"):
        r = run_cli("-m", mod, "--help")
        assert r.returncode == 0, r.stderr
    r = run_cli("-m", "artex_shield", "--help")
    for cmd in ("detect", "estimate", "deception", "lab", "dashboard"):
        assert cmd in r.stdout


def test_pyproject_declares_console_scripts() -> None:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'leakledger = "leakledger.cli:main"' in text
    assert 'artex-shield = "artex_shield.cli:main"' in text
    assert 'requires-python = ">=3.11"' in text


def test_cli_lab_detect_estimate_ecs(tmp_path: Path) -> None:
    lab_out = tmp_path / "lab"
    r = run_cli("-m", "artex_shield", "lab", "--out-dir", str(lab_out))
    assert r.returncode == 0, r.stdout + r.stderr
    assert "SANDBOX LAB RESULT: PASS" in r.stdout
    report = json.loads((lab_out / "sandbox_report.json").read_text(encoding="utf-8"))
    assert report["passed"] is True

    det_out = tmp_path / "det"
    r = run_cli("-m", "artex_shield", "detect", "--logs", str(lab_out / "combined_events.jsonl"),
                "--out-dir", str(det_out), "--ecs", "--json")
    assert r.returncode == 0, r.stderr
    det = json.loads(r.stdout)
    ids = set(det["summary"]["detected_rule_ids"])
    assert {"R16", "R03", "R06", "R21", "CORR-R16"} <= ids
    assert det["summary"]["all_high_alerts_require_hitl"] is True
    ecs_lines = (det_out / "alerts.ecs.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(ecs_lines) == det["summary"]["alerts_generated"]
    first = json.loads(ecs_lines[0])
    assert first["ecs"]["version"] and first["event"]["kind"] == "alert" and "source" in first

    r = run_cli("-m", "artex_shield", "estimate", "--logs", str(lab_out / "combined_events.jsonl"))
    assert r.returncode == 0, r.stderr
    dmg = json.loads(r.stdout)
    assert dmg["regulatory_fine_estimate"] == ""
    assert all("[외부 변호사 최종 확인 필요]" in i["status"] for i in dmg["legal_notification_checklist"])


def test_sandbox_lab_full_pipeline(tmp_path: Path) -> None:
    rep = run_sandbox_lab(tmp_path, quiet=True)
    assert rep["passed"], rep["checks"]
    s = rep["steps"]
    assert s["3_detection"]["detection_rate_percent"] == 100.0
    assert s["3_detection"]["web_access_events_from_http"] >= 12
    assert s["3_detection"]["deception_4kb_truncation_and_zero_tarpit"] is True
    assert set(s["3_detection"]["correlation_r16"]) >= {"R16", "R03"}
    assert s["5_forensics"]["archive_sha256_ok"] and s["5_forensics"]["manifest_ok"]
    assert s["1_deception_server"]["bind"].startswith("127.0.0.1:")


def test_deception_http_server_boundary(tmp_path: Path) -> None:
    sensor = Layer1DeceptionSensor(SHIELD / "config" / "deception.example.yaml", tmp_path / "d.jsonl")
    with pytest.raises(ValueError):
        DeceptionHTTPServer(sensor, tmp_path / "a.jsonl", host="0.0.0.0")
    srv = DeceptionHTTPServer(sensor, tmp_path / "a.jsonl", host="127.0.0.1", port=0).start()
    try:
        decoy = sorted(sensor.decoy_paths)[0]
        req = urllib.request.Request(f"http://127.0.0.1:{srv.port}{decoy}", data=b"B" * 9000, method="POST")
        try:
            get(req)
        except urllib.error.HTTPError as e:
            assert e.code == 404
    finally:
        srv.stop()
    hits = [json.loads(l) for l in (tmp_path / "d.jsonl").read_text().splitlines()]
    assert hits and hits[0]["body_bytes_stored"] == 4096 and hits[0]["tarpit_delay_ms"] == 0


def test_leakledger_ui_v2_tabs_headers_and_smallbiz(tmp_path: Path) -> None:
    db = LedgerDB(tmp_path / "ll.db")
    with pytest.raises(ValueError):
        make_server(db, host="0.0.0.0", port=0)
    server = make_server(db, host="127.0.0.1", port=0)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"
    try:
        with get(base + "/") as r:
            assert r.status == 200
            body = r.read().decode()
            h = r.headers
            assert h["Content-Security-Policy"].startswith("default-src 'self' 'unsafe-inline'")
            assert h["X-Content-Type-Options"] == "nosniff"
            assert h["X-Frame-Options"] == "DENY"
            for marker in ("① 유출 건 등록·목록", "② S1·S2·S3 공식 대응 가이드", "③ 영세기업 문답형 체크리스트",
                           "④ 내보내기", "stat-pending", "stat-bar", 'id="search"', "직접 입력 원칙"):
                assert marker in body, marker
            assert "<script src" not in body and "https://cdn" not in body
        with get(base + "/health") as r:
            assert r.status == 200 and json.loads(r.read())["status"] == "ok"
        with post(base + "/api/incidents", {"organization": "테스트몰", "leaked_items": ["이메일"],
                                            "memo": "010-1234-5678"}) as r:
            assert r.status == 201
            assert "010-****-5678" in json.loads(r.read())["memo"]
        with post(base + "/api/incidents/1/check", {"key": "pw_change", "done": True}) as r:
            assert r.status == 200 and json.loads(r.read())["checklist"]["pw_change"] is True
        with post(base + "/api/smallbiz", {"customer_records_band": "over_10000", "exposure_scope": "db_or_admin",
                                           "has_access_logs": "no", "sensitive_fields_present": "yes",
                                           "shared_admin_password": "yes", "backup_available": "no"}) as r:
            txt = r.read().decode()
            data = json.loads(txt)
            assert data["checklist_30min"] and "[외부 변호사 최종 확인 필요]" in data["disclaimer"]
            for kw in ("과징금", "피해액", "신고 의무 있음", "신고 면제"):
                assert kw not in txt
        with get(base + "/api/export.csv") as r:
            assert r.status == 200 and "테스트몰" in r.read().decode("utf-8-sig")
    finally:
        server.shutdown()
        server.server_close()


def test_dashboard_smoke_and_loopback(tmp_path: Path) -> None:
    rep = run_sandbox_lab(tmp_path, quiet=True)
    assert rep["passed"]
    with pytest.raises(ValueError):
        make_dashboard_server(tmp_path / "sandbox_report.json", host="0.0.0.0", port=0)
    server = make_dashboard_server(tmp_path / "sandbox_report.json", host="127.0.0.1", port=0)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with get(f"http://127.0.0.1:{port}/") as r:
            assert r.status == 200 and "ARTEX-Shield 로컬 대시보드" in r.read().decode()
            assert r.headers["X-Frame-Options"] == "DENY"
        with get(f"http://127.0.0.1:{port}/health") as r:
            assert r.status == 200
        with get(f"http://127.0.0.1:{port}/api/report") as r:
            data = json.loads(r.read())
            assert data["available"] is True and data["passed"] is True
    finally:
        server.shutdown()
        server.server_close()


def test_ecs_export_preserves_hitl() -> None:
    doc = alert_to_ecs({"rule_id": "R17", "title": "t", "level": "high", "src_ip": "127.0.0.1",
                        "host": "web-01", "timestamp": "x", "requires_hitl": True})
    assert doc["event"]["action"] == "requires_hitl_review"
    assert doc["artex_shield"]["requires_hitl"] is True
    assert doc["wazuh_rule_level"] == 10


def test_deploy_manifests_static() -> None:
    dockerfile = (ROOT / "deploy" / "Dockerfile").read_text(encoding="utf-8")
    assert "USER 10001:10001" in dockerfile and "FROM python:3.12-slim" in dockerfile
    raw_all = (ROOT / "deploy" / "docker-compose.lab.yml").read_text(encoding="utf-8")
    for svc in ("leakledger:", "shield-dashboard:", "sandbox-lab:", "deception:"):
        assert ("\n  " + svc) in raw_all
    assert "\nnetworks:" in raw_all and "internal: true" in raw_all
    raw = (ROOT / "deploy" / "docker-compose.lab.yml").read_text(encoding="utf-8")
    assert "read_only: true" in raw and "no-new-privileges:true" in raw
    for line in raw.splitlines():
        if line.strip().startswith('- "') and ":" in line and "no-new" not in line:
            assert "127.0.0.1:" in line, line
    

def test_security_static_check_passes() -> None:
    r = run_cli("tools/security_static_check.py")
    assert r.returncode == 0, r.stdout
    assert "외부 도메인 자동 호출: 0건" in r.stdout and "하드코딩 시크릿: 0건" in r.stdout


def test_shell_scripts_syntax() -> None:
    for sh in SHIELD.rglob("*.sh"):
        assert subprocess.run(["bash", "-n", str(sh)]).returncode == 0
