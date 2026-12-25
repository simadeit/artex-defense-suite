"""Rust `leakledger-rs` 단일 바이너리 실전 검증 + Python `leakledger` 동등성(Parity) 확인.

- 릴리스 바이너리가 없으면 `cargo build --release --offline`로 빌드하고, cargo가 없으면 skip한다.
- 임시 데이터 파일과 임시 루프백 포트만 사용하며 외부 통신은 없다.
- 기존 Python 파일은 읽기만 한다.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import stat
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from leakledger.guides import get_guide, list_guides
from leakledger.smallbiz_qa import QUESTIONS, evaluate_smallbiz_qa

ROOT = Path(__file__).resolve().parents[1]
RUST_DIR = ROOT / "rust" / "leakledger-rs"
BIN = RUST_DIR / "target" / "release" / "leakledger-rs"

FORBIDDEN = ["과징금", "원 예상", "피해액", "신고 의무 있음", "신고 면제", "법정 신고 필수"]


@pytest.fixture(scope="module")
def rust_bin() -> Path:
    cargo = shutil.which("cargo")
    if cargo:
        subprocess.run([cargo, "build", "--release", "--offline"], cwd=RUST_DIR, check=True, capture_output=True)
    elif not BIN.exists():
        pytest.skip("leakledger-rs 바이너리와 cargo가 없어 검증을 건너뜁니다.")
    return BIN


def run(bin_: Path, data: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([str(bin_), "--data", str(data), *args], capture_output=True, text=True, timeout=30)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http(port: int, path: str, payload: dict | None = None, host: str | None = None):
    url = f"http://127.0.0.1:{port}{path}"
    headers = {"Content-Type": "application/json"}
    if host:
        headers["Host"] = host
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8") if payload is not None else None,
        headers=headers,
        method="POST" if payload is not None else "GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


@pytest.fixture()
def server(rust_bin: Path, tmp_path: Path):
    port = free_port()
    proc = subprocess.Popen(
        [str(rust_bin), "--data", str(tmp_path / "web.json"), "serve", "--host", "127.0.0.1", "--port", str(port)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    for _ in range(50):
        try:
            if http(port, "/health")[0] == 200:
                break
        except OSError:
            time.sleep(0.1)
    try:
        yield port, tmp_path / "web.json"
    finally:
        proc.terminate()
        proc.wait(timeout=5)


# ---------------- CLI ----------------

def test_version(rust_bin: Path) -> None:
    out = subprocess.run([str(rust_bin), "--version"], capture_output=True, text=True, timeout=10)
    assert out.returncode == 0
    from artex_shield import __version__
    assert out.stdout.strip() == f"leakledger-rs {__version__}"


def test_cli_add_list_masks_and_persists_0600(rust_bin: Path, tmp_path: Path) -> None:
    data = tmp_path / "ledger.json"
    r = run(rust_bin, data, "add", "--org", "테스트쇼핑몰", "--items", "이메일,전화번호", "--noticed", "2026-12-24",
            "--memo", "담당자 010-9999-8888, user@example.org, 주민 900101-1234567, 카드 1234-5678-9012-3456")
    assert r.returncode == 0, r.stderr
    rec = json.loads(r.stdout)
    assert rec["id"] == 1 and rec["status"] == "open" and rec["progress"] == "0/5"
    assert "010-****-8888" in rec["memo"] and "us***@example.org" in rec["memo"]
    assert "900101-1234567" not in rec["memo"] and "1234-5678-9012-3456" not in rec["memo"]
    assert rec["created_at"].endswith("+09:00")

    stored = data.read_text(encoding="utf-8")
    assert "010-9999-8888" not in stored and "900101-1234567" not in stored
    if os.name == "posix":
        assert stat.S_IMODE(data.stat().st_mode) == 0o600
    assert not [p for p in tmp_path.iterdir() if ".tmp-" in p.name]

    lst = json.loads(run(rust_bin, data, "list").stdout)
    assert [x["id"] for x in lst] == [1]
    run(rust_bin, data, "add", "--org", "두번째기관", "--items", "아이디")
    assert [x["id"] for x in json.loads(run(rust_bin, data, "list").stdout)] == [2, 1]

    c = json.loads(run(rust_bin, data, "check", "--id", "1", "--key", "pw_change").stdout)
    assert c["progress"] == "1/5"
    for key in ["mfa_enable", "smishing_guard", "kidc_check", "msafer_check"]:
        c = json.loads(run(rust_bin, data, "check", "--id", "1", "--key", key).stdout)
    assert c["status"] == "done"
    assert [x["id"] for x in json.loads(run(rust_bin, data, "list", "--status", "done").stdout)] == [1]
    assert [x["id"] for x in json.loads(run(rust_bin, data, "list", "--search", "두번째").stdout)] == [2]


def test_cli_export_json_csv(rust_bin: Path, tmp_path: Path) -> None:
    data = tmp_path / "ledger.json"
    run(rust_bin, data, "add", "--org", "내보내기상점", "--items", "이메일,전화번호", "--memo", "010-1111-2222")
    ej = json.loads(run(rust_bin, data, "export", "--format", "json").stdout)
    assert ej["notice"].startswith("로컬 기기 내보내기 파일입니다.")
    assert len(ej["incidents"]) == 1 and ej["incidents"][0]["organization"] == "내보내기상점"
    csv_text = run(rust_bin, data, "export", "--format", "csv").stdout
    assert csv_text.startswith("id,organization,leaked_items,noticed_at,progress,status,memo,updated_at")
    assert "이메일; 전화번호" in csv_text and "010-****-2222" in csv_text and "010-1111-2222" not in csv_text
    out = tmp_path / "out.json"
    r = run(rust_bin, data, "export", "--out", str(out))
    assert r.returncode == 0 and json.loads(out.read_text(encoding="utf-8"))["incidents"]


def test_cli_guides_match_python(rust_bin: Path, tmp_path: Path) -> None:
    data = tmp_path / "x.json"
    assert json.loads(run(rust_bin, data, "guide").stdout) == list_guides()
    for gid in ["S1", "S2", "S3"]:
        assert json.loads(run(rust_bin, data, "guide", gid).stdout) == get_guide(gid)
    assert run(rust_bin, data, "guide", "S9").returncode == 2


def test_cli_smallbiz_matches_python_and_legal_boundary(rust_bin: Path, tmp_path: Path) -> None:
    data = tmp_path / "x.json"
    bands = list(QUESTIONS[0]["choices"])
    scopes = list(QUESTIONS[1]["choices"])
    checked = 0
    for band in bands:
        for scope in scopes:
            for logs in ["yes", "no"]:
                args = ["smallbiz", "--band", band, "--scope", scope, "--logs", logs,
                        "--sensitive", "unknown", "--shared-pw", "yes", "--backup", "no"]
                got = json.loads(run(rust_bin, data, *args).stdout)
                exp = evaluate_smallbiz_qa({
                    "customer_records_band": band, "exposure_scope": scope, "has_access_logs": logs,
                    "sensitive_fields_present": "unknown", "shared_admin_password": "yes", "backup_available": "no",
                }).to_dict()
                assert got == exp, (band, scope, logs)
                text = json.dumps(got, ensure_ascii=False)
                for kw in FORBIDDEN:
                    assert kw not in text
                if band == "over_10000":
                    assert "법적 신고 기준과 무관한 참고 구간" in got["affected_range_label"]
                checked += 1
    assert checked == len(bands) * len(scopes) * 2
    default = json.loads(run(rust_bin, data, "smallbiz").stdout)
    assert default == evaluate_smallbiz_qa({
        "customer_records_band": "100_to_1000", "exposure_scope": "part_of_files", "has_access_logs": "no",
        "sensitive_fields_present": "unknown", "shared_admin_password": "yes", "backup_available": "no",
    }).to_dict()


def test_cli_rejects_non_loopback_bind(rust_bin: Path, tmp_path: Path) -> None:
    for host in ["0.0.0.0", "192.168.0.10"]:
        r = run(rust_bin, tmp_path / "x.json", "serve", "--host", host, "--port", str(free_port()))
        assert r.returncode == 2
        assert "루프백" in r.stderr


# ---------------- Web ----------------

def test_web_index_health_and_security_headers(server) -> None:
    port, _ = server
    status, headers, body = http(port, "/")
    assert status == 200
    html = body.decode("utf-8")
    assert "유출장부 (LeakLedger)" in html
    assert "https://cdn" not in html and "fonts.googleapis" not in html and "innerHTML" not in html
    for marker in ["stat-total", "stat-bar", "tab-ledger", "tab-guides", "tab-smallbiz", "tab-export"]:
        assert marker in html
    assert "__CHECKLIST__" not in html and "/api/records" in html
    csp = headers.get("Content-Security-Policy", "")
    assert csp.startswith("default-src 'self' 'unsafe-inline'")
    assert headers.get("X-Content-Type-Options") == "nosniff"
    assert headers.get("X-Frame-Options") == "DENY"

    status, headers, body = http(port, "/health")
    assert status == 200
    assert json.loads(body)["binding"] == "loopback-only"
    assert headers.get("X-Frame-Options") == "DENY"

    # DNS rebinding 방어: 루프백이 아닌 Host 헤더 거부
    assert http(port, "/", host="evil.example")[0] == 403


def test_web_records_create_masks_toggle_and_stored_text_not_executed(server) -> None:
    port, data = server
    status, _, body = http(port, "/api/records", {
        "organization": "<img src=x onerror=alert(1)>쇼핑몰",
        "leaked_items": ["전화번호"],
        "memo": "연락처 010-1234-5678",
    })
    assert status == 201
    rec = json.loads(body)
    assert rec["memo"] == "연락처 010-****-5678"

    status, _, body = http(port, "/api/records")
    assert status == 200
    listing = json.loads(body)
    assert len(listing["records"]) == 1
    # JSON 응답 본문에는 '<img' 원문이 그대로 들어 있어도 화면은 textContent로만 렌더링한다(아래 index 검사).
    assert listing["records"][0]["organization"].startswith("<img")
    _, _, index = http(port, "/")
    assert b"<img src=x" not in index

    status, _, body = http(port, "/api/records/1/toggle", {"key": "mfa_enable", "done": True})
    assert status == 200 and json.loads(body)["progress"] == "1/5"
    status, _, body = http(port, "/api/records/1/toggle", {"key": "mfa_enable"})
    assert status == 200 and json.loads(body)["progress"] == "0/5"
    status, _, body = http(port, "/api/records/1/toggle", {})
    assert status == 200 and json.loads(body)["status"] == "done"
    assert http(port, "/api/records/1/toggle", {"key": "nope", "done": True})[0] == 400
    assert http(port, "/api/records/99/toggle", {"key": "pw_change", "done": True})[0] == 404
    assert http(port, "/api/records", {"organization": "  "})[0] == 400

    # Python 호환 별칭
    assert http(port, "/api/incidents")[0] == 200
    if os.name == "posix":
        assert stat.S_IMODE(data.stat().st_mode) == 0o600


def test_web_smallbiz_legal_boundary(server) -> None:
    port, _ = server
    status, _, body = http(port, "/api/smallbiz", {
        "customer_records_band": "over_10000", "exposure_scope": "db_or_admin", "has_access_logs": "no",
        "sensitive_fields_present": "yes", "shared_admin_password": "yes", "backup_available": "no",
    })
    assert status == 200
    res = json.loads(body)
    assert "법적 신고 기준과 무관한 참고 구간" in res["affected_range_label"]
    assert "[외부 변호사 최종 확인 필요]" in res["disclaimer"]
    text = body.decode("utf-8")
    for kw in FORBIDDEN:
        assert kw not in text


def test_web_export_json_csv(server) -> None:
    port, _ = server
    http(port, "/api/records", {"organization": "웹내보내기", "leaked_items": ["이메일"]})
    status, headers, body = http(port, "/api/export?format=json")
    assert status == 200 and headers.get("Content-Type", "").startswith("application/json")
    assert json.loads(body)["incidents"][0]["organization"] == "웹내보내기"
    status, headers, body = http(port, "/api/export?format=csv")
    assert status == 200 and headers.get("Content-Type", "").startswith("text/csv")
    assert "웹내보내기" in body.decode("utf-8-sig")
    assert http(port, "/api/export?format=xml")[0] == 400
    assert http(port, "/no-such-path")[0] == 404
