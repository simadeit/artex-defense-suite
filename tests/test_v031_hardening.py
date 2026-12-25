"""v0.3.1 결함 수정 Tier 1 회귀 (H7 fail-closed · R19 경로 · AntiFox G-01/G-02/web.config · DFIR bundle_id/면책).

모든 이벤트는 합성(RFC 5737 문서용 대역)이며 외부 통신은 없다.
법률·손해사정 자문 아님 / 공식 포렌식 증거 아님.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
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

from engine.detector import SigmaDetector  # noqa: E402
from engine.parsers import _classify_host_event  # noqa: E402


def _rust_bin() -> Path:
    if not BIN.exists():
        cargo = shutil.which("cargo")
        if not cargo:
            pytest.skip("Rust 바이너리와 cargo가 없어 동등성 검증을 건너뜁니다.")
        subprocess.run([cargo, "build", "--release", "--offline"], cwd=RUST_DIR, check=True, capture_output=True)
    return BIN


def _py(events, trust: bool | None = None):
    kw = {} if trust is None else {"trust_approved": trust}
    det = SigmaDetector(rules_dir=RULES, thresholds_path=THRESHOLDS, **kw)
    return [a.to_dict() for a in det.evaluate_events(events)]


def _rs(events, tmp_path: Path, extra: list[str] | None = None, name: str = "ev"):
    binary = _rust_bin()
    src = tmp_path / f"{name}.jsonl"
    src.write_text("".join(json.dumps(e, ensure_ascii=False) + "\n" for e in events), encoding="utf-8")
    out = tmp_path / f"{name}.rust.json"
    subprocess.run([str(binary), "match", "--rules", str(RULES), "--events", str(src), "--thresholds", str(THRESHOLDS),
                    "--out", str(out), *(extra or [])], check=True, capture_output=True)
    return json.loads(out.read_text(encoding="utf-8"))["alerts"]


def _ids(alerts):
    return sorted({a["rule_id"] for a in alerts})


R22_SPOOF = [{"timestamp": "2026-12-24T00:00:01Z", "event_type": "cloud_remote_command", "host": "h1",
              "src_ip": "198.51.100.9", "approved": "true"}]


# ───────── 결함 ① H7 ─────────

def test_h7_detector_default_is_fail_closed():
    assert "R22" in _ids(_py(R22_SPOOF))


def test_h7_explicit_opt_in_trusts_approved():
    assert "R22" not in _ids(_py(R22_SPOOF, trust=True))
    assert "R22" in _ids(_py(R22_SPOOF, trust=False))


def test_h7_cli_detect_default_fail_closed_and_opt_in(tmp_path: Path):
    src = tmp_path / "spoof.jsonl"
    src.write_text(json.dumps(R22_SPOOF[0]) + "\n", encoding="utf-8")
    base = [sys.executable, "-m", "artex_shield", "detect", "--logs", str(src), "--json"]
    p = subprocess.run(base + ["--out-dir", str(tmp_path / "d1")], cwd=ROOT, capture_output=True, text=True, check=True)
    assert "R22" in json.loads(p.stdout)["summary"]["detected_rule_ids"]
    p2 = subprocess.run(base + ["--out-dir", str(tmp_path / "d2"), "--trust-approved"], cwd=ROOT, capture_output=True, text=True, check=True)
    assert "R22" not in json.loads(p2.stdout)["summary"]["detected_rule_ids"]


def test_h7_rust_match_default_fail_closed_and_opt_in(tmp_path: Path):
    assert "R22" in _ids(_rs(R22_SPOOF, tmp_path, name="a"))
    assert "R22" not in _ids(_rs(R22_SPOOF, tmp_path, ["--trusted-input"], name="b"))
    assert "R22" in _ids(_rs(R22_SPOOF, tmp_path, ["--untrusted-input"], name="c"))
    # 두 플래그가 함께 오면 fail-closed 우선
    assert "R22" in _ids(_rs(R22_SPOOF, tmp_path, ["--trusted-input", "--untrusted-input"], name="d"))


def test_h7_parity_default(tmp_path: Path):
    assert _py(R22_SPOOF) == _rs(R22_SPOOF, tmp_path)


# ───────── 결함 ② R19 + AntiFox ─────────

def _fw(path: str, i: int = 0):
    return {"timestamp": f"2026-12-24T01:00:{i:02d}Z", "event_type": "file_write", "host": "web-01",
            "src_ip": "203.0.113.7", "target_path": path}


R19_POSITIVE = [
    "/var/spool/cron/crontabs/root",
    "/srv/www/a.php",
    "C:\\inetpub\\wwwroot\\uploads\\shell.aspx",
    "c:/inetpub/wwwroot/shell.aspx",
    "D:\\sites\\portal\\upload.aspx",
    "/var/www/html/x.php",
]
R19_NEGATIVE = ["/home/user/notes.txt", "/tmp/build/output.log"]


@pytest.mark.parametrize("path", R19_POSITIVE)
def test_r19_paths_detected_python_rust_parity(path: str, tmp_path: Path):
    evs = [_fw(path)]
    py = _py(evs)
    assert "R19" in _ids(py), path
    assert py == _rs(evs, tmp_path)


@pytest.mark.parametrize("path", R19_NEGATIVE)
def test_r19_unrelated_writes_not_detected(path: str, tmp_path: Path):
    evs = [_fw(path)]
    py = _py(evs)
    assert "R19" not in _ids(py)
    assert py == _rs(evs, tmp_path)


def _pc(parent: str, image: str):
    return {"timestamp": "2026-12-24T02:00:00Z", "event_type": "process_creation", "host": "iis-01",
            "src_ip": "203.0.113.8", "parent_image": parent, "image": image}


R17_POSITIVE = [
    ("w3wp.exe", "cmd.exe"),
    ("C:\\Windows\\System32\\inetsrv\\w3wp.exe", "C:\\Windows\\System32\\cmd.exe"),
    ("w3wp.exe", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"),
    ("W3WP.EXE", "C:\\Windows\\System32\\where.exe"),
    ("nginx", "/bin/sh"),
]
R17_NEGATIVE = [("w3wp.exe", "C:\\Windows\\System32\\svchost.exe"), ("explorer.exe", "cmd.exe")]


@pytest.mark.parametrize("parent,image", R17_POSITIVE)
def test_r17_iis_child_shell_parity(parent: str, image: str, tmp_path: Path):
    evs = [_pc(parent, image)]
    py = _py(evs)
    assert "R17" in _ids(py), (parent, image)
    assert py == _rs(evs, tmp_path)


@pytest.mark.parametrize("parent,image", R17_NEGATIVE)
def test_r17_non_shell_or_non_web_parent_not_detected(parent: str, image: str, tmp_path: Path):
    evs = [_pc(parent, image)]
    py = _py(evs)
    assert "R17" not in _ids(py)
    assert py == _rs(evs, tmp_path)


def _r18_chain(secret_path: str):
    evs = [{"timestamp": "2026-12-24T03:00:00Z", "event_type": "file_read", "host": "iis-01", "src_ip": "203.0.113.9",
            "target_path": secret_path}]
    for i in range(4):
        evs.append({"timestamp": f"2026-12-24T03:0{i + 1}:00Z", "event_type": "db_audit", "host": "iis-01",
                    "src_ip": "203.0.113.9", "rows_returned": 400})
    return evs


@pytest.mark.parametrize("path", ["C:\\inetpub\\wwwroot\\web.config", "/var/www/app/Web.Config"])
def test_r18_web_config_secret_access_chain_parity(path: str, tmp_path: Path):
    evs = _r18_chain(path)
    py = _py(evs)
    assert "R18" in _ids(py), path
    assert py == _rs(evs, tmp_path)


def test_r18_plain_file_read_not_promoted(tmp_path: Path):
    evs = _r18_chain("C:\\inetpub\\wwwroot\\index.html")
    py = _py(evs)
    assert "R18" not in _ids(py)
    assert py == _rs(evs, tmp_path)


def test_adapter_classifies_iis_aspx_write_and_web_config_read():
    base = dict(timestamp="2026-12-24T04:00:00Z", host="iis-01", src_ip="local", actor="svc", source_format="falco")
    w = _classify_host_event(cmdline="", exe_path="", proc_name="w3wp.exe", parent_name="",
                             target_path="C:\\inetpub\\wwwroot\\up\\shell.aspx", is_write=True, cwd="",
                             rule_hint="write", **base)
    assert w["event_type"] == "file_write"
    r = _classify_host_event(cmdline="", exe_path="", proc_name="", parent_name="",
                             target_path="C:\\inetpub\\wwwroot\\web.config", is_write=False, cwd="",
                             rule_hint="read", **base)
    assert r["event_type"] == "secret_file_read"


# ───────── 결함 ③ DFIR bundle_id · 면책 ─────────

STD = "법률·손해사정 자문 아님 / 공식 포렌식 증거 아님"


def test_stream_bundle_id_and_disclaimer_unified(tmp_path: Path):
    binary = _rust_bin()
    snap = tmp_path / "snap"
    ll = tmp_path / "ll"
    lines = [
        {"timestamp": "2026-12-24T23:55:00Z", "event_type": "deception_hit", "host": "web-01", "src_ip": "203.0.113.9", "path": "/.env"},
    ]
    src = tmp_path / "in.jsonl"
    src.write_text("".join(json.dumps(x) + "\n" for x in lines), encoding="utf-8")
    subprocess.run([str(binary), "stream", "--rules", str(RULES), "--stdin", "--snapshot-dir", str(snap),
                    "--leakledger-dir", str(ll)], stdin=src.open("rb"), capture_output=True, check=True)
    bundles = sorted(p for p in snap.iterdir() if p.is_dir())
    drafts = sorted(ll.glob("leakledger_draft_*.json"))
    assert bundles and drafts
    custody = json.loads((bundles[0] / "chain_of_custody.json").read_text(encoding="utf-8"))
    draft = json.loads(drafts[0].read_text(encoding="utf-8"))
    assert custody["bundle_id"] == bundles[0].name
    assert draft["evidence_ref"]["bundle_id"] == custody["bundle_id"]
    for text in (custody["legal_notice"], draft["disclaimer"]):
        assert STD in text
        assert "[외부 변호사 최종 확인 필요]" in text
    verifier = ROOT / "tools" / "verify_forensic_chain.py"
    p = subprocess.run([sys.executable, str(verifier), "--bundles-dir", str(snap)], capture_output=True, text=True)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "DISCLAIMER_NATIVE_V030" not in p.stdout
