"""verify_forensic_chain.py 테스트. 법률·손해사정 자문 아님 / 공식 포렌식 증거 아님"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "verify_forensic_chain.py"
FIX = ROOT / "tests" / "fixtures" / "dfir"
BUNDLES = FIX / "stream_bundles"
CONFIRMED = "기술 로그상 확정(법적 확정 아님)"


def run(*args: str) -> tuple[int, dict]:
    p = subprocess.run([sys.executable, str(SCRIPT), *args, "--json"], capture_output=True, text=True)
    return p.returncode, json.loads(p.stdout)


def codes(out: dict) -> set[str]:
    s = set()
    for r in out["reports"]:
        s |= {e["code"] for e in r["errors"]}
        for b in r.get("info", {}).get("bundles", []):
            s |= {e["code"] for e in b["errors"]}
    return s


def bundle_dirs() -> list[Path]:
    return sorted(p for p in BUNDLES.iterdir() if p.is_dir() and (p / "manifest.sha256").is_file())


def copy_bundles(tmp_path: Path) -> Path:
    dst = tmp_path / "snap"
    shutil.copytree(BUNDLES, dst)
    return dst


def reseal(bundle: Path) -> None:
    """테스트용: 내용 변경 후 manifest 파일 해시를 다시 계산해 'manifest 는 맞고 체인은 틀린' 상황을 만든다."""
    lines = (bundle / "manifest.sha256").read_text(encoding="utf-8").splitlines()
    out = []
    for line in lines:
        if line.startswith("#") or not line.strip():
            out.append(line)
            continue
        _, name = line.split("  ", 1)
        out.append(f"{hashlib.sha256((bundle / name).read_bytes()).hexdigest()}  {name}")
    (bundle / "manifest.sha256").write_text("\n".join(out) + "\n", encoding="utf-8")


def first_bundle(root: Path) -> Path:
    for b in sorted(p for p in root.iterdir() if p.is_dir() and (p / "manifest.sha256").is_file()):
        if "# prev_bundle_hash " + "0" * 64 in (b / "manifest.sha256").read_text(encoding="utf-8"):
            return b
    raise AssertionError("genesis bundle not found")


def test_fixture_bundles_exist():
    assert len(bundle_dirs()) >= 2


def test_normal_bundle_pass():
    for b in bundle_dirs():
        rc, out = run("--bundle", str(b))
        assert rc == 0, out
        assert out["result"] == "PASS"
        assert out["reports"][0]["info"]["chain_integrity"] == "verified"


def test_multi_bundle_chain_pass():
    rc, out = run("--bundles-dir", str(BUNDLES))
    assert rc == 0, out
    assert len(out["reports"][0]["info"]["chain_order"]) == len(bundle_dirs())


def test_single_byte_tamper_fails(tmp_path):
    root = copy_bundles(tmp_path)
    b = first_bundle(root)
    raw = b / "raw_window.jsonl"
    data = bytearray(raw.read_bytes())
    data[10] = data[10] ^ 0x01
    raw.write_bytes(bytes(data))
    rc, out = run("--bundle", str(b))
    assert rc == 1
    assert "MANIFEST_MISMATCH" in codes(out)
    assert out["reports"][0]["info"]["chain_integrity"] == "tampered"


def test_single_byte_tamper_with_resealed_manifest_fails(tmp_path):
    root = copy_bundles(tmp_path)
    b = first_bundle(root)
    raw = b / "raw_window.jsonl"
    data = bytearray(raw.read_bytes())
    data[10] = data[10] ^ 0x01
    raw.write_bytes(bytes(data))
    reseal(b)
    rc, out = run("--bundle", str(b))
    assert rc == 1
    assert "PAYLOAD_TAMPERED" in codes(out)


def test_chain_middle_record_deleted_fails(tmp_path):
    root = copy_bundles(tmp_path)
    b = first_bundle(root)
    lines = (b / "chain.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) >= 3
    del lines[1]
    (b / "chain.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    reseal(b)
    rc, out = run("--bundle", str(b))
    assert rc == 1
    c = codes(out)
    assert c & {"CHAIN_SEQ_GAP", "CHAIN_LENGTH_MISMATCH", "CHAIN_BREAK"}, c


def test_chain_record_reversed_fails(tmp_path):
    root = copy_bundles(tmp_path)
    b = first_bundle(root)
    lines = (b / "chain.jsonl").read_text(encoding="utf-8").splitlines()
    lines[1], lines[2] = lines[2], lines[1]
    (b / "chain.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    reseal(b)
    rc, out = run("--bundle", str(b))
    assert rc == 1
    assert "CHAIN_SEQ_REVERSED" in codes(out)


def test_multi_bundle_prev_hash_mismatch_fails(tmp_path):
    root = copy_bundles(tmp_path)
    first = first_bundle(root)
    second = [p for p in root.iterdir() if p.is_dir() and p != first and (p / "manifest.sha256").is_file()][0]
    custody = json.loads((second / "chain_of_custody.json").read_text(encoding="utf-8"))
    custody["prev_bundle_hash"] = "f" * 64
    (second / "chain_of_custody.json").write_text(json.dumps(custody, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    m = (second / "manifest.sha256").read_text(encoding="utf-8")
    m = "\n".join(("# prev_bundle_hash " + "f" * 64) if l.startswith("# prev_bundle_hash ") else l for l in m.splitlines()) + "\n"
    (second / "manifest.sha256").write_text(m, encoding="utf-8")
    reseal(second)
    rc, out = run("--bundles-dir", str(root))
    assert rc == 1
    assert "BUNDLE_CHAIN_BREAK" in codes(out)


def test_missing_bundle_file_fails(tmp_path):
    root = copy_bundles(tmp_path)
    b = first_bundle(root)
    (b / "chain_of_custody.json").unlink()
    rc, out = run("--bundle", str(b))
    assert rc == 1
    assert "FILE_MISSING" in codes(out)


def _graph(name: str) -> dict:
    return json.loads((FIX / name).read_text(encoding="utf-8"))


def _write(tmp_path: Path, doc: dict, name: str = "g.json") -> Path:
    p = tmp_path / name
    p.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    return p


@pytest.mark.parametrize("name", ["dfir-inspector-graph.sample.json", "dfir-inspector-graph.log-gap.sample.json"])
def test_graph_fixtures_pass(name):
    rc, out = run("--graph-json", str(FIX / name))
    assert rc == 0, out


def test_log_gap_fixture_is_downgraded():
    d = _graph("dfir-inspector-graph.log-gap.sample.json")
    assert d["evidence_status"]["evidence_level"] == "추정"
    assert d["evidence_status"]["has_log_gap"] is True
    assert any(e["is_gap_inferred"] for e in d["attack_chain_graph"]["edges"])
    assert any(t["kind"] == "log_gap" and t["gap_reason"] == "queue_drop" for t in d["timeline"])


def test_log_gap_with_confirmed_fails(tmp_path):
    d = _graph("dfir-inspector-graph.log-gap.sample.json")
    d["evidence_status"]["evidence_level"] = CONFIRMED
    rc, out = run("--graph-json", str(_write(tmp_path, d)))
    assert rc == 1
    assert "LOG_GAP_NOT_DOWNGRADED" in codes(out)


def test_log_gap_with_estimated_passes(tmp_path):
    d = _graph("dfir-inspector-graph.log-gap.sample.json")
    d["evidence_status"]["evidence_level"] = "추정"
    rc, out = run("--graph-json", str(_write(tmp_path, d)))
    assert rc == 0, out


def test_missing_timestamp_counts_as_gap(tmp_path):
    d = _graph("dfir-inspector-graph.sample.json")
    d["timeline"][2]["timestamp_utc"] = None
    rc, out = run("--graph-json", str(_write(tmp_path, d)))
    assert rc == 1
    assert codes(out) & {"LOG_GAP_NOT_DOWNGRADED", "HAS_LOG_GAP_FLAG_MISSING"}


@pytest.mark.parametrize("key", ["financial_loss", "estimated_damage_krw", "fine_amount", "penalty_amount",
                                 "reporting_required", "legal_obligation", "statutory_deadline_asserted"])
def test_forbidden_field_fails(tmp_path, key):
    d = _graph("dfir-inspector-graph.sample.json")
    d["damage_scope"]["nested"] = {key: 1}
    rc, out = run("--graph-json", str(_write(tmp_path, d)))
    assert rc == 1
    assert "FORBIDDEN_FIELD" in codes(out)


def test_regulatory_fine_estimate_nonempty_fails(tmp_path):
    d = _graph("dfir-inspector-graph.sample.json")
    d["damage_scope"]["regulatory_fine_estimate"] = "기재됨"
    rc, out = run("--graph-json", str(_write(tmp_path, d)))
    assert rc == 1
    assert "FINE_ESTIMATE_NONEMPTY" in codes(out)


def test_disclaimer_missing_fails(tmp_path):
    d = _graph("dfir-inspector-graph.sample.json")
    d["disclaimer"] = "참고용"
    rc, out = run("--graph-json", str(_write(tmp_path, d)))
    assert rc == 1
    assert "DISCLAIMER_MISSING" in codes(out)


def test_legal_tag_missing_fails(tmp_path):
    d = _graph("dfir-inspector-graph.sample.json")
    d["legal_review_items"][0]["status"] = "검토 필요"
    rc, out = run("--graph-json", str(_write(tmp_path, d)))
    assert rc == 1
    assert "LEGAL_TAG_MISSING" in codes(out)


def test_unmasked_ip_fails(tmp_path):
    d = _graph("dfir-inspector-graph.sample.json")
    d["affected_assets"]["src_ips_masked"] = ["203.0.113.9"]
    rc, out = run("--graph-json", str(_write(tmp_path, d)))
    assert rc == 1
    assert "UNMASKED_IP" in codes(out)


def test_bundle_log_gap_downgrade(tmp_path):
    gap_root = FIX / "stream_bundles_log_gap"
    bundles = sorted(p for p in gap_root.iterdir() if p.is_dir())
    assert bundles
    rc, out = run("--bundles-dir", str(gap_root))
    assert rc == 0, out
    # 초안의 evidence_level 을 '확정' 으로 바꾸면 FAIL
    dst = tmp_path / "gap"
    shutil.copytree(gap_root, dst)
    drafts = list(dst.rglob("leakledger_draft_*.json"))
    assert drafts
    for p in drafts:
        d = json.loads(p.read_text(encoding="utf-8"))
        assert d["damage_estimate"]["evidence_level"] in ("추정", "미확인")
        d["damage_estimate"]["evidence_level"] = CONFIRMED
        p.write_text(json.dumps(d, ensure_ascii=False, indent=2), encoding="utf-8")
    rc, out = run("--bundles-dir", str(dst))
    assert rc == 1
    assert "LOG_GAP_NOT_DOWNGRADED" in codes(out)


def test_exit_code_usage_error():
    p = subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, text=True)
    assert p.returncode != 0
