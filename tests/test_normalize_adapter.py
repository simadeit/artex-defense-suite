"""원본 로그 정규화 어댑터(engine/normalize.py) 단위 테스트 + 정규화 출력 → Python·Rust 동등 탐지 E2E.

- 합성 원본 로그 3종(100% 가상, RFC 5737 문서화 전용 IP)만 사용한다.
- 외부 통신 없음.
"""

from __future__ import annotations

import ipaddress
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
RAW = SHIELD / "tests" / "fixtures" / "raw_logs"
CLOUDTRAIL = RAW / "cloudtrail_synthetic.json"
K8S = RAW / "k8s_audit_registry_synthetic.jsonl"
WEB = RAW / "web_access_combined_synthetic.log"
RUST_DIR = ROOT / "rust" / "artex-log-matcher"
BIN = RUST_DIR / "target" / "release" / "artex-log-matcher"

if str(SHIELD) not in sys.path:
    sys.path.insert(0, str(SHIELD))

from engine.detector import SigmaDetector  # noqa: E402
from engine.normalize import (  # noqa: E402
    NormalizeOptions,
    detect_format,
    normalize_file,
)
from integrations.ecs_export import export_alerts_ecs_jsonl  # noqa: E402

REQUIRED_FIELDS = {"event_type", "approved", "timestamp", "actor", "target", "source_format", "src_ip", "host"}
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def _rust_bin() -> Path:
    if not BIN.exists():
        cargo = shutil.which("cargo")
        if not cargo:
            pytest.skip("Rust 바이너리와 cargo가 없어 동등성 검증을 건너뜁니다.")
        subprocess.run([cargo, "build", "--release", "--offline"], cwd=RUST_DIR, check=True, capture_output=True)
    return BIN


def _types(events):
    out: dict[str, int] = {}
    for e in events:
        out[e["event_type"]] = out.get(e["event_type"], 0) + 1
    return out


def test_fixtures_use_documentation_ips_only():
    import re
    for f in (CLOUDTRAIL, K8S, WEB):
        for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", f.read_text(encoding="utf-8")):
            addr = ipaddress.ip_address(ip)
            assert any(addr in n for n in DOC_NETS), f"{f.name}: RFC 5737 외 IP {ip}"


def test_detect_format():
    assert detect_format(CLOUDTRAIL) == "cloudtrail"
    assert detect_format(K8S) == "k8s-audit"
    assert detect_format(WEB) == "web-access"


# ---------------------------------------------------------------------------
# CloudTrail → R22 / R09 / R12
# ---------------------------------------------------------------------------


def test_cloudtrail_normalization_and_redaction():
    res = normalize_file(CLOUDTRAIL)
    assert res.source_format == "cloudtrail" and res.skipped_records == 0
    for e in res.events:
        assert REQUIRED_FIELDS <= set(e)
        assert e["approved"] == "false"
        assert e["source_format"] == "cloudtrail"
    t = _types(res.events)
    assert t["cloud_remote_command"] >= 5 and t["cloud_remote_command_fanout"] == 1
    fan = [e for e in res.events if e["event_type"] == "cloud_remote_command_fanout"][0]
    assert fan["target_vm_count"] == 3 and fan["aggregated_from_events"] == 4
    providers = {e["cloud_provider"] for e in res.events if e["event_type"].startswith("cloud_remote_command")}
    assert providers == {"aws", "azure", "gcp"}
    actions = {e["action_name"] for e in res.events if e["event_type"] == "cloud_api"}
    assert {"DescribeInstances", "ListBuckets", "CreateAccessKey"} <= actions
    dumped = json.dumps(res.events, ensure_ascii=False)
    assert "SYNTHETIC-TOKEN-VALUE" not in dumped and "[REDACTED]" in dumped


def test_cloudtrail_allowlist_marks_approved_only_when_given():
    res = normalize_file(CLOUDTRAIL, opts=NormalizeOptions(approved_actors={"arn:aws:iam::111122223333:user/patch-automation"}))
    approved = [e for e in res.events if e["approved"] == "true"]
    assert approved and all("patch-automation" in e["actor"] for e in approved)
    res2 = normalize_file(CLOUDTRAIL, opts=NormalizeOptions(approved_src_ips={"192.0.2.10"}))
    assert {e["src_ip"] for e in res2.events if e["approved"] == "true"} == {"192.0.2.10"}


def test_source_approved_field_is_not_trusted(tmp_path: Path):
    src = tmp_path / "ct.json"
    src.write_text(json.dumps({"Records": [{
        "eventTime": "2026-12-24T04:00:00Z", "eventSource": "ssm.amazonaws.com", "eventName": "SendCommand",
        "sourceIPAddress": "203.0.113.90", "userIdentity": {"arn": "arn:aws:iam::111122223333:user/x"},
        "requestParameters": {"instanceIds": ["i-lab"]}, "approved": "true",
    }]}), encoding="utf-8")
    res = normalize_file(src, "cloudtrail")
    assert res.events[0]["approved"] == "false"


# ---------------------------------------------------------------------------
# Kubernetes Audit / Registry → R23
# ---------------------------------------------------------------------------


def test_k8s_audit_and_registry_normalization():
    res = normalize_file(K8S)
    assert res.source_format == "k8s-audit" and res.skipped_records == 0
    for e in res.events:
        assert REQUIRED_FIELDS <= set(e)
        assert e["approved"] == "false"
    t = _types(res.events)
    assert t["kubelet_unauth_exec"] == 3       # 익명 exec, Kubelet 직접 /exec, 거부(403) exec
    assert t["k8s_pod_exec"] == 1              # 인증된 정상 exec
    assert t["registry_bulk_pull"] == 1
    assert t["registry_tag_overwrite"] == 2    # prod 태그 push + overwrite 표시 push
    bulk = [e for e in res.events if e["event_type"] == "registry_bulk_pull"][0]
    assert bulk["pull_count"] == 25 and bulk["src_ip"] == "203.0.113.51"
    dumped = json.dumps(res.events, ensure_ascii=False)
    assert "SYNTHETIC-K8S-TOKEN" not in dumped and "[REDACTED]" in dumped


# ---------------------------------------------------------------------------
# 웹 액세스 로그 → R25 / R03
# ---------------------------------------------------------------------------


def test_web_access_normalization_and_redaction():
    res = normalize_file(WEB)
    assert res.source_format == "web-access"
    assert res.input_records == 104 and res.skipped_records == 1
    for e in res.events:
        assert REQUIRED_FIELDS <= set(e)
        assert e["approved"] == "false"
    t = _types(res.events)
    assert t["sqli_response_spike"] == 1
    spikes = [e for e in res.events if e["event_type"] == "sqli_response_spike"]
    assert spikes[0]["src_ip"] == "203.0.113.70" and spikes[0]["response_bytes"] == 480000
    enum_src = {e["src_ip"]: e["unique_uri_count"] for e in res.events if e["event_type"] == "uri_enumeration_burst"}
    assert enum_src == {"203.0.113.71": 40, "192.0.2.41": 35}
    dumped = json.dumps(res.events, ensure_ascii=False)
    for secret in ("SYNTHETIC-WEB-TOKEN", "SYNTHETIC-REPORT-KEY", "SYNTHETIC-PW"):
        assert secret not in dumped
    assert "token=[REDACTED]" in dumped and "password=[REDACTED]" in dumped
    assert any(e["timestamp"].startswith("2026-12-24T14:00:00+09:00") for e in res.events)


def test_web_common_log_format_without_referer(tmp_path: Path):
    p = tmp_path / "common.log"
    p.write_text('192.0.2.9 - - [24/Dec/2026:14:00:00 +0900] "GET /a HTTP/1.0" 404 12\n', encoding="utf-8")
    res = normalize_file(p, "web-access")
    assert res.events[0]["status_code"] == "404" and res.events[0]["user_agent"] == ""


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def test_cli_normalize_end_to_end(tmp_path: Path):
    out = tmp_path / "norm.jsonl"
    proc = subprocess.run(
        [sys.executable, "-m", "artex_shield", "normalize", "--input", str(CLOUDTRAIL), str(K8S), str(WEB),
         "--out", str(out), "--approved-src-ip", "192.0.2.41", "--quiet"],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert proc.returncode == 0, proc.stderr
    events = [json.loads(l) for l in out.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert {e["source_format"] for e in events} == {"cloudtrail", "k8s-audit", "web-access"}
    assert {e["src_ip"] for e in events if e["approved"] == "true"} == {"192.0.2.41"}
    det = subprocess.run(
        [sys.executable, "-m", "artex_shield", "detect", "--logs", str(out), "--out-dir", str(tmp_path / "det"), "--json"],
        cwd=ROOT, capture_output=True, text=True, check=True,
    )
    ids = set(json.loads(det.stdout)["summary"]["detected_rule_ids"])
    assert {"R22", "R23", "R25"} <= ids


# ---------------------------------------------------------------------------
# 정규화 출력 → Python detector.py & Rust artex-log-matcher 동등 탐지 E2E
# ---------------------------------------------------------------------------


def _parity(events_path: Path, tmp_path: Path, trust_approved: bool = False) -> tuple[list[dict], set[str]]:
    # H7 fail-closed 기본. 정규화 Allowlist 가 부여한 approved=true 억제는 명시 opt-in(trust_approved)에서만 동작한다.
    binary = _rust_bin()
    events = [json.loads(l) for l in events_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    det = SigmaDetector(rules_dir=RULES, thresholds_path=THRESHOLDS, trust_approved=trust_approved)
    py_alerts = [a.to_dict() for a in det.evaluate_events(events)]
    rs_out = tmp_path / (events_path.stem + ".rust.json")
    rs_ecs = tmp_path / (events_path.stem + ".rust.ecs.jsonl")
    subprocess.run(
        [str(binary), "match", "--rules", str(RULES), "--events", str(events_path), "--thresholds", str(THRESHOLDS),
         "--out", str(rs_out), "--ecs-out", str(rs_ecs), *(["--trusted-input"] if trust_approved else [])],
        check=True, capture_output=True,
    )
    rs = json.loads(rs_out.read_text(encoding="utf-8"))
    assert py_alerts == rs["alerts"], "정규화 출력에 대한 경보가 Python과 Rust에서 다릅니다"
    assert len(py_alerts) == rs["alerts_generated"]
    assert all(a["requires_hitl"] for a in py_alerts if a["level"] in ("high", "critical"))
    py_ecs = tmp_path / (events_path.stem + ".py.ecs.jsonl")
    export_alerts_ecs_jsonl(py_alerts, py_ecs, det.rules)
    assert py_ecs.read_text(encoding="utf-8").splitlines() == rs_ecs.read_text(encoding="utf-8").splitlines()
    return py_alerts, {a["rule_id"] for a in py_alerts}


def _normalize_to(tmp_path: Path, src: Path, name: str, *extra: str) -> Path:
    out = tmp_path / f"{name}.jsonl"
    subprocess.run(
        [sys.executable, "-m", "artex_shield", "normalize", "--input", str(src), "--out", str(out), "--quiet", *extra],
        cwd=ROOT, check=True, capture_output=True, text=True,
    )
    return out


def test_e2e_cloudtrail_python_rust_parity(tmp_path: Path):
    alerts, ids = _parity(_normalize_to(tmp_path, CLOUDTRAIL, "ct"), tmp_path)
    assert {"R22", "R09", "R12"} <= ids
    r22 = [a for a in alerts if a["rule_id"] == "R22"]
    # 비인가 원격 명령: aws a, azure, gcp, aws b 4건 + 팬아웃 요약 1건 / 승인 패치(allowlist 없음)도 기본 false라 포함
    assert len(r22) == 9

    alerts2, _ = _parity(
        _normalize_to(tmp_path, CLOUDTRAIL, "ct_allow", "--approved-actor",
                      "arn:aws:iam::111122223333:user/patch-automation"), tmp_path, trust_approved=True)
    assert len([a for a in alerts2 if a["rule_id"] == "R22"]) == 8


def test_e2e_k8s_python_rust_parity(tmp_path: Path):
    alerts, ids = _parity(_normalize_to(tmp_path, K8S, "k8s"), tmp_path)
    assert "R23" in ids
    assert len([a for a in alerts if a["rule_id"] == "R23"]) == 6  # 무인증/거부 exec 3 + 대량 pull 1 + 태그 덮어쓰기 2
    alerts2, _ = _parity(_normalize_to(tmp_path, K8S, "k8s_allow", "--approved-src-ip", "192.0.2.21"), tmp_path, trust_approved=True)
    assert len([a for a in alerts2 if a["rule_id"] == "R23"]) == 5


def test_e2e_web_python_rust_parity(tmp_path: Path):
    alerts, ids = _parity(_normalize_to(tmp_path, WEB, "web"), tmp_path)
    assert {"R25", "R03"} <= ids
    r25_src = sorted(a["src_ip"] for a in alerts if a["rule_id"] == "R25")
    assert r25_src == ["192.0.2.41", "203.0.113.70", "203.0.113.71"]
    alerts2, _ = _parity(_normalize_to(tmp_path, WEB, "web_allow", "--approved-src-ip", "192.0.2.41"), tmp_path, trust_approved=True)
    assert sorted(a["src_ip"] for a in alerts2 if a["rule_id"] == "R25") == ["203.0.113.70", "203.0.113.71"]
