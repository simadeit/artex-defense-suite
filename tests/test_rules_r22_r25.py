"""R22~R25(24종 룰 확장) 합성 이벤트 탐지 및 Python `detector.py` ↔ Rust `artex-log-matcher` 동등성 검증.

- R22: 클라우드 관리 플레인 원격 명령 실행 악용
- R23: 컨테이너·쿠버네티스 제어면 및 레지스트리 비정상 접근
- R24: AD 권한 상승·보안 통제 회피
- R25: 자동화 SQLi 응답 크기 급증 및 고속 URI 열거

모든 이벤트는 100% 합성(문서용 예약 IP 대역 192.0.2.0/24·198.51.100.0/24·203.0.113.0/24, example.invalid)이며 외부 통신은 없다.
Rust 바이너리가 없으면 `cargo build --release --offline`로 빌드하고, cargo가 없으면 동등성 검증만 skip한다.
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
FIXTURE = SHIELD / "tests" / "fixtures" / "r22_r25_synthetic_events.jsonl"

if str(SHIELD) not in sys.path:
    sys.path.insert(0, str(SHIELD))

from engine.detector import SigmaDetector, load_sigma_rules  # noqa: E402
from integrations.ecs_export import export_alerts_ecs_jsonl  # noqa: E402

NEW_RULES = ("R22", "R23", "R24", "R25")
NEW_RULE_FILES = {
    "R22": "R22_cloud_remote_command_abuse.yml",
    "R23": "R23_kubelet_registry_anomaly.yml",
    "R24": "R24_ad_privilege_escalation_defense_evasion.yml",
    "R25": "R25_sqli_response_spike_uri_enumeration.yml",
}


def _load_fixture() -> list[dict]:
    return [json.loads(line) for line in FIXTURE.read_text(encoding="utf-8").splitlines() if line.strip()]


def _detector() -> SigmaDetector:
    # fixture 의 negative 라벨 중 approved=true 케이스는 "승인 작업 억제" 의미이므로 명시 opt-in(신뢰) 탐지기로 평가한다.
    # 기본(fail-closed)에서는 approved=true 여도 탐지되어야 하며 test_v031_hardening.py 에서 검증한다.
    return SigmaDetector(rules_dir=RULES, thresholds_path=THRESHOLDS, trust_approved=True)


def _rust_bin() -> Path:
    if not BIN.exists():
        cargo = shutil.which("cargo")
        if not cargo:
            pytest.skip("Rust 바이너리와 cargo가 없어 동등성 검증을 건너뜁니다.")
        subprocess.run([cargo, "build", "--release", "--offline"], cwd=RUST_DIR, check=True, capture_output=True)
    return BIN


def test_new_rule_files_follow_existing_schema() -> None:
    rules = {r["id"]: r for r in load_sigma_rules(RULES)}
    assert len(rules) == 24
    base_keys = set(rules["R20"].keys()) - {"_source_file"}
    for rid, fname in NEW_RULE_FILES.items():
        assert (RULES / fname).exists(), fname
        rule = rules[rid]
        assert set(rule.keys()) - {"_source_file"} <= base_keys, f"{rid}에 기존 룰에 없는 필드가 있습니다"
        assert rule["status"] == "experimental"
        assert rule["requires_hitl"] is True
        assert rule["detection"]["condition"] == "selection"
        assert isinstance(rule["detection"]["selection"], dict)
    assert not list(RULES.glob("R16*.yml"))


def test_fixture_is_labeled_positive_and_negative_per_rule() -> None:
    events = _load_fixture()
    for rid in NEW_RULES:
        labels = [e["expect"] for e in events if e.get("rule") == rid]
        assert "positive" in labels, f"{rid} 양성 이벤트 없음"
        assert "negative" in labels, f"{rid} 음성 이벤트 없음"


@pytest.mark.parametrize("rule_id", NEW_RULES)
def test_python_detects_positive_and_ignores_negative(rule_id: str) -> None:
    events = [e for e in _load_fixture() if e.get("rule") == rule_id]
    det = _detector()
    for ev in events:
        fired = [a for a in det.evaluate_events([ev]) if a.rule_id == rule_id]
        if ev["expect"] == "positive":
            assert len(fired) == 1, f"{rule_id} 미탐: {ev.get('case')}"
            assert fired[0].requires_hitl is True
            assert fired[0].level == "high"
        else:
            assert fired == [], f"{rule_id} 오탐: {ev.get('case')}"
        others = {a.rule_id for a in det.evaluate_events([ev])} - {rule_id}
        assert not others, f"{ev.get('case')} 이벤트가 다른 룰을 발화: {sorted(others)}"


def test_python_all_new_rules_fire_on_fixture() -> None:
    det = _detector()
    alerts = det.evaluate_events(_load_fixture())
    ids = {a.rule_id for a in alerts}
    assert set(NEW_RULES) <= ids
    expected_positive = sum(1 for e in _load_fixture() if e["expect"] == "positive")
    assert sum(1 for a in alerts if a.rule_id in NEW_RULES) == expected_positive


def test_parity_python_rust_on_r22_r25_fixture(tmp_path: Path) -> None:
    binary = _rust_bin()
    events = _load_fixture()
    det = _detector()
    py_alerts = [a.to_dict() for a in det.evaluate_events(events)]

    out = tmp_path / "rust.json"
    ecs = tmp_path / "rust.ecs.jsonl"
    subprocess.run(
        [str(binary), "match", "--rules", str(RULES), "--events", str(FIXTURE), "--thresholds", str(THRESHOLDS), "--trusted-input",
         "--out", str(out), "--ecs-out", str(ecs)],
        check=True, capture_output=True,
    )
    rs = json.loads(out.read_text(encoding="utf-8"))
    assert rs["rules_loaded"] == 24
    assert set(NEW_RULES) <= set(rs["detected_rule_ids"])
    assert py_alerts == rs["alerts"], "R22~R25 경보가 Python과 Rust에서 다릅니다"
    assert [a["requires_hitl"] for a in py_alerts] == [a["requires_hitl"] for a in rs["alerts"]]

    py_ecs = tmp_path / "py.ecs.jsonl"
    export_alerts_ecs_jsonl(py_alerts, py_ecs, det.rules)
    assert py_ecs.read_text(encoding="utf-8").splitlines() == ecs.read_text(encoding="utf-8").splitlines()


def test_parity_python_rust_mixed_existing_and_new(tmp_path: Path) -> None:
    """기존 E2E 합성 이벤트와 R22~R25 합성 이벤트를 섞어도 순서·필드까지 동등한지 확인."""
    binary = _rust_bin()
    sys.path.insert(0, str(ROOT / "tests"))
    from test_rust_matcher import _e2e_events, _extended_events  # noqa: E402

    events = _e2e_events() + _load_fixture() + _extended_events()
    src = tmp_path / "mixed.jsonl"
    src.write_text("".join(json.dumps(e, ensure_ascii=False) + "\n" for e in events), encoding="utf-8")
    det = _detector()
    py_alerts = [a.to_dict() for a in det.evaluate_events(events)]
    out = tmp_path / "rust.json"
    subprocess.run(
        [str(binary), "match", "--rules", str(RULES), "--events", str(src), "--thresholds", str(THRESHOLDS), "--trusted-input", "--out", str(out)],
        check=True, capture_output=True,
    )
    rs = json.loads(out.read_text(encoding="utf-8"))
    assert py_alerts == rs["alerts"]
    assert set(NEW_RULES) <= {a["rule_id"] for a in py_alerts}
