"""Gate 1 엔진 검증·보강 회귀 테스트 (H1~H3, H5~H9 + Python↔Rust 동등성)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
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
from engine.damage_estimator import EVIDENCE_CONFIRMED_TECHNICAL, estimate_damage  # noqa: E402
from engine.detector import SigmaDetector  # noqa: E402
from engine.normalize import normalize_web_access  # noqa: E402


def _rust_bin() -> Path:
    if not BIN.exists():
        cargo = shutil.which("cargo")
        if not cargo:
            pytest.skip("Rust 바이너리와 cargo가 없어 동등성 검증을 건너뜁니다.")
        subprocess.run([cargo, "build", "--release", "--offline"], cwd=RUST_DIR, check=True, capture_output=True)
    return BIN


def _run_rust(events: list[dict], tmp_path: Path, extra_args: list[str] | None = None) -> dict:
    binary = _rust_bin()
    src = tmp_path / "events.jsonl"
    src.write_text("".join(json.dumps(e, ensure_ascii=False) + "\n" for e in events), encoding="utf-8")
    cmd = [str(binary), "match", "--rules", str(RULES), "--events", str(src), "--thresholds", str(THRESHOLDS)]
    if extra_args:
        cmd.extend(extra_args)
    proc = subprocess.run(cmd, check=True, capture_output=True, text=True)
    return json.loads(proc.stdout)


def test_h1_sliding_window_prevents_7d_fp_and_catches_burst(tmp_path: Path) -> None:
    det = SigmaDetector(RULES, THRESHOLDS)
    start = datetime(2026, 12, 17, 0, 0, 0, tzinfo=timezone.utc)
    # 7일에 걸쳐 하루 1건씩 404 (정상 트래픽) -> 오탐 0건
    spread_7d = [
        {"timestamp": (start + timedelta(days=d)).isoformat().replace("+00:00", "Z"),
         "event_type": "web_access", "host": "web-01", "src_ip": "198.51.100.50", "status_code": "404"}
        for d in range(7)
    ]
    assert [a for a in det.evaluate_events(spread_7d) if a.rule_id == "R03"] == []
    rs_7d = _run_rust(spread_7d, tmp_path)
    assert rs_7d["alerts_generated"] == 0

    # 10분 내 6건 집중 404 (공격 버스트) -> R03 정상 탐지 (Python↔Rust 동등)
    burst = [
        {"timestamp": (start + timedelta(minutes=i)).isoformat().replace("+00:00", "Z"),
         "event_type": "web_access", "host": "web-01", "src_ip": "198.51.100.50", "status_code": "404"}
        for i in range(6)
    ]
    py_alerts = [a.to_dict() for a in det.evaluate_events(burst)]
    rs_burst = _run_rust(burst, tmp_path)
    assert [a["rule_id"] for a in py_alerts] == ["R03"]
    assert py_alerts == rs_burst["alerts"]


def test_h2_r09_prefix_case_insensitive_and_azure_segment(tmp_path: Path) -> None:
    det = SigmaDetector(RULES, THRESHOLDS)
    events = [
        {"timestamp": f"2026-12-24T00:00:0{i}Z", "event_type": "cloud_api", "host": "cloud-01", "src_ip": "198.51.100.51",
         "action": "listBuckets" if i < 3 else "Microsoft.Compute/virtualMachines/list"}
        for i in range(5)
    ]
    py_alerts = [a.to_dict() for a in det.evaluate_events(events)]
    rs = _run_rust(events, tmp_path)
    assert [a["rule_id"] for a in py_alerts] == ["R09"]
    assert py_alerts == rs["alerts"]


def test_h3_command_normalization_catches_quotes_and_tabs(tmp_path: Path) -> None:
    det = SigmaDetector(RULES, THRESHOLDS)
    events = [
        {"timestamp": "2026-12-24T00:00:01Z", "event_type": "process_creation", "host": "h1", "src_ip": "10.0.0.2", "command": "m'i'nidump -ma 420"},
        {"timestamp": "2026-12-24T00:00:02Z", "event_type": "process_creation", "host": "h1", "src_ip": "10.0.0.2", "command": 't"a"r\t-czf /tmp/out.tgz /etc/passwd', "target_path": "/tmp/out.tgz"},
        {"timestamp": "2026-12-24T00:00:03Z", "event_type": "process_creation", "host": "h1", "src_ip": "10.0.0.2", "command": 'w"h"oami'},
        {"timestamp": "2026-12-24T00:00:04Z", "event_type": "process_creation", "host": "h1", "src_ip": "10.0.0.2", "command": "u'n'ame -a"},
        {"timestamp": "2026-12-24T00:00:05Z", "event_type": "process_creation", "host": "h1", "src_ip": "10.0.0.2", "command": "'i''d' -u"},
    ]
    py_alerts = [a.to_dict() for a in det.evaluate_events(events)]
    rs = _run_rust(events, tmp_path)
    assert {"R04", "R07", "R10"} <= {a["rule_id"] for a in py_alerts}
    assert py_alerts == rs["alerts"]


def test_h5_deception_path_normalization(tmp_path: Path) -> None:
    cfg = tmp_path / "deception.yaml"
    cfg.write_text('decoy_paths:\n  - "/.env"\n  - "/admin/backup.sql"\n', encoding="utf-8")
    sensor = Layer1DeceptionSensor(cfg, tmp_path / "dec.jsonl")
    for variant in ("//.env", "/./.env", "/.env/", "/.ENV", "/%2eenv", "/%252eenv", "/admin//backup.sql/"):
        rec = sensor.handle_request(src_ip="198.51.100.88", method="GET", path=variant)
        assert rec["event_type"] == "deception_hit", f"미끼 경로 변형 미탐: {variant}"


def test_h6_triple_url_encoded_sqli_and_skipped_warning() -> None:
    baseline = '198.51.100.1 - - [24/Dec/2026:00:00:01 +0000] "GET /items HTTP/1.1" 200 1000 "-" "Mozilla/5.0"\n'
    sqli_3x = '198.51.100.2 - - [24/Dec/2026:00:00:02 +0000] "GET /items?id=1%252520UNION%252520SELECT%2525201 HTTP/1.1" 200 90000 "-" "Mozilla/5.0"\n'
    malformed = 'MALFORMED_CUSTOM_NGINX_LINE_WITHOUT_QUOTES 200 500\n'
    res = normalize_web_access(baseline + sqli_3x + malformed)
    spikes = [e for e in res.events if e.get("event_type") == "sqli_response_spike"]
    assert len(spikes) == 1
    summary = res.summary()
    assert summary["skipped_records"] == 1
    assert summary["skipped_rate_pct"] > 0
    assert len(summary["parse_warnings"]) == 1


def test_h7_untrusted_approved_override_parity(tmp_path: Path) -> None:
    events = [
        {"timestamp": "2026-12-24T00:00:01Z", "event_type": "cloud_remote_command", "host": "h1", "src_ip": "198.51.100.9", "approved": "true"},
    ]
    det_untrusted = SigmaDetector(RULES, THRESHOLDS, trust_approved=False)
    py_alerts = [a.to_dict() for a in det_untrusted.evaluate_events(events)]
    rs = _run_rust(events, tmp_path, extra_args=["--untrusted-input"])
    assert [a["rule_id"] for a in py_alerts] == ["R22"]
    assert py_alerts == rs["alerts"]


def test_h8_damage_estimator_timezone_benign_and_log_gap() -> None:
    # 1) 혼합 타임존 비교: +09:00 00:30 (= 전날 15:30Z)이 00:00Z보다 빠름
    events = [
        {"timestamp": "2026-12-24T00:30:00+09:00", "event_type": "secret_file_read", "host": "app-1", "account": "svc"},
        {"timestamp": "2026-12-24T00:00:00Z", "event_type": "db_audit", "host": "db-1", "account": "svc", "table": "users", "rows_returned": 500},
        {"timestamp": "2026-12-24T00:01:00Z", "event_type": "db_audit", "host": "db-1", "account": "mon", "table": "health", "rows_returned": 1000, "is_benign": True},
        {"timestamp": "2026-12-24T00:02:00Z", "event_type": "network_transfer", "host": "app-1", "account": "svc"},
    ]
    rep = estimate_damage(events)
    assert rep.earliest_compromise_at == "2026-12-24T00:30:00+09:00"
    assert rep.confirmed_rows_exposed == 500
    assert rep.evidence_level == EVIDENCE_CONFIRMED_TECHNICAL

    # 2) 로그 연속성 누락 시 '추정'으로 자동 하향
    events_with_gap = events + [{"timestamp": "2026-12-24T00:03:00Z", "event_type": "log_gap", "host": "db-1"}]
    rep_gap = estimate_damage(events_with_gap)
    assert rep_gap.evidence_level == "추정"
    assert len(rep_gap.log_continuity_warnings) >= 1


def test_h9_malformed_jsonl_graceful_skip_and_strict(tmp_path: Path) -> None:
    p = tmp_path / "mixed.jsonl"
    p.write_text(
        '{"timestamp":"2026-12-24T00:00:01Z","event_type":"web_access","status_code":"200"}\n'
        '{broken_json\n'
        '[1, 2, 3]\n'
        '{"timestamp":"2026-12-24T00:00:02Z","event_type":"deception_hit","src_ip":"198.51.100.7","path":"/.env"}\n',
        encoding="utf-8",
    )
    det = SigmaDetector(RULES, THRESHOLDS)
    alerts = det.evaluate_jsonl_file(p)
    assert det.last_parse_errors == 2
    assert [a.rule_id for a in alerts] == ["R16"]

    with pytest.raises(json.JSONDecodeError):
        det.evaluate_jsonl_file(p, strict=True)
