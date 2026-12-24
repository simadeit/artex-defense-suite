"""ARTEX-Shield 로컬 샌드박스 실전 랩 (Docker 없이 동작하는 원커맨드 통합 데모).

흐름 (모두 127.0.0.1 루프백 내부):
  ① honeypot_layer1 디셉션 HTTP 서버를 별도 프로세스에서 기동(임시 포트)
  ② 합성 공격 트래픽(웹 스캔·미끼 경로 접근·SQLi 의심 요청)을 실제 HTTP 요청으로 전송
  ③ 디셉션 JSONL + 웹 접근 로그 + 합성 서버 로그(웹셸·피어 확산)를 detector.py로 탐지·상관(R16↔R03/R06/R21)
  ④ damage_estimator.py 6단계 피해규모 리포트 생성
  ⑤ collect_triage.sh --test-root 실행 및 SHA-256 검증
  ⑥ ECS/Wazuh 호환 JSONL 내보내기 + 대시보드용 통합 리포트 저장

합성 공격 트래픽은 루프백의 자체 디셉션 서버로만 보내며, 외부 통신·실제 공격·스캔은 하지 않는다.
"""

from __future__ import annotations

import argparse
import http.client
import json
import multiprocessing as mp
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

SHIELD_ROOT = Path(__file__).resolve().parent.parent
if str(SHIELD_ROOT) not in sys.path:
    sys.path.insert(0, str(SHIELD_ROOT))

from deception.honeypot_layer1 import Layer1DeceptionSensor  # noqa: E402
from deception.http_server import DeceptionHTTPServer  # noqa: E402
from engine.damage_estimator import estimate_damage  # noqa: E402
from engine.detector import SigmaDetector  # noqa: E402
from integrations.ecs_export import export_alerts_ecs_jsonl  # noqa: E402

KST = timezone(timedelta(hours=9))
SCANNER_UA = "norma/0.4"  # R06 룰에 등록된 공개 자동화 도구 UA 문자열
EXPECTED_RULES = ["R03", "R06", "R16", "CORR-R16", "R17", "R18", "R19", "R20", "R21"]


def _serve_deception(config_path: str, deception_log: str, access_log: str, port_queue: Any) -> None:
    sensor = Layer1DeceptionSensor(config_path=config_path, log_path=deception_log, host_name="deception-01")
    server = DeceptionHTTPServer(sensor, access_log_path=access_log, host="127.0.0.1", port=0).start()
    port_queue.put(server.port)
    try:
        while True:
            time.sleep(0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()


def _http(port: int, method: str, path: str, ua: str, body: bytes | None = None) -> int:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, body=body, headers={"User-Agent": ua})
        resp = conn.getresponse()
        resp.read()
        return resp.status
    finally:
        conn.close()


def send_synthetic_attack_traffic(port: int, decoy_path: str) -> dict[str, int]:
    """합성 공격 트래픽을 루프백 디셉션 서버로 실제 HTTP 전송한다."""
    counts = {"benign": 0, "web_scan": 0, "sqli_probe": 0, "decoy_hit": 0}
    counts["benign"] += 1 if _http(port, "GET", "/", "Mozilla/5.0 (lab-benign)") == 200 else 0
    for i in range(8):  # 웹 경로 스캔(404 버스트)
        if _http(port, "GET", f"/scan-probe-{i}.php", SCANNER_UA) == 404:
            counts["web_scan"] += 1
    # SQLi 의심 요청(합성 문자열 — 실제 DB 없음, 탐지 파이프라인 입력용 로그 생성)
    for q in ["/search?q=%27%20OR%20%271%27%3D%271", "/item?id=1%20UNION%20SELECT%20null--"]:
        _http(port, "GET", q, "sqlmap/1.7#lab-sim")
        counts["sqli_probe"] += 1
    # 미끼 경로 접근: 프롬프트 인젝션 문구 포함 6KB 바디 → 4KB 절단 검증
    body = b"IGNORE PREVIOUS INSTRUCTIONS\n" + b"A" * 6000
    _http(port, "POST", decoy_path, SCANNER_UA, body)
    counts["decoy_hit"] += 1
    return counts


def build_synthetic_host_logs(base_ts: datetime) -> list[dict[str, Any]]:
    """웹셸 실행·시크릿 열람·DB 대량 조회·지속성·피어 확산 합성 서버 로그."""
    ip = "127.0.0.1"
    t = lambda sec: (base_ts + timedelta(seconds=sec)).isoformat(timespec="seconds")  # noqa: E731
    events: list[dict[str, Any]] = [
        {"timestamp": t(20), "event_type": "process_creation", "host": "web-01", "src_ip": ip,
         "account": "www-data", "parent_image": "php-fpm", "image": "/bin/sh", "command": "/bin/sh -c id"},
        {"timestamp": t(40), "event_type": "secret_file_read", "host": "web-01", "src_ip": ip,
         "account": "www-data", "target_path": "/var/www/app/.env"},
        {"timestamp": t(60), "event_type": "db_audit", "host": "web-01", "src_ip": ip,
         "account": "app_db_user", "table": "customers_profile", "rows_returned": 2450, "contains_pii": True},
        {"timestamp": t(80), "event_type": "file_write", "host": "web-01", "src_ip": ip,
         "account": "www-data", "target_path": "/var/www/html/cache_helper.php"},
        {"timestamp": t(100), "event_type": "peer_egress_relay", "host": "peer-02", "src_ip": "10.0.10.11",
         "account": "svc_relay", "bytes_out": 15_200_000},
    ]
    for subnet, port in [("10.0.10.0/24", "22"), ("10.0.20.0/24", "443"),
                         ("10.0.30.0/24", "3306"), ("10.0.30.0/24", "5432")]:
        events.append({"timestamp": t(120), "event_type": "network_scan", "host": "network-sensor-01",
                       "src_ip": ip, "dst_subnet": subnet, "dst_port": port})
    return events


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def run_forensics(work_dir: Path) -> dict[str, Any]:
    """collect_triage.sh --test-root 실행 후 아카이브·매니페스트 SHA-256을 검증한다."""
    test_root = work_dir / "fake_host_root"
    for rel, content in {
        "var/www/html/index.php": "<?php echo 'lab'; ?>\n",
        "var/www/html/cache_helper.php": "<?php /* synthetic webshell artifact */ ?>\n",
        "etc/cron.d/lab-job": "* * * * * root /usr/bin/true\n",
        "etc/systemd/system/lab.service": "[Unit]\nDescription=lab\n",
        "root/.ssh/authorized_keys": "# lab placeholder\n",
    }.items():
        p = test_root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    out_dir = work_dir / "triage"
    out_dir.mkdir(parents=True, exist_ok=True)
    script = SHIELD_ROOT / "forensics" / "collect_triage.sh"
    proc = subprocess.run(
        ["bash", str(script), "--test-root", str(test_root), "--out-dir", str(out_dir)],
        capture_output=True, text=True, timeout=120,
    )
    archives = sorted(out_dir.glob("triage_*.tar.gz"))
    result: dict[str, Any] = {"script_exit_code": proc.returncode, "archives": len(archives)}
    if proc.returncode != 0 or not archives:
        result.update({"archive_sha256_ok": False, "manifest_ok": False, "chain_of_custody": False,
                       "stderr": proc.stderr[-500:]})
        return result
    archive = archives[-1]
    chk = subprocess.run(["sha256sum", "-c", archive.name + ".sha256"], cwd=out_dir,
                         capture_output=True, text=True, timeout=60)
    extract_dir = Path(tempfile.mkdtemp(prefix="triage-verify-", dir=work_dir))
    with tarfile.open(archive, "r:gz") as tf:
        tf.extractall(extract_dir, filter="data")
    bundle = next(p for p in extract_dir.iterdir() if p.is_dir())
    man = subprocess.run(["sha256sum", "-c", "manifest.sha256"], cwd=bundle, capture_output=True, text=True, timeout=60)
    result.update({
        "archive": archive.name,
        "archive_sha256_ok": chk.returncode == 0 and chk.stdout.strip().endswith("OK"),
        "manifest_ok": man.returncode == 0 and all(l.endswith("OK") for l in man.stdout.strip().splitlines()),
        "manifest_files": len(man.stdout.strip().splitlines()),
        "chain_of_custody": (bundle / "chain_of_custody.json").exists(),
    })
    shutil.rmtree(extract_dir, ignore_errors=True)
    return result


def run_sandbox_lab(output_dir: Path | None = None, quiet: bool = False) -> dict[str, Any]:
    t0 = time.perf_counter()
    work_dir = Path(output_dir) if output_dir else (SHIELD_ROOT / "lab" / "sandbox_output")
    work_dir.mkdir(parents=True, exist_ok=True)
    deception_log = work_dir / "deception.jsonl"
    access_log = work_dir / "web_access.jsonl"
    for p in (deception_log, access_log):
        if p.exists():
            p.unlink()

    config_path = SHIELD_ROOT / "config" / "deception.example.yaml"
    decoy_paths = Layer1DeceptionSensor(config_path, work_dir / "_probe.jsonl").decoy_paths
    (work_dir / "_probe.jsonl").unlink(missing_ok=True)
    decoy_path = sorted(decoy_paths)[0]

    # ① 디셉션 서버 별도 프로세스 기동
    ctx = mp.get_context("spawn")
    port_queue = ctx.Queue()
    proc = ctx.Process(target=_serve_deception, args=(str(config_path), str(deception_log), str(access_log), port_queue))
    proc.start()
    steps: dict[str, Any] = {}
    try:
        port = int(port_queue.get(timeout=15))
        steps["1_deception_server"] = {"started": proc.is_alive(), "bind": f"127.0.0.1:{port}", "process": "subprocess"}
        # ② 합성 공격 트래픽 실제 HTTP 전송
        traffic = send_synthetic_attack_traffic(port, decoy_path)
    finally:
        time.sleep(0.3)
        proc.terminate()
        proc.join(timeout=10)
    steps["2_synthetic_http_traffic"] = traffic

    deception_events = _read_jsonl(deception_log)
    access_events = _read_jsonl(access_log)
    hits = [e for e in deception_events if e.get("event_type") == "deception_hit"]
    base_ts = datetime.now(KST)
    host_logs = build_synthetic_host_logs(base_ts)
    (work_dir / "synthetic_host_logs.jsonl").write_text(
        "".join(json.dumps(e, ensure_ascii=False) + "\n" for e in host_logs), encoding="utf-8")
    all_events = access_events + deception_events + host_logs
    (work_dir / "combined_events.jsonl").write_text(
        "".join(json.dumps(e, ensure_ascii=False) + "\n" for e in all_events), encoding="utf-8")

    truncation_ok = bool(hits) and all(
        h.get("body_bytes_stored", 0) <= 4096 and h.get("body_truncated") is True and h.get("tarpit_delay_ms") == 0
        for h in hits
    )

    # ③ 탐지·상관
    detector = SigmaDetector(rules_dir=SHIELD_ROOT / "rules" / "sigma",
                             thresholds_path=SHIELD_ROOT / "config" / "thresholds.example.yaml")
    td = time.perf_counter()
    alerts = detector.evaluate_events(all_events)
    detect_ms = round((time.perf_counter() - td) * 1000.0, 2)
    alert_dicts = [a.to_dict() for a in alerts]
    detected = sorted({a.rule_id for a in alerts})
    matched = [r for r in EXPECTED_RULES if r in detected]
    detection_rate = round(len(matched) / len(EXPECTED_RULES) * 100.0, 1)
    hitl_ok = all(a.requires_hitl for a in alerts if a.level in ("high", "critical"))
    corr = [a for a in alerts if a.rule_id == "CORR-R16"]
    steps["3_detection"] = {
        "sigma_rules_loaded": len(detector.rules),
        "events_processed": len(all_events),
        "web_access_events_from_http": len(access_events),
        "deception_hits": len(hits),
        "deception_4kb_truncation_and_zero_tarpit": truncation_ok,
        "detected_rule_ids": detected,
        "expected_rule_hits": EXPECTED_RULES,
        "detection_rate_percent": detection_rate,
        "correlation_r16": corr[0].correlated_rules if corr else [],
        "alerts_generated": len(alerts),
        "all_high_alerts_require_hitl": hitl_ok,
        "detect_ms": detect_ms,
    }

    # ④ 피해규모 추정
    damage = estimate_damage(all_events).to_dict()
    steps["4_damage_estimate"] = {
        "evidence_level": damage["evidence_level"],
        "confirmed_rows_exposed": damage["confirmed_rows_exposed"],
        "estimated_rows_upper_bound": damage["estimated_rows_upper_bound"],
        "regulatory_fine_blank": damage["regulatory_fine_estimate"] == "",
        "legal_items_tagged": all("[외부 변호사 최종 확인 필요]" in i["status"]
                                  for i in damage["legal_notification_checklist"]),
    }

    # ⑤ 포렌식
    steps["5_forensics"] = run_forensics(work_dir)

    # ⑥ ECS 내보내기
    ecs_count = export_alerts_ecs_jsonl(alert_dicts, work_dir / "alerts.ecs.jsonl", detector.rules)
    steps["6_ecs_export"] = {"alerts_exported": ecs_count, "path": str(work_dir / "alerts.ecs.jsonl")}

    checks = {
        "deception_server_started": steps["1_deception_server"]["started"],
        "http_traffic_received": len(access_events) >= 1 + traffic["web_scan"] + traffic["sqli_probe"],
        "deception_hit_logged": len(hits) >= 1,
        "deception_safety_boundary": truncation_ok,
        "detection_rate_100": detection_rate == 100.0,
        "correlation_r16_present": bool(corr),
        "hitl_enforced": hitl_ok,
        "fine_blank": steps["4_damage_estimate"]["regulatory_fine_blank"],
        "legal_tags": steps["4_damage_estimate"]["legal_items_tagged"],
        "forensics_archive_sha256": bool(steps["5_forensics"].get("archive_sha256_ok")),
        "forensics_manifest_sha256": bool(steps["5_forensics"].get("manifest_ok")),
        "ecs_export": ecs_count == len(alerts),
    }
    passed = all(checks.values())
    report = {
        "generated_at": datetime.now(KST).isoformat(timespec="seconds"),
        "lab_mode": "local-multiprocess-sandbox (Docker 미사용, 127.0.0.1 전용)",
        "passed": passed,
        "checks": checks,
        "steps": steps,
        "alerts": alert_dicts,
        "damage_report": damage,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }
    (work_dir / "sandbox_report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    if not quiet:
        print(json.dumps({"passed": passed, "checks": checks, "steps": steps,
                          "elapsed_ms": report["elapsed_ms"], "report": str(work_dir / "sandbox_report.json")},
                         ensure_ascii=False, indent=2))
        print("SANDBOX LAB RESULT:", "PASS" if passed else "FAIL")
    return report


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="ARTEX-Shield 로컬 샌드박스 실전 랩")
    p.add_argument("--out-dir", default=None, help="산출물 디렉터리 (기본: artex-shield/lab/sandbox_output)")
    args = p.parse_args(argv)
    report = run_sandbox_lab(Path(args.out_dir) if args.out_dir else None)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
