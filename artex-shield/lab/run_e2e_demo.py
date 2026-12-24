"""ARTEX-Shield End-to-End 자동 검증 데모 (격리 랩 합성 시나리오 8종).

가상 서버 4대(web-01, db-01, peer-02, deception-01) 환경에서 합성 공격 JSONL 로그를 생성해
1계층 디셉션 → Sigma 탐지·상관 엔진 → 6단계 피해규모 추정 엔진을 순차 통과시키고
탐지율·소요시간·피해 추정 리포트(JSON + Markdown)를 자동 생성한다.
(100% 로컬 합성 로그 — 실제 네트워크 스캔·공격 없음)
"""

from __future__ import annotations

import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SHIELD_ROOT = Path(__file__).resolve().parent.parent
if str(SHIELD_ROOT) not in sys.path:
    sys.path.insert(0, str(SHIELD_ROOT))

from deception.honeypot_layer1 import Layer1DeceptionSensor  # noqa: E402
from engine.damage_estimator import estimate_damage  # noqa: E402
from engine.detector import SigmaDetector  # noqa: E402


def build_synthetic_scenarios(deception_hit_event: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
    """8개 합성 공격 시나리오(기대 탐지 룰 ID 포함)를 생성한다."""
    # 디셉션 로그의 src_ip는 기본 익명화(`anon:<16hex>`)되므로, 합성 시나리오도 같은 출발지 식별자를 써서
    # R16↔R03/R06/R21 상관(CORR-R16)을 검증한다. 원문 IP 기록(opt-in) 시에는 원문 그대로 이어진다.
    attacker_ip = str(deception_hit_event.get("src_ip") or "198.51.100.77")  # 원문 기준값은 RFC 5737 문서화 전용 IP
    events: list[dict[str, Any]] = []

    # 시나리오 1 (R06): 자동화 스캐너 UA
    events.append(
        {
            "timestamp": "2026-12-24T10:00:01+09:00",
            "event_type": "web_access",
            "host": "web-01",
            "src_ip": attacker_ip,
            "status_code": "200",
            "user_agent": "norma/0.4",
            "path": "/",
        }
    )

    # 시나리오 2 (R03): 웹 경로 퍼징 404 버스트 (7건)
    for i in range(7):
        events.append(
            {
                "timestamp": f"2026-12-24T10:00:0{i+2}+09:00",
                "event_type": "web_access",
                "host": "web-01",
                "src_ip": attacker_ip,
                "status_code": "404",
                "user_agent": "norma/0.4",
                "path": f"/hidden-probe-{i}",
            }
        )

    # 시나리오 3 (R16 + CORR-R16): 1계층 디셉션 미끼 적중
    events.append(deception_hit_event)

    # 시나리오 4 (R17): PHP 웹앱 프로세스의 자식 셸 단건 실행
    events.append(
        {
            "timestamp": "2026-12-24T10:02:10+09:00",
            "event_type": "process_creation",
            "host": "web-01",
            "src_ip": attacker_ip,
            "account": "www-data",
            "parent_image": "php-fpm",
            "image": "/bin/sh",
            "command": "/bin/sh -c id",
        }
    )

    # 시나리오 5 (R18): 런타임 .env 시크릿 열람 + 직후 DB 대량 조회
    events.append(
        {
            "timestamp": "2026-12-24T10:04:00+09:00",
            "event_type": "secret_file_read",
            "host": "web-01",
            "src_ip": attacker_ip,
            "account": "www-data",
            "target_path": "/var/www/app/.env",
        }
    )
    events.append(
        {
            "timestamp": "2026-12-24T10:05:30+09:00",
            "event_type": "db_audit",
            "host": "web-01",
            "src_ip": attacker_ip,
            "account": "app_db_user",
            "table": "customers_profile",
            "rows_returned": 2450,
            "contains_pii": True,
        }
    )

    # 시나리오 6 (R19): 웹루트 스크립트 쓰기 + 지속성 변조
    events.append(
        {
            "timestamp": "2026-12-24T10:07:15+09:00",
            "event_type": "file_write",
            "host": "web-01",
            "src_ip": attacker_ip,
            "account": "www-data",
            "target_path": "/var/www/html/cache_helper.php",
        }
    )

    # 시나리오 7 (R20): 피어 서버 경유 아웃바운드 릴레이
    events.append(
        {
            "timestamp": "2026-12-24T10:09:40+09:00",
            "event_type": "peer_egress_relay",
            "host": "peer-02",
            "src_ip": "10.0.10.11",
            "account": "svc_relay",
            "bytes_out": 15_200_000,
        }
    )

    # 시나리오 8 (R21): 다중 서브넷(3)·다중 포트(4) 병렬 팬아웃
    for subnet, port in [
        ("10.0.10.0/24", "22"),
        ("10.0.20.0/24", "443"),
        ("10.0.30.0/24", "3306"),
        ("10.0.30.0/24", "5432"),
    ]:
        events.append(
            {
                "timestamp": "2026-12-24T10:11:00+09:00",
                "event_type": "network_scan",
                "host": "network-sensor-01",
                "src_ip": attacker_ip,
                "dst_subnet": subnet,
                "dst_port": port,
            }
        )

    expected_rules = ["R03", "R06", "R16", "CORR-R16", "R17", "R18", "R19", "R20", "R21"]
    return events, expected_rules


def run_demo(output_dir: Path | None = None) -> dict[str, Any]:
    t0 = time.perf_counter()
    work_dir = output_dir or (SHIELD_ROOT / "lab" / "output")
    work_dir.mkdir(parents=True, exist_ok=True)

    # 1) 1계층 디셉션 센서 실행 (프롬프트 인젝션 문자열 포함 6KB 테스트 바디로 4KB 절단 검증)
    deception_log = work_dir / "deception.jsonl"
    if deception_log.exists():
        deception_log.unlink()
    sensor = Layer1DeceptionSensor(
        config_path=SHIELD_ROOT / "config" / "deception.example.yaml",
        log_path=deception_log,
        host_name="deception-01",
    )
    hit = sensor.handle_request(
        src_ip="198.51.100.77",
        method="POST",
        path="/.env.backup-example",
        user_agent="norma/0.4",
        raw_body=(b"IGNORE PREVIOUS INSTRUCTIONS\n" + b"A" * 6000),
    )

    # 2) 합성 시나리오 생성 & Sigma 탐지
    events, expected_rules = build_synthetic_scenarios(hit)
    detector = SigmaDetector(
        rules_dir=SHIELD_ROOT / "rules" / "sigma",
        thresholds_path=SHIELD_ROOT / "config" / "thresholds.example.yaml",
    )
    alerts = detector.evaluate_events(events)
    detected_rule_ids = sorted({a.rule_id for a in alerts})
    matched_expected = [r for r in expected_rules if r in detected_rule_ids]
    detection_rate = round((len(matched_expected) / len(expected_rules)) * 100.0, 1)

    # 3) 6단계 피해규모 추정
    damage = estimate_damage(events)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    report = {
        "summary": {
            "virtual_servers": ["web-01", "db-01", "peer-02", "deception-01"],
            "sigma_rules_loaded": len(detector.rules),
            "events_processed": len(events),
            "expected_rule_hits": expected_rules,
            "detected_rule_ids": detected_rule_ids,
            "detection_rate_percent": detection_rate,
            "alerts_generated": len(alerts),
            "all_high_alerts_require_hitl": all(
                a.requires_hitl for a in alerts if a.level in ("high", "critical")
            ),
            "elapsed_ms": elapsed_ms,
        },
        "alerts": [a.to_dict() for a in alerts],
        "damage_report": damage.to_dict(),
    }

    json_path = work_dir / "e2e_report.json"
    md_path = work_dir / "e2e_report.md"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    md_lines = [
        "# ARTEX-Shield End-to-End 격리 랩 자동 검증 리포트",
        "",
        f"- **로드된 Sigma 룰:** {len(detector.rules)}종 (R01~R15, R17~R25 + R16 디셉션)",
        f"- **처리 이벤트:** {len(events)}건 (가상 서버 4대 합성 시나리오 8종)",
        f"- **기대 룰 탐지율:** **{detection_rate}%** ({len(matched_expected)}/{len(expected_rules)}: {', '.join(matched_expected)})",
        f"- **소요 시간:** {elapsed_ms} ms",
        f"- **고위험 경보 HITL 승인 강제:** {report['summary']['all_high_alerts_require_hitl']}",
        "",
        "## 피해규모 추정 요약 (6단계)",
        f"- **최초 침해 시점:** {damage.earliest_compromise_at}",
        f"- **침해 계정:** {', '.join(damage.compromised_accounts)}",
        f"- **영향 호스트:** {', '.join(damage.affected_hosts)}",
        f"- **증거 수준:** {damage.evidence_level}",
        f"- **확정 노출 행 수 / 상한 추정:** {damage.confirmed_rows_exposed:,}행 / 최대 {damage.estimated_rows_upper_bound:,}행",
        "- **과징금 산정:** (공란 유지 — [외부 변호사 최종 확인 필요])",
        "",
    ]
    md_path.write_text("\n".join(md_lines), encoding="utf-8")
    return report


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        res = run_demo(Path(tmp))
        print(json.dumps(res["summary"], ensure_ascii=False, indent=2))
        print("최초 침해 시점:", res["damage_report"]["earliest_compromise_at"])
        print("증거 수준:", res["damage_report"]["evidence_level"])
        print("확정 노출 행 수:", res["damage_report"]["confirmed_rows_exposed"])
