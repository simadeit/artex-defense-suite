"""ARTEX-Shield CLI.

서브커맨드:
  detect     로그(JSONL) → Sigma 탐지·상관 결과 JSON·요약
  estimate   로그(JSONL) → 6단계 피해규모 추정 리포트
  deception  1계층 디셉션 로컬 서버(127.0.0.1 전용) 또는 단건 판정
  lab        로컬 샌드박스 실전 랩(원커맨드 통합 데모)
  dashboard  로컬 탐지 결과·피해추정 웹 대시보드(127.0.0.1 전용)
  export-ecs 경보 JSON → ECS/Wazuh 호환 JSONL
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__, ensure_import_path

ROOT = ensure_import_path()

from dashboard.server import serve_dashboard  # noqa: E402
from deception.honeypot_layer1 import Layer1DeceptionSensor  # noqa: E402
from deception.http_server import DeceptionHTTPServer  # noqa: E402
from engine.damage_estimator import estimate_damage  # noqa: E402
from engine.detector import SigmaDetector  # noqa: E402
from integrations.ecs_export import export_alerts_ecs_jsonl  # noqa: E402
from lab.run_sandbox_lab import run_sandbox_lab  # noqa: E402

DEFAULT_RULES = ROOT / "rules" / "sigma"
DEFAULT_THRESHOLDS = ROOT / "config" / "thresholds.example.yaml"
DEFAULT_DECEPTION = ROOT / "config" / "deception.example.yaml"
DEFAULT_OUT = Path.cwd() / "artex-shield-output"


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    events = []
    with Path(path).open("r", encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise SystemExit(f"{path}:{n} JSON 파싱 실패: {exc}")
    return events


def _detector(args: argparse.Namespace) -> SigmaDetector:
    return SigmaDetector(rules_dir=args.rules, thresholds_path=args.thresholds)


def cmd_detect(args: argparse.Namespace) -> int:
    events: list[dict[str, Any]] = []
    for p in args.logs:
        events.extend(read_jsonl(Path(p)))
    det = _detector(args)
    alerts = [a.to_dict() for a in det.evaluate_events(events)]
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    summary = {
        "sigma_rules_loaded": len(det.rules),
        "events_processed": len(events),
        "alerts_generated": len(alerts),
        "detected_rule_ids": sorted({a["rule_id"] for a in alerts}),
        "all_high_alerts_require_hitl": all(a["requires_hitl"] for a in alerts if a["level"] in ("high", "critical")),
    }
    result = {"summary": summary, "alerts": alerts}
    (out_dir / "detect_result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    # 대시보드가 읽을 수 있는 리포트 형식
    (out_dir / "dashboard_report.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.ecs:
        summary["ecs_exported"] = export_alerts_ecs_jsonl(alerts, out_dir / "alerts.ecs.jsonl", det.rules)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"[detect] 룰 {summary['sigma_rules_loaded']}종 · 이벤트 {len(events)}건 · 경보 {len(alerts)}건")
        print(f"[detect] 탐지 룰: {', '.join(summary['detected_rule_ids']) or '(없음)'}")
        print(f"[detect] 고위험 경보 HITL 강제: {summary['all_high_alerts_require_hitl']}")
        print(f"[detect] 결과 저장: {out_dir / 'detect_result.json'}")
    return 0


def cmd_estimate(args: argparse.Namespace) -> int:
    events: list[dict[str, Any]] = []
    for p in args.logs:
        events.extend(read_jsonl(Path(p)))
    report = estimate_damage(events).to_dict()
    if args.out:
        Path(args.out).write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


def cmd_deception(args: argparse.Namespace) -> int:
    sensor = Layer1DeceptionSensor(config_path=args.config, log_path=args.log, host_name=args.host_name)
    if args.check_path:
        rec = sensor.handle_request(src_ip="127.0.0.1", method="GET", path=args.check_path, user_agent="cli-check")
        print(json.dumps(rec, ensure_ascii=False, indent=2))
        return 0
    server = DeceptionHTTPServer(sensor, access_log_path=args.access_log, host=args.host, port=args.port).start()
    print(f"1계층 디셉션 서버 실행 중: http://127.0.0.1:{server.port} (미끼 {len(sensor.decoy_paths)}개 · 타르핏 0ms · 종료: Ctrl+C)")
    try:
        import time
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    return 0


def cmd_lab(args: argparse.Namespace) -> int:
    report = run_sandbox_lab(Path(args.out_dir) if args.out_dir else None)
    return 0 if report["passed"] else 1


def cmd_dashboard(args: argparse.Namespace) -> int:
    report = Path(args.report) if args.report else None
    if report is None:
        for cand in (ROOT / "lab" / "sandbox_output" / "sandbox_report.json", DEFAULT_OUT / "dashboard_report.json"):
            if cand.exists():
                report = cand
                break
    serve_dashboard(report, host=args.host, port=args.port)
    return 0


def cmd_export_ecs(args: argparse.Namespace) -> int:
    data = json.loads(Path(args.alerts).read_text(encoding="utf-8"))
    alerts = data["alerts"] if isinstance(data, dict) else data
    rules = _detector(args).rules
    n = export_alerts_ecs_jsonl(alerts, args.out, rules)
    print(f"ECS/Wazuh 호환 JSONL {n}건 저장: {args.out}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="artex-shield", description="ARTEX-Shield — 기업·보안팀용 오픈소스 방어 코어 CLI")
    p.add_argument("--version", action="version", version=f"artex-shield {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    d = sub.add_parser("detect", help="JSONL 로그 → Sigma 탐지·상관")
    d.add_argument("--logs", nargs="+", required=True, help="JSONL 로그 파일(복수 가능)")
    d.add_argument("--rules", default=str(DEFAULT_RULES))
    d.add_argument("--thresholds", default=str(DEFAULT_THRESHOLDS))
    d.add_argument("--out-dir", default=str(DEFAULT_OUT))
    d.add_argument("--ecs", action="store_true", help="ECS/Wazuh 호환 JSONL도 함께 저장")
    d.add_argument("--json", action="store_true", help="결과를 JSON으로 표준출력")
    d.set_defaults(func=cmd_detect)

    e = sub.add_parser("estimate", help="JSONL 로그 → 6단계 피해규모 추정")
    e.add_argument("--logs", nargs="+", required=True)
    e.add_argument("--out", default=None)
    e.set_defaults(func=cmd_estimate)

    h = sub.add_parser("deception", help="1계층 디셉션 로컬 서버(127.0.0.1 전용)")
    h.add_argument("--config", default=str(DEFAULT_DECEPTION))
    h.add_argument("--log", default=str(DEFAULT_OUT / "deception.jsonl"))
    h.add_argument("--access-log", default=str(DEFAULT_OUT / "web_access.jsonl"))
    h.add_argument("--host", default="127.0.0.1")
    h.add_argument("--port", type=int, default=8780)
    h.add_argument("--host-name", default="deception-sensor-01")
    h.add_argument("--check-path", default=None, help="서버 없이 경로 1건 판정만 수행")
    h.set_defaults(func=cmd_deception)

    l = sub.add_parser("lab", help="로컬 샌드박스 실전 랩 실행")
    l.add_argument("--out-dir", default=None)
    l.set_defaults(func=cmd_lab)

    b = sub.add_parser("dashboard", help="로컬 대시보드(127.0.0.1 전용)")
    b.add_argument("--report", default=None, help="표시할 리포트 JSON")
    b.add_argument("--host", default="127.0.0.1")
    b.add_argument("--port", type=int, default=8770)
    b.set_defaults(func=cmd_dashboard)

    x = sub.add_parser("export-ecs", help="경보 JSON → ECS/Wazuh 호환 JSONL")
    x.add_argument("--alerts", required=True)
    x.add_argument("--out", default=str(DEFAULT_OUT / "alerts.ecs.jsonl"))
    x.add_argument("--rules", default=str(DEFAULT_RULES))
    x.add_argument("--thresholds", default=str(DEFAULT_THRESHOLDS))
    x.set_defaults(func=cmd_export_ecs)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except ValueError as exc:
        print(f"오류: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
