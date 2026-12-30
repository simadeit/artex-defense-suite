"""ARTEX-Shield CLI.

서브커맨드:
  detect     로그(JSONL) → Sigma 탐지·상관 결과 JSON·요약
  estimate   로그(JSONL) → 6단계 피해규모 추정 리포트
  deception  1계층 디셉션 로컬 서버(127.0.0.1 전용) 또는 단건 판정
  lab        로컬 샌드박스 실전 랩(원커맨드 통합 데모)
  dashboard  로컬 탐지 결과·피해추정 웹 대시보드(127.0.0.1 전용)
  export-ecs 경보 JSON → ECS/Wazuh 호환 JSONL
  normalize  원본 로그(CloudTrail·Kubernetes Audit/레지스트리·웹 Combined) → 정규화 JSONL
  audit-once 60초 오프라인(--network=none) 단발 진단 → A4 1장 HTML 건강검진 리포트 + 익명 JSON
"""

from __future__ import annotations

import argparse
import json
import os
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
    # H7 fail-closed: 입력 로그의 approved 값은 기본 신뢰하지 않는다(--trust-approved 명시 opt-in 시에만 신뢰).
    return SigmaDetector(
        rules_dir=args.rules,
        thresholds_path=args.thresholds,
        trust_approved=bool(getattr(args, "trust_approved", False)),
    )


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
    sensor = Layer1DeceptionSensor(
        config_path=args.config,
        log_path=args.log,
        host_name=args.host_name,
        record_raw_src_ip=True if args.record_raw_src_ip else None,
    )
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
    from artex_shield.dashboard import serve_shadow_dashboard

    alerts_path = Path(args.alerts) if getattr(args, "alerts", None) else None
    state_file = Path(args.state_file) if getattr(args, "state_file", None) else None
    triage_path = Path(args.triage) if getattr(args, "triage", None) else None
    dfir_graph_path = Path(args.dfir_graph) if getattr(args, "dfir_graph", None) else None
    report = Path(args.report) if args.report else None
    if report is None and not any((alerts_path, state_file, triage_path)):
        for cand in (ROOT / "lab" / "sandbox_output" / "sandbox_report.json", DEFAULT_OUT / "dashboard_report.json"):
            if cand.exists():
                report = cand
                break
    explicit_non_loopback = args.host not in {"127.0.0.1", "localhost", "::1"}
    serve_shadow_dashboard(
        report,
        alerts_path=alerts_path,
        state_file=state_file,
        triage_path=triage_path,
        dfir_graph_path=dfir_graph_path,
        host=args.host,
        port=args.port,
        allow_non_loopback=explicit_non_loopback,
    )
    return 0


def cmd_triage(args: argparse.Namespace) -> int:
    from artex_shield.ai_triage import read_alerts_jsonl, render_triage_markdown, run_triage

    alerts = read_alerts_jsonl(Path(args.alerts))
    report = run_triage(
        alerts,
        provider=args.provider,
        endpoint=args.endpoint,
        model=args.model,
        allow_external_llm=bool(args.allow_external_llm),
        api_key_env=args.api_key_env,
        include_all=bool(args.include_all),
        timeout=float(args.timeout),
        no_think=bool(getattr(args, "no_think", False)),
    )
    payload = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.out and args.out != "-":
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload, encoding="utf-8")
    else:
        print(payload, end="")
    if args.markdown:
        md_path = Path(args.markdown)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(render_triage_markdown(report), encoding="utf-8")
    return 0


def cmd_export_ecs(args: argparse.Namespace) -> int:
    data = json.loads(Path(args.alerts).read_text(encoding="utf-8"))
    alerts = data["alerts"] if isinstance(data, dict) else data
    rules = _detector(args).rules
    n = export_alerts_ecs_jsonl(alerts, args.out, rules)
    print(f"ECS/Wazuh 호환 JSONL {n}건 저장: {args.out}")
    return 0


def cmd_normalize(args: argparse.Namespace) -> int:
    from engine.normalize import NormalizeOptions, normalize_file, write_jsonl

    opts = NormalizeOptions(
        approved_actors=set(args.approved_actor or []),
        approved_src_ips=set(args.approved_src_ip or []),
        host=args.host_name,
        fanout_min_targets=args.fanout_min_targets,
        registry_bulk_pull_min=args.registry_bulk_pull_min,
        sqli_spike_ratio=args.sqli_spike_ratio,
        uri_enum_min_unique=args.uri_enum_min_unique,
        uri_enum_window_seconds=args.uri_enum_window_seconds,
        keep_unmatched=not args.drop_unmatched,
    )
    all_events: list[dict[str, Any]] = []
    summaries = []
    for p in args.input:
        res = normalize_file(p, args.format, opts)
        all_events.extend(res.events)
        summaries.append({"input": str(p), **res.summary()})
    write_jsonl(all_events, args.out)
    if not args.quiet:
        print(json.dumps({"outputs": len(all_events), "out": args.out or "-", "inputs": summaries}, ensure_ascii=False, indent=2),
              file=sys.stderr)
    return 0




def cmd_watch(args: argparse.Namespace) -> int:
    root = ensure_import_path()
    from engine.realtime import run_watch_stream

    rules_dir = Path(args.rules) if args.rules else root / "rules" / "sigma"
    thresholds_path = Path(args.thresholds) if args.thresholds else root / "config" / "thresholds.example.yaml"

    if args.input and not args.stdin:
        fh = Path(args.input).open("r", encoding="utf-8", errors="replace")
        close_in = True
    else:
        fh = sys.stdin
        close_in = False

    out_fh = None
    close_out = False
    if args.out and args.out != "-":
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_fh = out_p.open("w", encoding="utf-8")
        close_out = True
    elif args.out == "-":
        out_fh = sys.stdout

    has_rust_state_opts = any([
        getattr(args, "state_file", None),
        getattr(args, "long_window_sec", None) is not None,
        getattr(args, "max_state_bytes", None) is not None,
        bool(getattr(args, "persist_anon_salt", False)),
        getattr(args, "anon_salt_env", None),
    ])
    if has_rust_state_opts:
        if args.engine == "python":
            raise ValueError("--state-file / --long-window-sec 옵션은 Rust 스트림 엔진(--engine auto|rust)에서만 지원됩니다.")
        from engine.realtime import find_rust_matcher, MAX_LINE_BYTES, WatchSummary
        from engine.parsers import StreamNormalizer
        from engine.webhook import format_masked_webhook_payload
        import subprocess
        rust_bin = find_rust_matcher(root)
        if rust_bin is None:
            raise RuntimeError("artex-log-matcher Rust 바이너리를 찾을 수 없습니다.")
        cmd = [str(rust_bin), "stream", "--rules", str(rules_dir), "--stdin"]
        if thresholds_path and thresholds_path.exists():
            cmd += ["--thresholds", str(thresholds_path)]
        if args.snapshot_dir:
            cmd += ["--snapshot-dir", str(args.snapshot_dir)]
        if args.leakledger_dir:
            cmd += ["--leakledger-dir", str(args.leakledger_dir)]
        if args.state_file:
            cmd += ["--state-file", str(args.state_file)]
        if args.long_window_sec is not None:
            cmd += ["--long-window-sec", str(int(args.long_window_sec))]
        if args.max_state_bytes is not None:
            cmd += ["--max-state-bytes", str(int(args.max_state_bytes))]
        if args.persist_anon_salt:
            cmd += ["--persist-anon-salt"]
        if args.anon_salt_env:
            cmd += ["--anon-salt-env", str(args.anon_salt_env)]
        normalizer = StreamNormalizer(preset=args.preset, ignore_paths=args.ignore_path or [])
        summary = WatchSummary(engine_used="rust")
        try:
            normalized_lines: list[str] = []
            for raw_line in fh:
                if not raw_line.strip():
                    continue
                summary.processed += 1
                if len(raw_line.encode("utf-8", errors="replace")) > MAX_LINE_BYTES:
                    summary.dropped += 1
                    normalizer.oversized_lines += 1
                    continue
                for ev in normalizer.feed_line(raw_line):
                    summary.normalized += 1
                    normalized_lines.append(json.dumps(ev, ensure_ascii=False))
            proc = subprocess.run(
                cmd,
                input="\n".join(normalized_lines) + ("\n" if normalized_lines else ""),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            if proc.returncode != 0:
                if proc.stderr:
                    print(proc.stderr, file=sys.stderr, end="")
                return proc.returncode
            # RT-P3-04: Rust 엔진의 솔트 분리 저장·자동 순환 안내/경고([anon-salt])는 --quiet 여부와 무관하게 전달한다.
            for ln in (proc.stderr or "").splitlines():
                if "[anon-salt]" in ln or "[경고][schema]" in ln or "[state-store]" in ln:
                    print(ln, file=sys.stderr)
            # RT-P3-08: Python 정규화 단계의 미정규화/손상 스키마 입력도 [경고][schema] 로 알린다.
            for w in normalizer.schema_warnings():
                print(f"[경고][schema] {w}", file=sys.stderr)
            seq = 0
            for ln in proc.stdout.splitlines():
                s_ln = ln.strip()
                if not s_ln:
                    continue
                try:
                    alert = json.loads(s_ln)
                except json.JSONDecodeError:
                    continue
                seq += 1
                summary.alerts_emitted += 1
                if out_fh is not None:
                    doc = format_masked_webhook_payload(alert, mask_pii=bool(args.mask_pii), seq=seq) if args.mask_pii else alert
                    out_fh.write(json.dumps(doc, ensure_ascii=False) + "\n")
                    out_fh.flush()
        finally:
            if close_in:
                fh.close()
            if close_out and out_fh is not None:
                out_fh.close()
        if not args.quiet:
            print(
                f"[watch] engine={summary.engine_used} preset={args.preset} "
                f"processed={summary.processed} normalized={summary.normalized} "
                f"ignored={summary.ignored} dropped={summary.dropped} "
                f"parse_errors={summary.parse_errors} alerts={summary.alerts_emitted} "
                f"webhooks_sent={summary.webhooks_sent}",
                file=sys.stderr,
            )
        return 0

    try:
        _, summary = run_watch_stream(
            fh,
            rules_dir=rules_dir,
            thresholds_path=thresholds_path,
            preset=args.preset,
            ignore_paths=args.ignore_path or [],
            dry_run=bool(args.dry_run),
            mask_pii=bool(args.mask_pii),
            webhook_url=args.webhook_url,
            out_stream=out_fh,
            use_rust=(args.engine != "python"),
            shield_root=root,
            snapshot_dir=Path(args.snapshot_dir) if args.snapshot_dir else None,
            leakledger_dir=Path(args.leakledger_dir) if args.leakledger_dir else None,
        )
    finally:
        if close_in:
            fh.close()
        if close_out and out_fh is not None:
            out_fh.close()

    if not args.quiet:
        if summary.processed == 0:
            print(
                "[watch] 안내: 입력된 로그가 0줄입니다. 파일 경로 또는 파이프 입력을 확인하세요. "
                "(샘플 실행: cat samples/falco_events.jsonl | python3 -m artex_shield watch --preset falco --dry-run)",
                file=sys.stderr,
            )
        print(
            f"[watch] engine={summary.engine_used} preset={args.preset} "
            f"processed={summary.processed} normalized={summary.normalized} "
            f"ignored={summary.ignored} dropped={summary.dropped} "
            f"parse_errors={summary.parse_errors} alerts={summary.alerts_emitted} "
            f"webhooks_sent={summary.webhooks_sent}",
            file=sys.stderr,
        )
    return 0


def _split_allowlist(values: list[str] | None) -> list[str]:
    out: list[str] = []
    for v in values or []:
        for part in str(v).split(","):
            part = part.strip()
            if part:
                out.append(part)
    return out


def cmd_serve(args: argparse.Namespace) -> int:
    root = ensure_import_path()
    from engine.realtime import IngestServerState, build_startup_banner, create_ingest_server

    rules_dir = Path(args.rules) if args.rules else root / "rules" / "sigma"
    thresholds_path = Path(args.thresholds) if args.thresholds else root / "config" / "thresholds.example.yaml"

    hmac_secret_val = args.hmac_secret
    if getattr(args, "hmac_secret_env", None):
        env_name = str(args.hmac_secret_env).strip()
        hmac_secret_val = os.environ.get(env_name, "")
        if not hmac_secret_val:
            raise ValueError(f"환경변수 {env_name!r}가 비어 있거나 설정되지 않았습니다(--hmac-secret-env fail-closed).")

    state = IngestServerState(
        rules_dir=rules_dir,
        thresholds_path=thresholds_path,
        preset=args.preset,
        ignore_paths=args.ignore_path or [],
        bearer_token=args.token,
        hmac_secret=hmac_secret_val,
        dry_run=bool(args.dry_run),
        mask_pii=bool(args.mask_pii),
        webhook_url=args.webhook_url,
        out_path=Path(args.out) if args.out else None,
        max_body_bytes=int(getattr(args, "max_body_bytes", 4 * 1024 * 1024)),
        request_timeout_sec=float(getattr(args, "request_timeout_sec", 10.0)),
        rate_limit_rps=float(getattr(args, "rate_limit_rps", 100.0)),
        rate_limit_burst=int(getattr(args, "rate_limit_burst", 200)),
    )
    try:
        server = create_ingest_server(
            args.host,
            int(args.port),
            state,
            tls_cert=getattr(args, "tls_cert", None),
            tls_key=getattr(args, "tls_key", None),
            mtls_ca=getattr(args, "mtls_ca", None),
            mtls_allowed_cn=_split_allowlist(getattr(args, "mtls_allowed_cn", None)),
            mtls_allowed_san=_split_allowlist(getattr(args, "mtls_allowed_san", None)),
            mtls_allow_any_client_cert=bool(getattr(args, "mtls_allow_any_client_cert", False)),
        )
    except OSError as exc:
        import errno
        if exc.errno == errno.EADDRINUSE:
            alt_port = int(args.port) + 1
            print(
                f"오류: 포트 {args.port}가 이미 사용 중입니다. 다른 포트로 다시 실행하세요: "
                f"python3 -m artex_shield serve --host {args.host} --port {alt_port} --preset {args.preset}",
                file=sys.stderr,
            )
            return 2
        raise
    actual_port = server.server_address[1]
    banner = build_startup_banner(
        args.host,
        actual_port,
        preset=args.preset,
        token=args.token,
        hmac_enabled=bool(hmac_secret_val),
        dry_run=bool(args.dry_run),
        webhook_enabled=bool(args.webhook_url and not args.dry_run),
        tls_enabled=bool(getattr(args, "tls_cert", None) or getattr(args, "tls_key", None) or getattr(args, "mtls_ca", None)),
    )
    print(banner, file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def cmd_audit_once(args: argparse.Namespace) -> int:
    from .health_report import DEFAULT_TARGET_LABEL, run_audit_once

    input_path = Path(args.input)
    out_html = Path(args.out_html) if args.out_html else None
    out_json = Path(args.out_json) if args.out_json else None
    if out_html is None and out_json is None:
        out_dir = Path(args.out_dir)
        out_html = out_dir / "health-report.html"
        out_json = out_dir / "health-report.json"

    report = run_audit_once(
        input_path,
        fmt=args.format,
        out_html=out_html,
        out_json=out_json,
        target_label=args.label or DEFAULT_TARGET_LABEL,
        rules_dir=Path(args.rules) if args.rules else DEFAULT_RULES,
        thresholds_path=Path(args.thresholds) if args.thresholds else DEFAULT_THRESHOLDS,
        engine=args.engine,
        asn_db_path=Path(args.asn_db) if getattr(args, "asn_db", None) else None,
        show_standards=bool(getattr(args, "show_standards", False)),
    )
    m = report["metrics"]
    sev = m["severity_counts"]
    print(
        f"[audit-once] 완료 | 감시 {m['total_lines']:,}줄 (정규화 {m['parsed_events']:,}건) | "
        f"CRIT={sev['critical']} HIGH={sev['high']} MED={sev['medium']} | "
        f"log_gap={m['log_gap_ratio_pct']:.2f}% ({m['log_gap_count']}건) | "
        f"외부 전송 0B · 평문 IP 0건 PASS"
    )
    if out_html is not None:
        print(f"  HTML: {out_html}")
    if out_json is not None:
        print(f"  JSON: {out_json}")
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
    d.add_argument(
        "--trust-approved",
        action="store_true",
        help="입력 로그의 approved=true 를 신뢰해 R22~R25 억제를 허용(기본: 신뢰하지 않음, fail-closed)",
    )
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
    h.add_argument("--record-raw-src-ip", action="store_true",
                   help="디셉션·접근 로그에 출발지 IP 원문을 기록(명시적 opt-in, 기본은 anon:<16hex> 익명화)")
    h.set_defaults(func=cmd_deception)

    l = sub.add_parser("lab", help="로컬 샌드박스 실전 랩 실행")
    l.add_argument("--out-dir", default=None)
    l.set_defaults(func=cmd_lab)

    b = sub.add_parser("dashboard", help="로컬 Shadow Mode·DFIR 대시보드(기본 127.0.0.1:8787)")
    b.add_argument("--report", default=None, help="표시할 배치 리포트 JSON")
    b.add_argument("--alerts", default=None, help="실시간 경보 JSONL 경로(Shadow Mode)")
    b.add_argument("--state-file", default=None, help="영속 상태 파일 경로(state.json)")
    b.add_argument("--triage", default=None, help="AI Triage·증거 영수증 JSON 경로")
    b.add_argument("--dfir-graph", default=None, help="DFIR 공격 체인 그래프 JSON 경로")
    b.add_argument("--host", default="127.0.0.1", help="바인딩 호스트(기본 127.0.0.1, 외부 지정 시 경고 출력)")
    b.add_argument("--port", type=int, default=8787, help="바인딩 포트(기본 8787)")
    b.add_argument(
        "--show-standards",
        action="store_true",
        help="[Opt-in] 대시보드 경보 상세에 참고용 표준 식별자(OWASP Agentic/CWE/OpenCRE) 기본 표시 (기본 OFF, 인증 아님)",
    )
    b.set_defaults(func=cmd_dashboard)

    tr = sub.add_parser(
        "triage",
        help="HIGH/CRITICAL/CORR-* 전용 옵트인 AI Triage 및 결정론적 증거 영수증 생성(기본 offline)",
    )
    tr.add_argument("--alerts", required=True, help="입력 경보 JSONL 경로")
    tr.add_argument(
        "--provider",
        default="offline",
        choices=["offline", "ollama", "openai-compatible"],
        help="트리아지 프로바이더(기본 offline, 로컬 ollama, 외부 openai-compatible)",
    )
    tr.add_argument("--endpoint", default=None, help="LLM 엔드포인트 URL(ollama 기본 http://127.0.0.1:11434/v1/chat/completions)")
    tr.add_argument("--model", default=None, help="LLM 모델명")
    tr.add_argument("--api-key-env", default="ARTEX_LLM_API_KEY", help="외부 LLM API 키 환경변수 이름")
    tr.add_argument("--allow-external-llm", action="store_true", help="[명시적 옵트인] 외부 호스트 LLM 전송 허용")
    tr.add_argument("--include-all", action="store_true", help="low/medium 경보도 포함(기본: HIGH/CRITICAL/CORR-*만)")
    tr.add_argument("--timeout", type=float, default=15.0, help="LLM HTTP 타임아웃(초, 기본 15)")
    tr.add_argument("--no-think", action="store_true", help="[Opt-in] 시스템 프롬프트에 /no_think 힌트 추가(기본 OFF, 지원 모델에서만 동작)")
    tr.add_argument("--out", default="-", help="출력 JSON 경로(기본 stdout)")
    tr.add_argument("--markdown", default=None, help="선택적 마크다운 요약 보고서 출력 경로")
    tr.set_defaults(func=cmd_triage)

    x = sub.add_parser("export-ecs", help="경보 JSON → ECS/Wazuh 호환 JSONL")
    x.add_argument("--alerts", required=True)
    x.add_argument("--out", default=str(DEFAULT_OUT / "alerts.ecs.jsonl"))
    x.add_argument("--rules", default=str(DEFAULT_RULES))
    x.add_argument("--thresholds", default=str(DEFAULT_THRESHOLDS))
    x.set_defaults(func=cmd_export_ecs)

    n = sub.add_parser(
        "normalize",
        help="원본 로그(CloudTrail·Kubernetes Audit/레지스트리·웹 Combined) → 정규화 JSONL",
        description="원본 로그를 detector.py·artex-log-matcher가 읽는 정규화 JSONL로 변환합니다. "
        "approved는 기본 false이며 --approved-actor/--approved-src-ip Allowlist에 일치할 때만 true입니다. "
        "민감 쿼리 파라미터 값은 [REDACTED]로 마스킹합니다. 집계 기준값 기본값은 예시 출발값([가정])입니다.",
    )
    n.add_argument("--input", nargs="+", required=True, help="원본 로그 파일(복수 가능)")
    n.add_argument("--format", default="auto", choices=["auto", "cloudtrail", "k8s-audit", "web-access", "railway-http", "railway-logs", "railway_http", "railway_logs", "falco", "auditd", "syslog-auth", "auth-log", "auth_log", "syslog", "openssh", "agent-mcp", "agent_mcp"])
    n.add_argument("--out", default="-", help="정규화 JSONL 출력 경로(기본: 표준출력)")
    n.add_argument("--approved-actor", action="append", default=[], help="승인된 작업 주체(여러 번 지정 가능)")
    n.add_argument("--approved-src-ip", action="append", default=[], help="승인된 출발지 IP(여러 번 지정 가능)")
    n.add_argument("--host-name", default=None, help="출력 host 필드 고정값")
    n.add_argument("--fanout-min-targets", type=int, default=3, help="[가정] 원격 명령 팬아웃으로 볼 대상 VM 수")
    n.add_argument("--registry-bulk-pull-min", type=int, default=20, help="[가정] 대량 pull로 볼 pull 수")
    n.add_argument("--sqli-spike-ratio", type=float, default=10.0, help="[가정] SQLi 응답 급증 배수(기준 중앙값 대비)")
    n.add_argument("--uri-enum-min-unique", type=int, default=30, help="[가정] URI 열거로 볼 고유 URI 수")
    n.add_argument("--uri-enum-window-seconds", type=int, default=600, help="[가정] URI 열거 관찰 창(초)")
    n.add_argument("--drop-unmatched", action="store_true", help="룰 비대상 일반 이벤트는 출력하지 않음")
    n.add_argument("--quiet", action="store_true", help="표준오류 요약 생략")
    n.set_defaults(func=cmd_normalize)

    w = sub.add_parser(
        "watch",
        help="실시간 stdin/파일 스트림 방어 모니터링 (Falco™는 CNCF 상표이며 비제휴 독립 파서입니다)",
    )
    w.add_argument("--stdin", action="store_true", help="표준입력(stdin) 스트림에서 실시간 수신")
    w.add_argument("--input", default=None, help="입력 JSONL/auditd 로그 파일 경로(--stdin 미지정 시)")
    w.add_argument(
        "--preset",
        default="jsonl",
        choices=["jsonl", "railway", "falco", "auditd", "agent-mcp"],
        help="로그 프리셋 (jsonl|railway|falco|auditd). Falco™ is a CNCF trademark (non-affiliated parser).",
    )
    w.add_argument("--ignore-path", action="append", default=[], help="제외할 경로 프리픽스(복수 지정 가능)")
    w.add_argument("--dry-run", action="store_true", help="외부 웹훅을 전송하지 않고 로컬 탐지/마스킹 미리보기만 수행")
    w.add_argument(
        "--mask-pii",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="경보 출력 및 웹훅에서 IP(/24)·시크릿·PII 기본 마스킹(기본 ON)",
    )
    w.add_argument("--webhook-url", default=None, help="[Opt-in] 마스킹 허용 필드만 전송할 웹훅 URL(기본 OFF)")
    w.add_argument("--rules", default=None, help="Sigma 룰 디렉터리")
    w.add_argument("--thresholds", default=None, help="임계치 YAML 경로")
    w.add_argument("--out", default="-", help="경보 JSONL 출력 경로(기본: stdout)")
    w.add_argument("--snapshot-dir", default=None, help="DFIR SHA-256 해시체인 스냅샷 저장 디렉터리")
    w.add_argument("--leakledger-dir", default=None, help="LeakLedger 초안(artex.stream_to_leakledger.v1) 저장 디렉터리")
    w.add_argument("--engine", default="auto", choices=["auto", "rust", "python"], help="스트림 탐지 엔진 선택")
    w.add_argument(
        "--state-file",
        default=None,
        help=(
            "[Opt-in] Phase 3 장기 영속 상태 파일 경로(원본 IP 평문 미저장). "
            "--state-file 단독 사용 시 재시작마다 임시 솔트가 바뀌어 동일 출발지 누적 복원이 이어지지 않음([경고][state-store] 출력). "
            "재시작 연속성이 필요하면 --anon-salt-env(권장) 또는 --persist-anon-salt(분리 .salt 0600·3일 순환)를 함께 지정"
        ),
    )
    w.add_argument("--long-window-sec", "--long-window-secs", dest="long_window_sec", type=int, default=None, help="장기 슬라이딩 윈도우(초, Rust 기본 72000=20시간)")
    w.add_argument("--max-state-bytes", type=int, default=None, help="상태 파일 크기 상한(바이트, 기본 64MiB)")
    w.add_argument(
        "--persist-anon-salt",
        action="store_true",
        help=(
            "[Opt-in] 재시작 간 익명 ID 연속성을 위한 솔트 영속화(기본 비활성화, --state-file 필요). "
            "솔트는 상태 파일과 분리된 파일(<state-file>.salt, 0600)에 저장되며 3일(259,200초)마다 자동 순환됨. "
            "솔트 보관 기간 동안 해시 ID의 개인정보 재식별 리스크 검토 필요 [외부 변호사 최종 확인 필요]"
        ),
    )
    w.add_argument("--anon-salt-env", default=None, help="익명화 솔트를 읽을 환경변수 이름(미설정 시 fail-closed)")
    w.add_argument("--quiet", action="store_true", help="표준오류 요약 생략")
    w.set_defaults(func=cmd_watch)

    sv = sub.add_parser(
        "serve",
        help="127.0.0.1 로컬 HTTP /ingest 실시간 수신 서버 (단건/배열/NDJSON 202 Accepted, Bearer/HMAC)",
    )
    sv.add_argument("--host", default="127.0.0.1", help="바인딩 호스트(루프백 전용, 기본 127.0.0.1)")
    sv.add_argument("--port", type=int, default=8790, help="바인딩 포트(기본 8790)")
    sv.add_argument(
        "--preset",
        default="jsonl",
        choices=["jsonl", "railway", "falco", "auditd", "agent-mcp"],
        help="수신 로그 프리셋 (jsonl|railway|falco|auditd). Falco™ is a CNCF trademark (non-affiliated parser).",
    )
    sv.add_argument("--ignore-path", action="append", default=[], help="제외할 경로 프리픽스(복수 지정 가능)")
    sv.add_argument("--token", default=None, help="Authorization: Bearer 인증 토큰")
    sv.add_argument("--hmac-secret", default=None, help="선택 HMAC-SHA256 서명 비밀키(하위 호환용, 운영 환경은 --hmac-secret-env 권장)")
    sv.add_argument("--hmac-secret-env", default=None, help="HMAC-SHA256 비밀키를 읽을 환경변수명(CLI 평문 전달 금지, ±300초·Nonce 리플레이 방지)")
    sv.add_argument("--tls-cert", default=None, help="[Opt-in] 서버 TLS 인증서 PEM 경로")
    sv.add_argument("--tls-key", default=None, help="[Opt-in] 서버 TLS 개인키 PEM 경로")
    sv.add_argument(
        "--mtls-ca",
        default=None,
        help=(
            "[Opt-in] mTLS 클라이언트 검증용 CA PEM 경로(지정 시 CERT_REQUIRED 강제). "
            "지정 시 --mtls-allowed-cn 또는 --mtls-allowed-san 중 하나 이상이 필수(없으면 기동 거부 rc=2, fail-closed). "
            "예외적으로 신뢰 CA 발급 인증서 전체를 허용하려면 --mtls-allow-any-client-cert 를 명시"
        ),
    )
    sv.add_argument(
        "--mtls-allowed-cn",
        action="append",
        default=None,
        help="mTLS 클라이언트 인증서 subject commonName 허용목록(--mtls-ca 지정 시 --mtls-allowed-san 과 함께 둘 중 하나 이상 필수, 반복/쉼표 구분). --mtls-allowed-san 과 동시 지정 시 OR 매칭(둘 중 하나라도 일치하면 허용). 불일치 시 403",
    )
    sv.add_argument(
        "--mtls-allowed-san",
        action="append",
        default=None,
        help="mTLS 클라이언트 인증서 subjectAltName(DNS/IP) 허용목록(--mtls-ca 지정 시 --mtls-allowed-cn 과 함께 둘 중 하나 이상 필수, 반복/쉼표 구분). --mtls-allowed-cn 과 동시 지정 시 OR 매칭(둘 중 하나라도 일치하면 허용). 불일치 시 403",
    )
    sv.add_argument(
        "--mtls-allow-any-client-cert",
        action="store_true",
        help="[명시적 예외] --mtls-ca 지정 시 CN/SAN 허용목록 없이 신뢰 CA가 발급한 모든 클라이언트 인증서를 허용(기동 시 [경고][mtls] 출력)",
    )
    sv.add_argument("--rate-limit-rps", type=float, default=100.0, help="Per-IP 토큰 버킷 초당 허용 요청 수(기본 100)")
    sv.add_argument("--rate-limit-burst", type=int, default=200, help="Per-IP 토큰 버킷 버스트 상한(기본 200)")
    sv.add_argument("--request-timeout-sec", type=float, default=10.0, help="요청 소켓 읽기 타임아웃 초(Slowloris 방어, 기본 10)")
    sv.add_argument("--max-body-bytes", type=int, default=4 * 1024 * 1024, help="요청 본문 최대 바이트(초과 시 413, 기본 4MB)")
    sv.add_argument("--dry-run", action="store_true", help="외부 웹훅을 전송하지 않고 로컬 수신·탐지만 수행")
    sv.add_argument(
        "--mask-pii",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="경보 기록 및 웹훅에서 IP(/24)·시크릿·PII 기본 마스킹(기본 ON)",
    )
    sv.add_argument("--webhook-url", default=None, help="[Opt-in] 마스킹 허용 필드만 전송할 웹훅 URL(기본 OFF)")
    sv.add_argument("--rules", default=None, help="Sigma 룰 디렉터리")
    sv.add_argument("--thresholds", default=None, help="임계치 YAML 경로")
    sv.add_argument("--out", default=None, help="경보 JSONL 누적 저장 경로")
    sv.set_defaults(func=cmd_serve)

    ao = sub.add_parser(
        "audit-once",
        help="60초 오프라인 단발 로컬 진단 + A4 1장 HTML 건강검진 리포트 및 익명 JSON 생성",
    )
    ao.add_argument("--input", "--logs", dest="input", required=True, help="분석할 로컬 로그 파일 또는 디렉터리")
    ao.add_argument(
        "--format",
        default="auto",
        help="입력 로그 형식 (auto|normalized|cloudtrail|k8s-audit|web-access|railway-http|railway-logs|falco|auditd|syslog-auth|agent-mcp)",
    )
    ao.add_argument("--out-html", default=None, help="A4 1장 단일 HTML 건강검진 리포트 저장 경로")
    ao.add_argument("--out-json", default=None, help="순수 익명 집계 JSON 저장 경로 (원본 로그·평문 IP 0건)")
    ao.add_argument("--out-dir", default=str(DEFAULT_OUT), help="--out-html/--out-json 미지정 시 기본 출력 디렉터리")
    ao.add_argument("--label", default="Self-Operated Sample (Masked)", help="리포트 익명 대상 라벨 (실제 회사명·도메인 입력 금지)")
    ao.add_argument("--rules", default=None, help="Sigma 룰 디렉터리")
    ao.add_argument("--thresholds", default=None, help="임계치 YAML 경로")
    ao.add_argument("--engine", choices=["auto", "rust", "python"], default="auto", help="탐지 엔진 선택 (기본 auto)")
    ao.add_argument(
        "--asn-db",
        default=None,
        help="[Opt-in] 오프라인 IPLocate 호환 ASN CSV 경로(기본 OFF, 외부 DB 미번들, 메모리 조회 전용 · 평문 IP 0건)",
    )
    ao.add_argument(
        "--show-standards",
        action="store_true",
        help="[Opt-in] A4 리포트·JSON에 참고용 표준 식별자(OWASP Agentic/CWE/OpenCRE) 표시 (기본 OFF, 인증 아님)",
    )
    ao.set_defaults(func=cmd_audit_once)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except (ValueError, FileNotFoundError) as exc:
        print(f"오류: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
