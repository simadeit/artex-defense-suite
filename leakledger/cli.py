"""유출장부 (LeakLedger) CLI 진입점."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .db import DEFAULT_CHECKLIST_ITEMS, LedgerDB
from .guides import get_guide, list_guides
from .smallbiz_qa import evaluate_smallbiz_qa
from .web import serve_web


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="leakledger",
        description="유출장부(LeakLedger) — 온디바이스 개인정보 유출 대응 원장 CLI",
    )
    p.add_argument(
        "--db",
        default=str(Path.home() / ".leakledger" / "ledger.db"),
        help="로컬 SQLite DB 경로 (기본: ~/.leakledger/ledger.db)",
    )
    sub = p.add_subparsers(dest="command", required=True)

    p_add = sub.add_parser("add", help="유출 사건 1건 등록")
    p_add.add_argument("--org", required=True, help="피해 기관 또는 서비스명")
    p_add.add_argument("--items", required=True, help="유출 항목(쉼표 구분, 예: 이메일,전화번호)")
    p_add.add_argument("--noticed", default=None, help="인지 일시(예: 2026-12-24)")
    p_add.add_argument("--memo", default="", help="메모(민감 패턴 자동 마스킹)")

    p_list = sub.add_parser("list", help="등록된 유출 사건 목록 조회")
    p_list.add_argument("--status", choices=["open", "done"], default=None)

    p_check = sub.add_parser("check", help="조치 체크 항목 완료/해제")
    p_check.add_argument("--id", type=int, required=True, help="사건 ID")
    p_check.add_argument(
        "--key",
        required=True,
        choices=[k for k, _, _ in DEFAULT_CHECKLIST_ITEMS],
        help="체크 항목 키",
    )
    p_check.add_argument("--undo", action="store_true", help="완료 해제")

    p_export = sub.add_parser("export", help="원장 내보내기(JSON/CSV)")
    p_export.add_argument("--format", choices=["json", "csv"], default="json")
    p_export.add_argument("--out", default=None, help="출력 파일 경로(생략 시 표준출력)")

    p_guide = sub.add_parser("guide", help="S1·S2·S3 공식 대응 가이드 보기")
    p_guide.add_argument("guide_id", nargs="?", default=None, help="S1, S2, S3 (생략 시 전체)")

    p_sb = sub.add_parser("smallbiz", help="영세기업 문답형 체크리스트(별도 모듈)")
    p_sb.add_argument("--band", default="100_to_1000")
    p_sb.add_argument("--scope", default="part_of_files")
    p_sb.add_argument("--logs", default="no")
    p_sb.add_argument("--sensitive", default="unknown")
    p_sb.add_argument("--shared-pw", default="yes")
    p_sb.add_argument("--backup", default="no")

    p_serve = sub.add_parser("serve", help="로컬 웹 UI 실행 (기본 http://127.0.0.1:8765)")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8765)

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    db = LedgerDB(args.db)

    if args.command == "add":
        items = [x.strip() for x in args.items.split(",") if x.strip()]
        rec = db.add_incident(args.org, items, args.noticed, args.memo)
        print(json.dumps(rec, ensure_ascii=False, indent=2))
        return 0

    if args.command == "list":
        print(json.dumps(db.list_incidents(args.status), ensure_ascii=False, indent=2))
        return 0

    if args.command == "check":
        rec = db.update_check(args.id, args.key, not args.undo)
        print(json.dumps(rec, ensure_ascii=False, indent=2))
        return 0

    if args.command == "export":
        data = db.export_json() if args.format == "json" else db.export_csv()
        if args.out:
            Path(args.out).write_text(data, encoding="utf-8")
            print(f"내보내기 완료: {args.out}")
        else:
            print(data)
        return 0

    if args.command == "guide":
        out = get_guide(args.guide_id) if args.guide_id else list_guides()
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0

    if args.command == "smallbiz":
        res = evaluate_smallbiz_qa(
            {
                "customer_records_band": args.band,
                "exposure_scope": args.scope,
                "has_access_logs": args.logs,
                "sensitive_fields_present": args.sensitive,
                "shared_admin_password": args.shared_pw,
                "backup_available": args.backup,
            }
        )
        print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2))
        return 0

    if args.command == "serve":
        try:
            serve_web(db, host=args.host, port=args.port)
        except ValueError as exc:
            print(f"오류: {exc}", file=sys.stderr)
            return 2
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
