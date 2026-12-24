"""로컬 SQLite 원장 저장소 (100% 온디바이스, 기본 외부 통신 0건).

유출장부 MVP는 개인 대응 원장 전용이며 피해 금액·과징금·신고 의무 추정 기능을 포함하지 않는다.
"""

from __future__ import annotations

import csv
import io
import json
import sqlite3
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any

from .masking import mask_sensitive_text, sanitize_record_for_export

KST = timezone(timedelta(hours=9))

DEFAULT_CHECKLIST_ITEMS: tuple[tuple[str, str, str], ...] = (
    ("pw_change", "오늘", "공식 사이트/앱 직접 접속 후 비밀번호 변경(재사용 금지)"),
    ("mfa_enable", "오늘", "2단계 인증(OTP·패스키) 활성화 및 기존 로그인 세션 종료"),
    ("smishing_guard", "이번 주", "유출 안내 사칭 문자·전화 링크 클릭 금지(S2 확인)"),
    ("kidc_check", "이번 주", "털린 내 정보 찾기(kidc.eprivacy.go.kr) 본인 직접 조회"),
    ("msafer_check", "30일 이내", "M-Safer(msafer.or.kr) 명의도용 통신 가입 조회·제한 검토"),
)

ALLOWED_LEAKED_FIELDS: tuple[str, ...] = (
    "아이디",
    "이메일",
    "비밀번호",
    "전화번호",
    "주소",
    "생년월일",
    "결제·카드 정보(포함 여부만 표시)",
    "주민등록번호(포함 여부만 표시)",
    "기타",
)


def now_kst_iso() -> str:
    return datetime.now(KST).isoformat(timespec="seconds")


class LedgerDB:
    """온디바이스 SQLite 유출 대응 원장."""

    def __init__(self, db_path: str | Path = "leakledger.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    organization TEXT NOT NULL,
                    leaked_items TEXT NOT NULL,
                    noticed_at TEXT NOT NULL,
                    checklist_json TEXT NOT NULL,
                    memo TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'open',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def add_incident(
        self,
        organization: str,
        leaked_items: list[str],
        noticed_at: str | None = None,
        memo: str = "",
    ) -> dict[str, Any]:
        org = mask_sensitive_text(organization.strip())
        if not org:
            raise ValueError("피해 기관/서비스 이름은 비워둘 수 없습니다.")
        items = [mask_sensitive_text(i.strip()) for i in leaked_items if i.strip()]
        if not items:
            items = ["안내 항목 미상"]
        noticed = (noticed_at or now_kst_iso()).strip()
        safe_memo = mask_sensitive_text(memo.strip())
        checklist = {key: False for key, _, _ in DEFAULT_CHECKLIST_ITEMS}
        ts = now_kst_iso()

        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO incidents
                    (organization, leaked_items, noticed_at, checklist_json, memo, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 'open', ?, ?)
                """,
                (
                    org,
                    json.dumps(items, ensure_ascii=False),
                    noticed,
                    json.dumps(checklist, ensure_ascii=False),
                    safe_memo,
                    ts,
                    ts,
                ),
            )
            conn.commit()
            row_id = int(cur.lastrowid)
        return self.get_incident(row_id)  # type: ignore[return-value]

    def _row_to_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        checklist: dict[str, bool] = json.loads(row["checklist_json"])
        done_count = sum(1 for v in checklist.values() if v)
        total_count = len(checklist)
        return {
            "id": row["id"],
            "organization": row["organization"],
            "leaked_items": json.loads(row["leaked_items"]),
            "noticed_at": row["noticed_at"],
            "checklist": checklist,
            "progress": f"{done_count}/{total_count}",
            "memo": row["memo"],
            "status": row["status"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def get_incident(self, incident_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM incidents WHERE id = ?", (incident_id,)
            ).fetchone()
        return self._row_to_dict(row) if row else None

    def list_incidents(self, status: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM incidents WHERE status = ? ORDER BY id DESC",
                    (status,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM incidents ORDER BY id DESC"
                ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def update_check(
        self, incident_id: int, check_key: str, done: bool
    ) -> dict[str, Any]:
        inc = self.get_incident(incident_id)
        if inc is None:
            raise KeyError(f"사건 ID {incident_id}를 찾을 수 없습니다.")
        checklist = dict(inc["checklist"])
        if check_key not in checklist:
            raise ValueError(f"알 수 없는 체크 항목입니다: {check_key}")
        checklist[check_key] = bool(done)
        new_status = "done" if all(checklist.values()) else "open"
        ts = now_kst_iso()

        with self._connect() as conn:
            conn.execute(
                """
                UPDATE incidents
                SET checklist_json = ?, status = ?, updated_at = ?
                WHERE id = ?
                """,
                (json.dumps(checklist, ensure_ascii=False), new_status, ts, incident_id),
            )
            conn.commit()
        return self.get_incident(incident_id)  # type: ignore[return-value]

    def delete_incident(self, incident_id: int) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM incidents WHERE id = ?", (incident_id,))
            conn.commit()
            return cur.rowcount > 0

    def export_json(self) -> str:
        items = [sanitize_record_for_export(r) for r in self.list_incidents()]
        return json.dumps(
            {
                "exported_at": now_kst_iso(),
                "notice": "로컬 기기 내보내기 파일입니다. 민감 정보 보호를 위해 타인과 공유하지 마세요.",
                "incidents": items,
            },
            ensure_ascii=False,
            indent=2,
        )

    def export_csv(self) -> str:
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "id",
                "organization",
                "leaked_items",
                "noticed_at",
                "progress",
                "status",
                "memo",
                "updated_at",
            ]
        )
        for rec in self.list_incidents():
            safe = sanitize_record_for_export(rec)
            writer.writerow(
                [
                    safe["id"],
                    safe["organization"],
                    "; ".join(safe["leaked_items"]),
                    safe["noticed_at"],
                    safe["progress"],
                    safe["status"],
                    safe["memo"],
                    safe["updated_at"],
                ]
            )
        return buf.getvalue()
