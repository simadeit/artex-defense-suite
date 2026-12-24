"""유출장부 (LeakLedger) 단위·통합 테스트."""

from __future__ import annotations

import json
import threading
import urllib.request
from pathlib import Path

import pytest

from leakledger.db import DEFAULT_CHECKLIST_ITEMS, LedgerDB
from leakledger.guides import get_guide, list_guides
from leakledger.masking import detect_prohibited_secrets, mask_sensitive_text
from leakledger.smallbiz_qa import evaluate_smallbiz_qa
from leakledger.web import make_server


def test_masking_masks_phone_email_rrn_card() -> None:
    raw = "연락처 010-1234-5678, 메일 alice@example.com, 주민번호 900101-1234567, 카드 1234-5678-9012-3456"
    masked = mask_sensitive_text(raw)
    assert "010-****-5678" in masked
    assert "al***@example.com" in masked
    assert "900101-1234567" not in masked
    assert "1234-5678-9012-3456" not in masked
    found = detect_prohibited_secrets(raw)
    assert "resident_registration_number" in found
    assert "payment_card_number" in found


def test_sqlite_ledger_crud_and_export(tmp_path: Path) -> None:
    db = LedgerDB(tmp_path / "test.db")
    rec = db.add_incident(
        organization="테스트쇼핑몰",
        leaked_items=["이메일", "전화번호"],
        noticed_at="2026-12-24",
        memo="담당자 010-9999-8888, user@example.org",
    )
    assert rec["id"] == 1
    assert rec["status"] == "open"
    assert "010-****-8888" in rec["memo"]
    assert "us***@example.org" in rec["memo"]

    for key, _, _ in DEFAULT_CHECKLIST_ITEMS:
        rec = db.update_check(1, key, True)
    assert rec["status"] == "done"

    exported_json = json.loads(db.export_json())
    assert len(exported_json["incidents"]) == 1
    exported_csv = db.export_csv()
    assert "테스트쇼핑몰" in exported_csv

    assert db.delete_incident(1) is True
    assert db.list_incidents() == []


def test_guides_s1_s2_s3_present_and_no_proxy_login() -> None:
    guides = list_guides()
    assert [g["id"] for g in guides] == ["S1", "S2", "S3"]
    s3 = get_guide("S3")
    urls = [link["url"] for link in s3["official_links"]]
    assert "https://kidc.eprivacy.go.kr" in urls
    assert "https://www.msafer.or.kr" in urls


@pytest.mark.parametrize(
    "answers",
    [
        {
            "customer_records_band": "under_100",
            "exposure_scope": "single_account",
            "has_access_logs": "no",
            "sensitive_fields_present": "no",
            "shared_admin_password": "no",
            "backup_available": "yes",
        },
        {
            "customer_records_band": "over_10000",
            "exposure_scope": "db_or_admin",
            "has_access_logs": "no",
            "sensitive_fields_present": "yes",
            "shared_admin_password": "yes",
            "backup_available": "no",
        },
    ],
)
def test_smallbiz_qa_legal_boundary_never_outputs_fines_or_obligation(answers: dict[str, str]) -> None:
    """법무 경계 검증: 피해 금액·과징금·신고 의무 단정 문구를 절대 출력하지 않는다."""
    res = evaluate_smallbiz_qa(answers)
    serialized = json.dumps(res.to_dict(), ensure_ascii=False)
    assert "[외부 변호사 최종 확인 필요]" in res.disclaimer
    assert len(res.checklist_30min) >= 5
    forbidden = ["과징금", "원 예상", "피해액", "신고 의무 있음", "신고 면제", "법정 신고 필수"]
    for kw in forbidden:
        assert kw not in serialized, f"금지 출력 포함됨: {kw}"


def test_local_web_ui_smoke(tmp_path: Path) -> None:
    db = LedgerDB(tmp_path / "web.db")
    server = make_server(db, host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
            assert resp.status == 200
            body = resp.read().decode("utf-8")
            assert "유출장부 (LeakLedger)" in body
            assert "https://cdn" not in body
            assert "fonts.googleapis" not in body

        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/incidents",
            data=json.dumps({"organization": "스모크테스트", "leaked_items": ["이메일"]}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 201
            created = json.loads(resp.read().decode("utf-8"))
            assert created["organization"] == "스모크테스트"
    finally:
        server.shutdown()
        server.server_close()
