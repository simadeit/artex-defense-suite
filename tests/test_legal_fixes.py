"""법무 · 컴플라이언스 사전 검토(2026-12-24) 보완 사항 회귀 테스트."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in (str(ROOT), str(ROOT / "artex-shield")):
    if p not in sys.path:
        sys.path.insert(0, p)

from deception.honeypot_layer1 import Layer1DeceptionSensor, mask_sensitive_params  # noqa: E402
from engine.damage_estimator import estimate_damage  # noqa: E402
from leakledger.smallbiz_qa import evaluate_smallbiz_qa  # noqa: E402

DECOY = "/.env.backup-example"


def _events():
    return [
        {"timestamp": "2026-12-24T09:00:00+09:00", "event_type": "db_audit", "host": "db-01",
         "account": "app_db", "table": "members", "rows_returned": 1500, "contains_pii": True},
        {"timestamp": "2026-12-24T09:08:00+09:00", "event_type": "peer_egress_relay", "host": "peer-02"},
    ]


def test_license_is_official_apache_2_0_with_appendix():
    text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    for key in ("contributory", "service marks", "defend, and hold each Contributor harmless",
                "END OF TERMS AND CONDITIONS", "APPENDIX: How to apply the Apache License"):
        assert key in text, key
    assert "For the purposes of this License, Derivative Works" not in text


def test_damage_checklist_legal_citations():
    rep = estimate_damage(_events())
    text = json.dumps(rep.legal_notification_checklist, ensure_ascii=False)
    assert "제34조 제1항·제3항" not in text
    assert "개인정보 보호법 제34조 제1항(통지)·제4항(신고), 시행령 제39조·제40조(72시간 이내)" in text
    assert "알게 된 때부터 24시간 이내(과기정통부장관 또는 KISA)" in text
    assert "정보통신서비스 제공자" in text and "의제" in text
    assert "시행령 제40조 제1항 단서" in text
    assert "시행령 제39조의2·제39조의3" in text
    assert "제48조의3 제4항(2026. 3. 31. 신설)" in text
    assert "신용정보법 제39조의4" in text and "금융위원회등" in text
    assert all("[외부 변호사 최종 확인 필요]" in c["status"] for c in rep.legal_notification_checklist)
    assert rep.regulatory_fine_estimate == ""


def test_evidence_level_wording_is_technical_only():
    rep = estimate_damage(_events())
    assert rep.evidence_level == "기술 로그상 확정(법적 확정 아님)"
    assert rep.three_point_estimates["T+72h"]["evidence_level"] == "기술 로그상 확정(법적 확정 아님)"


def test_deception_masks_query_secrets_and_splits_path(tmp_path: Path):
    log = tmp_path / "d.jsonl"
    sensor = Layer1DeceptionSensor(ROOT / "artex-shield/config/deception.example.yaml", log)
    rec = sensor.handle_request(src_ip="127.0.0.1", method="GET",
                                path=DECOY + "?id=1&token=abcSECRET&Password=p%40ss&api_key=k123&page=2",
                                user_agent="ua")
    assert rec["event_type"] == "deception_hit"
    assert rec["path"] == DECOY
    q = rec["query_masked"]
    for secret in ("abcSECRET", "p%40ss", "k123"):
        assert secret not in q
    assert "id=1" in q and "page=2" in q
    logged = log.read_text(encoding="utf-8")
    assert "abcSECRET" not in logged and "k123" not in logged
    assert mask_sensitive_params("session=xyz&cookie=c1") == "session=[REDACTED]&cookie=[REDACTED]"


def test_deception_response_fixed_404_and_body_capped(tmp_path: Path):
    cfg = tmp_path / "cfg.yaml"
    cfg.write_text("response_status: 200\nresponse_body: \"" + "A" * 2000 + "\"\ndecoy_paths:\n  - " + DECOY + "\n",
                   encoding="utf-8")
    sensor = Layer1DeceptionSensor(cfg, tmp_path / "d.jsonl")
    assert sensor.response_status == 404
    assert len(sensor.response_body.encode("utf-8")) <= 512
    rec = sensor.handle_request(src_ip="127.0.0.1", method="GET", path=DECOY)
    assert rec["response_status"] == 404


def test_http_server_access_log_masks_query(tmp_path: Path):
    import urllib.request
    from deception.http_server import DeceptionHTTPServer
    access = tmp_path / "access.jsonl"
    sensor = Layer1DeceptionSensor(ROOT / "artex-shield/config/deception.example.yaml", tmp_path / "d.jsonl")
    srv = DeceptionHTTPServer(sensor, access).start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{srv.port}{DECOY}?token=TOPSECRET1&x=1", timeout=5) as r:
            assert r.status == 404
    except urllib.error.HTTPError as e:
        assert e.code == 404
    finally:
        srv.stop()
    text = access.read_text(encoding="utf-8")
    assert "TOPSECRET1" not in text
    assert "[REDACTED]" in text


def test_smallbiz_over_10000_marked_non_legal():
    res = evaluate_smallbiz_qa({"customer_records_band": "over_10000", "exposure_scope": "db_or_admin"})
    label = res.affected_range_label if hasattr(res, "affected_range_label") else res["affected_range_label"]
    assert "법적 신고 기준과 무관한 참고 구간" in label
    res2 = evaluate_smallbiz_qa({"customer_records_band": "under_100", "exposure_scope": "db_or_admin"})
    label2 = res2.affected_range_label if hasattr(res2, "affected_range_label") else res2["affected_range_label"]
    assert "법적 신고 기준과 무관한 참고 구간" not in label2


def test_docs_legal_wording():
    sec = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "요청 바디 원문은 저장하지 않고 4KB 상한 기준 길이·SHA-256 해시 메타데이터만 기록" in sec
    for f in ("SECURITY.md", "README.md", "README.en.md"):
        txt = (ROOT / f).read_text(encoding="utf-8")
        assert "src_ip" in txt, f
    assert "제21조" in sec and "[외부 변호사 최종 확인 필요]" in sec
    notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
    assert "코드는 복제하지 않았습니다" in notice and "제휴 관계는 없습니다" in notice
    assert "simadeit" in notice
    ko = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "오탐/미탐" in ko and "공식 증빙" in ko and "손해사정" in ko and "영문" in ko
    en = (ROOT / "README.en.md").read_text(encoding="utf-8")
    assert "not legal or loss-adjusting advice" in en and "English" in en and "LICENSE" in en
