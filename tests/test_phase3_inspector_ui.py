"""Phase 3 DFIR Inspector Drawer & 방향성 공격 체인 그래프 UI 검증 테스트."""

from __future__ import annotations

import json
import re
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "artex-shield") not in sys.path:
    sys.path.insert(0, str(ROOT / "artex-shield"))

from dashboard.server import (  # noqa: E402
    FORBIDDEN_DFIR_KEYS,
    HTML,
    STANDARD_DISCLAIMER,
    make_dashboard_server,
)


def _start_server(report_path: Path | None, dfir_graph_path: Path | None = None):
    srv = make_dashboard_server(report_path, host="127.0.0.1", port=0, dfir_graph_path=dfir_graph_path)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}"


def _get_json(url: str) -> tuple[int, dict, dict]:
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            return resp.status, dict(resp.headers), json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), json.loads(exc.read().decode("utf-8"))


def _walk_keys(obj) -> set[str]:
    keys: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            keys.add(k)
            keys.update(_walk_keys(v))
    elif isinstance(obj, list):
        for item in obj:
            keys.update(_walk_keys(item))
    return keys


def test_html_zero_external_urls_and_cdo_flat_dark():
    """외부 CDN/폰트/라이브러리 URL 0건 및 Flat Dark(글로우·블러·물리 흔들림 금지) 준수."""
    urls = re.findall(r"https?://[^\s\'\"<>]+", HTML, re.IGNORECASE)
    # W3C SVG XML 네임스페이스 URI 외 외부 URL 0건
    external_urls = [u for u in urls if u != "http://www.w3.org/2000/svg"]
    assert external_urls == []
    assert "backdrop-filter" not in HTML
    assert "filter:blur" not in HTML.replace(" ", "")
    assert "box-shadow" not in HTML
    assert "requestAnimationFrame" not in HTML

    # Inspector Drawer 필수 요소
    assert 'id="inspector-drawer"' in HTML
    assert "타임라인 &amp; 증거" in HTML
    assert "공격 체인 그래프" in HTML
    assert 'id="ins-gap-banner"' in HTML
    assert STANDARD_DISCLAIMER in HTML


def test_api_dfir_graph_default_and_log_gap(tmp_path: Path):
    """GET /api/dfir/graph 기본(verified) 및 log_gap 시나리오(추정 강등) 검증."""
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"alerts": []}), encoding="utf-8")
    srv, base = _start_server(report)
    try:
        status, headers, data = _get_json(f"{base}/api/dfir/graph")
        assert status == 200
        assert headers.get("X-Content-Type-Options") == "nosniff"
        assert headers.get("X-Frame-Options") == "DENY"
        assert "Content-Security-Policy" in headers
        assert data["schema_version"] == "dfir-inspector-graph.v1"
        assert data["disclaimer"] == STANDARD_DISCLAIMER
        assert data["evidence_status"]["has_log_gap"] is False
        assert data["evidence_status"]["chain_integrity"] == "verified"
        assert len(data["attack_chain_graph"]["nodes"]) >= 10
        assert len(data["attack_chain_graph"]["edges"]) >= 10
        assert not (_walk_keys(data) & FORBIDDEN_DFIR_KEYS)

        status_g, _, data_g = _get_json(f"{base}/api/dfir/graph?scenario=log-gap")
        assert status_g == 200
        assert data_g["evidence_status"]["has_log_gap"] is True
        assert data_g["evidence_status"]["evidence_level"] == "추정"
        assert data_g["evidence_status"]["dropped_events_count"] == 37
        gap_edges = [e for e in data_g["attack_chain_graph"]["edges"] if e.get("is_gap_inferred")]
        assert len(gap_edges) >= 2
        assert data_g["disclaimer"] == STANDARD_DISCLAIMER
    finally:
        srv.shutdown()
        srv.server_close()


def test_api_inspector_alert_matching_and_log_gap_downgrade(tmp_path: Path):
    """GET /api/inspector/<alert_id> 정상 경보, log_gap 경보 강등, 잘못된 ID 차단 검증."""
    report = tmp_path / "report.json"
    report.write_text(
        json.dumps(
            {
                "alerts": [
                    {
                        "alert_id": "al-000001-5a17c0de",
                        "rule_id": "R18",
                        "level": "high",
                        "src_ip_anon": "203.0.113.0/24",
                        "host": "app-01",
                        "timestamp_utc": "2026-12-24T01:07:00Z",
                        "evidence_summary": "런타임 비밀 파일 접근 후 대량 DB 조회",
                        "requires_hitl": True,
                    },
                    {
                        "alert_id": "al-gap-0001",
                        "rule_id": "R19",
                        "level": "critical",
                        "src_ip_anon": "198.51.100.0/24",
                        "host": "web-02",
                        "timestamp_utc": "2026-12-24T01:13:00Z",
                        "evidence_summary": "웹루트 웹셸 기록 + 큐 드롭 발생",
                        "has_log_gap": True,
                        "dropped_events_count": 12,
                        "requires_hitl": True,
                    },
                ]
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    srv, base = _start_server(report)
    try:
        st1, _, p1 = _get_json(f"{base}/api/inspector/al-000001-5a17c0de")
        assert st1 == 200
        assert p1["found"] is True
        assert p1["alert"]["rule_id"] == "R18"
        assert p1["alert"]["bundle_id"].startswith("snapshot_")
        assert p1["evidence_status"]["chain_integrity"] == "verified"
        assert p1["evidence_status"]["has_log_gap"] is False
        assert p1["disclaimer"] == STANDARD_DISCLAIMER
        assert len(p1["timeline"]) >= 1
        assert len(p1["attack_chain_graph"]["nodes"]) >= 2

        st2, _, p2 = _get_json(f"{base}/api/inspector/al-gap-0001?scenario=log-gap")
        assert st2 == 200
        assert p2["evidence_status"]["has_log_gap"] is True
        assert p2["evidence_status"]["evidence_level"] == "추정"
        assert p2["evidence_status"]["dropped_events_count"] >= 12
        assert p2["disclaimer"] == STANDARD_DISCLAIMER

        st_missing, _, p_miss = _get_json(f"{base}/api/inspector/nonexistent-alert-999")
        assert st_missing == 404
        assert p_miss["found"] is False

        st_bad, _, _ = _get_json(f"{base}/api/inspector/..%2Fetc%2Fpasswd")
        assert st_bad == 400
    finally:
        srv.shutdown()
        srv.server_close()


def test_forbidden_fields_stripped_and_fine_estimate_blank(tmp_path: Path):
    """금전 피해액·과태료·법정 신고의무 단정 필드가 API 응답에서 완전히 제거된다."""
    poisoned_graph = tmp_path / "poisoned.json"
    poisoned_graph.write_text(
        json.dumps(
            {
                "schema_version": "dfir-inspector-graph.v1",
                "estimated_financial_loss": "500,000,000 KRW",
                "fine_amount": 30000000,
                "mandatory_reporting": True,
                "reporting_deadline": "24h",
                "damage_scope": {
                    "confirmed_rows_exposed": 100,
                    "regulatory_fine_estimate": "최대 매출액 3%",
                    "legal_verdict": "위반 확정",
                },
                "evidence_status": {
                    "evidence_level": "확정",
                    "has_log_gap": False,
                    "dropped_events_count": 5,
                    "chain_integrity": "verified",
                },
                "attack_chain_graph": {"nodes": [], "edges": []},
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    srv, base = _start_server(None, dfir_graph_path=poisoned_graph)
    try:
        st, _, data = _get_json(f"{base}/api/dfir/graph")
        assert st == 200
        present_keys = _walk_keys(data)
        assert not (present_keys & FORBIDDEN_DFIR_KEYS)
        assert data["damage_scope"]["regulatory_fine_estimate"] == ""
        # dropped_events_count=5 이므로 evidence_level이 강제로 '추정'으로 강등되어야 함
        assert data["evidence_status"]["has_log_gap"] is True
        assert data["evidence_status"]["evidence_level"] == "추정"
        assert data["disclaimer"] == STANDARD_DISCLAIMER
    finally:
        srv.shutdown()
        srv.server_close()


def test_graph_initial_fit_to_view_and_label_layout():
    """CDO 1턴 심사 보완: 그래프 탭 초기 Fit-to-View, 맞춤(Fit) 버튼, 노드 텍스트 말줄임, 엣지 라벨 레이어 간 배치."""
    assert 'id="g-zoom-fit"' in HTML
    assert "맞춤(Fit)" in HTML
    assert "preserveAspectRatio:'xMidYMid meet'" in HTML
    assert "var GRAPH_FIT=true;" in HTML
    assert "svg.getBBox()" in HTML
    assert "getComputedTextLength()" in HTML
    assert "corridors" in HTML
    assert "g-zoom-fit').addEventListener" in HTML
