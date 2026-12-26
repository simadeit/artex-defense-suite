"""v0.5.0 외부 파일럿 Week 1 내부 패키징 통합·보안 테스트."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import threading
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

from artex_shield.dashboard import (  # noqa: E402
    SHADOW_DASHBOARD_HTML,
    TRUST_BAR_BADGE,
    make_shadow_dashboard_server,
)
from artex_shield.health_report import (  # noqa: E402
    LEGAL_DISCLAIMER,
    RULE_PLAIN_TRANSLATIONS,
    run_audit_once,
    translate_rule,
)

IPV4_RE = re.compile(r'\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b')


def _http_get(url: str):
    req = urllib.request.Request(url, method='GET')
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status, dict(resp.headers), resp.read()


def test_version_sync_pass_and_mismatch_detection(tmp_path: Path):
    script = ROOT / 'tools' / 'check_version_sync.py'
    ok = subprocess.run([sys.executable, str(script), '--tag', 'v0.5.0'], capture_output=True, text=True, check=False)
    assert ok.returncode == 0, ok.stderr
    assert '0.5.0' in ok.stdout

    bad_tag = subprocess.run([sys.executable, str(script), '--tag', 'v0.4.0'], capture_output=True, text=True, check=False)
    assert bad_tag.returncode == 1
    assert '일치하지 않습니다' in bad_tag.stderr

    # 불일치 임시 저장소 검증
    (tmp_path / 'rust' / 'artex-log-matcher').mkdir(parents=True)
    (tmp_path / 'rust' / 'leakledger-rs').mkdir(parents=True)
    (tmp_path / 'artex_shield').mkdir(parents=True)
    (tmp_path / 'rust' / 'artex-log-matcher' / 'Cargo.toml').write_text('version = "0.5.0"\n', encoding='utf-8')
    (tmp_path / 'rust' / 'leakledger-rs' / 'Cargo.toml').write_text('version = "0.4.0"\n', encoding='utf-8')
    (tmp_path / 'pyproject.toml').write_text('version = "0.5.0"\n', encoding='utf-8')
    (tmp_path / 'artex_shield' / '__init__.py').write_text('__version__ = "0.5.0"\n', encoding='utf-8')
    bad_repo = subprocess.run([sys.executable, str(script), '--root', str(tmp_path)], capture_output=True, text=True, check=False)
    assert bad_repo.returncode == 1
    assert '불일치' in bad_repo.stderr


def test_audit_once_generates_a4_html_and_zero_leakage_json(tmp_path: Path):
    log_file = tmp_path / 'sample.jsonl'
    rows = [
        json.dumps({
            'event_type': 'process_exec',
            'approved': 'false',
            'timestamp': '2026-12-25T10:00:00Z',
            'actor': 'ops@secret-corp.example',
            'target': '/var/www/html/shell.php',
            'host': 'secret-corp-prod-01.internal',
            'src_ip': '203.0.113.77',
            'command': 'curl -H "Authorization: Bearer SuperSecretToken9999" /etc/shadow',
        }),
        '{corrupted-json-line-for-log-gap',
    ]
    log_file.write_text('\n'.join(rows) + '\n', encoding='utf-8')
    out_html = tmp_path / 'report.html'
    out_json = tmp_path / 'report.json'

    rep = run_audit_once(
        log_file,
        fmt='normalized',
        out_html=out_html,
        out_json=out_json,
        target_label='Self-Operated Sample (Masked)',
        engine='python',
    )
    assert out_html.exists() and out_json.exists()
    html_text = out_html.read_text(encoding='utf-8')
    json_text = out_json.read_text(encoding='utf-8')

    # 필수 구성 요소 검증
    assert 'ARTEX Shield Security Health Check' in html_text
    assert '외부 전송 0B · 프로덕션 영향 0건' in html_text
    assert '@media print' in html_text
    assert '익명화 Diff 미리보기' in html_text
    assert '최종 출력물 평문 IP 0건 검증 PASS' in html_text
    assert LEGAL_DISCLAIMER in html_text
    assert rep['metrics']['log_gap_count'] >= 1
    assert rep['metrics']['log_gap_ratio_pct'] > 0
    assert len(rep['checklist_3']) == 3

    # 프라이버시 불변식: 평문 IP·호스트·이메일·토큰·외부 URL 0건
    for blob in (html_text, json_text):
        assert IPV4_RE.findall(blob) == []
        assert '203.0.113.77' not in blob
        assert 'secret-corp-prod-01.internal' not in blob
        assert 'ops@secret-corp.example' not in blob
        assert 'SuperSecretToken9999' not in blob
        assert 'http://' not in blob and 'https://' not in blob


def test_dashboard_onboarding_ux_demo_toggle_heartbeat_and_translations(tmp_path: Path):
    srv = make_shadow_dashboard_server(host='127.0.0.1', port=0)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    base = f'http://127.0.0.1:{port}'
    try:
        code, headers, body = _http_get(f'{base}/')
        assert code == 200
        assert headers.get('X-Content-Type-Options') == 'nosniff'
        assert headers.get('X-Frame-Options') == 'DENY'
        assert 'Content-Security-Policy' in headers
        html_text = body.decode('utf-8')
        assert TRUST_BAR_BADGE in html_text
        assert '[샘플 공격 체인 체험]' in html_text
        assert 'DEMO MODE' in html_text
        assert '정상 감시 중' in html_text
        assert 'docker compose down -v' in html_text
        assert 'box-shadow' not in SHADOW_DASHBOARD_HTML
        assert 'backdrop-filter' not in SHADOW_DASHBOARD_HTML

        # 0건 상태 라이브 하트비트 확인
        code, _, s_body = _http_get(f'{base}/api/summary')
        assert code == 200
        s_doc = json.loads(s_body.decode('utf-8'))
        assert s_doc['demo_mode'] is False
        assert s_doc['heartbeat']['status'] == 'healthy'
        assert s_doc['heartbeat']['outbound_bytes'] == 0
        assert s_doc['trust_badge'] == TRUST_BAR_BADGE

        # DEMO 토글 API 확인 (R19 + CORR-G04 + log_gap + 평문 번역)
        code, _, d_body = _http_get(f'{base}/api/alerts?demo=1')
        assert code == 200
        d_doc = json.loads(d_body.decode('utf-8'))
        assert d_doc['demo_mode'] is True
        rids = {a['rule_id'] for a in d_doc['alerts']}
        assert {'R19', 'CORR-G04', 'LOG_GAP'}.issubset(rids)
        for a in d_doc['alerts']:
            assert a.get('plain_ko')
            assert a.get('plain_en')
            assert a.get('recommended_check')

        code, _, sc_body = _http_get(f'{base}/api/demo/scenario')
        assert code == 200
        assert json.loads(sc_body.decode('utf-8'))['demo_mode'] is True
    finally:
        srv.shutdown()
        srv.server_close()

    # 모든 주요 룰 코드 번역 존재 확인
    for rid in ('R01', 'R03', 'R19', 'R25', 'CORR-G04', 'log_gap'):
        tr = translate_rule(rid)
        assert tr['ko'] and tr['en'] and tr['check']
    assert len(RULE_PLAIN_TRANSLATIONS) >= 28


def test_pilot_docs_and_readme_invariants():
    readme = (ROOT / 'README.md').read_text(encoding='utf-8')
    qs = (ROOT / 'docs' / 'QUICKSTART_DOCKER.md').read_text(encoding='utf-8')
    bench = (ROOT / 'docs' / 'BENCHMARKS.md').read_text(encoding='utf-8')
    notice = (ROOT / 'docs' / 'PILOT_NOTICE.md').read_text(encoding='utf-8')

    for doc in (readme, qs):
        assert TRUST_BAR_BADGE in doc
        assert '--network=none' in doc
        assert 'docker compose down -v' in doc

    assert '47,505.9 lps' in bench
    assert '86.7%' in bench
    assert 'Self-Operated Sample (Masked)' in bench
    assert 'Zenodo' in bench
    assert 'wodybody' not in bench.lower()

    # 2026-12-26 내부 법무 재검토(조건부 통과) 반영: 차단 표식 대신 상시 일반 면책 문구로 전환
    assert '[외부 변호사 최종 확인 필요]' not in notice
    assert '정보 제공 목적의 일반 고지이며 개별 법률 자문이 아닙니다' in notice
    assert '자체 법무' in notice
    assert '제48조의3' in notice and '24시간' in notice
    assert '제34조' in notice and '72시간' in notice
    assert '즉시 파기' in notice
    assert 'wodybody' not in notice.lower()
