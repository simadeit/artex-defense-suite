"""ARTEX-Shield 로컬 탐지 결과·피해추정 웹 대시보드 (127.0.0.1 바인딩 전용, 읽기 전용).

- 표준 라이브러리만 사용, 외부 CDN·폰트·스크립트 0건.
- 샌드박스 랩/탐지 CLI가 저장한 리포트(JSON)를 읽어 표시한다.
- 보안 헤더(CSP, nosniff, X-Frame-Options DENY) 적용, 화면 렌더링은 textContent 기반.
"""

from __future__ import annotations

import json
import os
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}

HTML = r"""<!doctype html>
<html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>ARTEX-Shield 로컬 대시보드</title>
<style>
 body{margin:0;font-family:system-ui,-apple-system,"Apple SD Gothic Neo","Malgun Gothic",sans-serif;background:#f4f6fa;color:#17202a}
 header{background:#0f172a;color:#fff;padding:18px 24px} header h1{margin:0;font-size:20px} header p{margin:4px 0 0;font-size:13px;color:#cbd5e1}
 main{max-width:1100px;margin:18px auto;padding:0 16px 40px;display:grid;gap:16px}
 .cards{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}
 .card{background:#fff;border:1px solid #dde3ea;border-radius:12px;padding:16px}
 .card .l{font-size:12px;color:#5b6b7b}.card .v{font-size:26px;font-weight:700}
 table{width:100%;border-collapse:collapse;font-size:13px} th,td{border-bottom:1px solid #e5e9f0;padding:6px 8px;text-align:left;vertical-align:top}
 th{background:#f8fafc} .ok{color:#15803d;font-weight:700}.bad{color:#b91c1c;font-weight:700}
 .hitl{background:#fef3c7;color:#92400e;border-radius:10px;padding:1px 7px;font-size:12px} #alerts th:last-child,#alerts td:last-child{white-space:nowrap}
 .notice{background:#fffbeb;border:1px solid #f59e0b;color:#78350f;padding:10px 14px;border-radius:8px;font-size:13px}
 .scroll{overflow-x:auto}
 @media(max-width:720px){.cards{grid-template-columns:1fr 1fr}}
</style></head>
<body>
<header><h1>ARTEX-Shield 로컬 대시보드</h1><p>127.0.0.1 전용 · 읽기 전용 · 외부 통신 0건 · 파괴적 대응은 항상 사람 승인(HITL) 필요</p></header>
<main>
 <div id="empty" class="notice" hidden>표시할 리포트가 없습니다. 먼저 <code>python3 -m artex_shield lab</code> 또는 <code>detect</code>를 실행하세요.</div>
 <section class="cards">
  <div class="card"><div class="l">경보 수</div><div class="v" id="c-alerts">-</div></div>
  <div class="card"><div class="l">기대 룰 탐지율</div><div class="v" id="c-rate">-</div></div>
  <div class="card"><div class="l">증거 수준</div><div class="v" id="c-evid">-</div></div>
  <div class="card"><div class="l">확정 노출 행 수</div><div class="v" id="c-rows">-</div></div>
 </section>
 <section class="card"><h2>검증 체크</h2><div id="checks" class="scroll"></div></section>
 <section class="card"><h2>탐지 경보</h2><div class="scroll"><table id="alerts"><thead><tr><th>룰</th><th>등급</th><th>출발지</th><th>호스트</th><th>근거</th><th>권고</th><th>HITL</th></tr></thead><tbody></tbody></table></div></section>
 <section class="card"><h2>6단계 피해규모 추정</h2><div id="damage"></div>
  <div class="notice" style="margin-top:10px">과징금 산정: (공란 유지) · 법정 신고·통지 요건은 [외부 변호사 최종 확인 필요]</div></section>
</main>
<script>
function td(tr, text, cls){var c=document.createElement('td');c.textContent=text==null?'':String(text);if(cls)c.className=cls;tr.appendChild(c);}
fetch('/api/report').then(r=>r.json()).then(function(d){
 if(!d.available){document.getElementById('empty').hidden=false;return;}
 var alerts=d.alerts||[], dmg=d.damage_report||{}, s=(d.steps&&d.steps['3_detection'])||d.summary||{};
 document.getElementById('c-alerts').textContent=alerts.length;
 document.getElementById('c-rate').textContent=(s.detection_rate_percent!=null?s.detection_rate_percent+'%':'-');
 document.getElementById('c-evid').textContent=dmg.evidence_level||'-';
 document.getElementById('c-rows').textContent=(dmg.confirmed_rows_exposed!=null?Number(dmg.confirmed_rows_exposed).toLocaleString():'-');
 var ck=document.getElementById('checks');
 if(d.checks){var ul=document.createElement('ul');Object.keys(d.checks).forEach(function(k){var li=document.createElement('li');li.textContent=k+': '+(d.checks[k]?'PASS':'FAIL');li.className=d.checks[k]?'ok':'bad';ul.appendChild(li);});ck.appendChild(ul);}
 else ck.textContent='체크 정보 없음';
 var tb=document.querySelector('#alerts tbody');
 alerts.forEach(function(a){var tr=document.createElement('tr');td(tr,a.rule_id);td(tr,a.level);td(tr,a.src_ip);td(tr,a.host);td(tr,a.evidence_summary);td(tr,a.recommended_action);td(tr,a.requires_hitl?'HITL 필수':'알림','');if(a.requires_hitl)tr.lastChild.firstChild;tb.appendChild(tr);});
 var dm=document.getElementById('damage');
 [['최초 침해 시점',dmg.earliest_compromise_at],['침해 계정',(dmg.compromised_accounts||[]).join(', ')],['영향 호스트',(dmg.affected_hosts||[]).join(', ')],
  ['확정 노출 / 상한 추정',(dmg.confirmed_rows_exposed||0)+'행 / 최대 '+(dmg.estimated_rows_upper_bound||0)+'행']].forEach(function(p){var el=document.createElement('p');el.textContent=p[0]+': '+(p[1]||'-');dm.appendChild(el);});
 var ul2=document.createElement('ul');(dmg.legal_notification_checklist||[]).forEach(function(i){var li=document.createElement('li');li.textContent=i.item+' — '+i.status;ul2.appendChild(li);});dm.appendChild(ul2);
}).catch(function(){document.getElementById('empty').hidden=false;});
</script>
</body></html>
"""


def load_report(report_path: Path | None) -> dict[str, Any]:
    if report_path and Path(report_path).exists():
        data = json.loads(Path(report_path).read_text(encoding="utf-8"))
        data["available"] = True
        data["source"] = str(report_path)
        return data
    return {"available": False}


def _container_bind_allowed() -> bool:
    """컨테이너 내부 바인딩 예외: 환경변수 ARTEX_ALLOW_CONTAINER_BIND=1 일 때만 허용.
    이 경우에도 호스트 공개는 compose의 127.0.0.1 포트 게시로 루프백에 제한한다."""
    return os.environ.get("ARTEX_ALLOW_CONTAINER_BIND") == "1"


def make_dashboard_server(report_path: Path | None, host: str = "127.0.0.1", port: int = 8770) -> ThreadingHTTPServer:
    if host not in LOOPBACK_HOSTS and not _container_bind_allowed():
        raise ValueError(f"대시보드는 루프백(127.0.0.1)에만 바인딩할 수 있습니다: {host!r}")
    html = HTML.encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        server_version = "ARTEXShield"
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, code: int, body: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path in ("/", "/index.html"):
                self._send(HTTPStatus.OK, html, "text/html; charset=utf-8")
            elif path == "/health":
                self._send(HTTPStatus.OK, b'{"status":"ok","service":"artex-shield-dashboard","binding":"loopback-only"}', "application/json")
            elif path == "/api/report":
                body = json.dumps(load_report(report_path), ensure_ascii=False).encode("utf-8")
                self._send(HTTPStatus.OK, body, "application/json; charset=utf-8")
            elif path == "/favicon.ico":
                self._send(HTTPStatus.NO_CONTENT, b"", "image/x-icon")
            else:
                self._send(HTTPStatus.NOT_FOUND, b'{"error":"not_found"}', "application/json")

    return ThreadingHTTPServer((host, port), Handler)


def serve_dashboard(report_path: Path | None, host: str = "127.0.0.1", port: int = 8770) -> None:
    server = make_dashboard_server(report_path, host, port)
    print(f"ARTEX-Shield 대시보드 실행 중: http://{host}:{server.server_address[1]} (루프백 전용 · 종료: Ctrl+C)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
