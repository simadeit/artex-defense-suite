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
 :root{--canvas:#000000;--surface:#0D1014;--surface2:#16181C;--line:#2F3336;--ink:#F5F5F7;--sub:#8B98A5;--accent:#38BDF8;
       --crit:#EF4444;--high:#F97316;--med:#FBBF24;--low:#8B98A5;--pass:#4ADE80;
       --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace}
 *{box-sizing:border-box}
 html,body{max-width:100%}
 body{margin:0;font-family:system-ui,-apple-system,"Apple SD Gothic Neo","Malgun Gothic","Noto Sans KR",sans-serif;background:var(--canvas);color:var(--ink);font-size:14px;line-height:1.5}
 .mono,.pill,.sev,.hitl,.kpi .v,.kv dd,code,#checks-grid,.chip{font-family:var(--mono);font-variant-numeric:tabular-nums}
 .wrap{max-width:1200px;margin:0 auto;padding:0 20px}
 .vh{position:absolute!important;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
 header{background:var(--canvas);border-bottom:1px solid var(--line)}
 header .bar{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;padding-top:14px;padding-bottom:14px}
 .brand{display:flex;align-items:center;gap:12px;flex-wrap:wrap;min-width:0}
 header h1{margin:0;font-size:20px;font-weight:700;letter-spacing:-0.2px}
 .pill{display:inline-block;border:1px solid var(--line);background:var(--surface);color:var(--sub);font-size:11px;letter-spacing:0.04em;padding:3px 8px;border-radius:3px;white-space:nowrap}
 .evid{font-size:12px;color:var(--sub);border-left:3px solid var(--accent);padding:2px 0 2px 10px}
 .evid strong{color:var(--ink);font-weight:600}
 main{padding-top:18px;padding-bottom:32px;display:grid;gap:22px}
 h2{margin:0 0 10px;font-size:16px;font-weight:700}
 section{min-width:0}

 .kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));border-top:1px solid var(--line);border-bottom:1px solid var(--line)}
 .kpi{padding:14px 18px;border-left:1px solid var(--line);min-width:0}
 .kpi:first-child{border-left:none;padding-left:0}
 .kpi .l{font-size:12px;color:var(--sub)}
 .kpi .v{font-size:30px;font-weight:700;line-height:1.2;margin-top:2px;white-space:nowrap}
 .kpi.crit .v{color:var(--crit)}

 .sec-head{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:10px}
 .sec-head h2{margin:0}
 .filters{display:flex;gap:6px;flex-wrap:wrap}
 .chip{background:var(--surface);color:var(--sub);border:1px solid var(--line);border-radius:3px;padding:4px 10px;font-size:12px;cursor:pointer;min-height:32px}
 .chip:hover{color:var(--ink)}
 .chip[aria-pressed="true"]{color:var(--ink);border-color:var(--ink);background:var(--surface2)}
 .chip:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
 .scroll{overflow-x:auto;max-width:100%}
 table{width:100%;min-width:1040px;border-collapse:collapse;font-size:13px}
 th,td{border-bottom:1px solid var(--line);padding:8px 10px;text-align:left;vertical-align:top}
 th{background:var(--surface);color:var(--sub);font-weight:600;font-size:12px;white-space:nowrap}
 td.rid{font-family:var(--mono);font-variant-numeric:tabular-nums;white-space:nowrap;color:var(--ink)}
 td.ip,td.host{font-family:var(--mono);font-variant-numeric:tabular-nums;white-space:nowrap;color:var(--sub)}
 .sev{display:inline-block;min-width:72px;text-align:center;border:1px solid currentColor;border-radius:3px;padding:0 6px;font-size:11px;font-weight:700;letter-spacing:0.04em;white-space:nowrap}
 .sev.critical{color:var(--crit)} .sev.high{color:var(--high)} .sev.medium{color:var(--med)} .sev.low{color:var(--low)} .sev.other{color:var(--sub)}
 .hitl{display:inline-block;border:1px solid var(--crit);color:var(--crit);background:transparent;border-radius:3px;padding:0 7px;font-size:11px;font-weight:700;white-space:nowrap}
 .info{color:var(--sub);font-size:12px;white-space:nowrap}
 #alerts th:last-child,#alerts td:last-child{white-space:nowrap}
 tr.critical td:first-child{border-left:3px solid var(--crit)}

 details.checks{border-top:1px solid var(--line);border-bottom:1px solid var(--line)}
 details.checks summary{cursor:pointer;padding:10px 0;list-style:none;display:flex;align-items:center;gap:10px;font-weight:700;font-size:15px}
 details.checks summary::-webkit-details-marker{display:none}
 details.checks summary::before{content:"+";font-family:var(--mono);color:var(--sub);width:12px}
 details.checks[open] summary::before{content:"\2212"}
 #checks-sum.ok{color:var(--pass)} #checks-sum.bad{color:var(--crit)}
 #checks-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:0 16px;padding:0 0 10px 22px;font-size:12px}
 #checks-grid div{padding:4px 0;border-top:1px solid var(--surface2);overflow-wrap:anywhere}
 .ok{color:var(--pass);font-weight:700}.bad{color:var(--crit);font-weight:700}

 .kv{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));border-top:1px solid var(--line);margin:0 0 14px}
 .kv div{padding:10px 14px;border-bottom:1px solid var(--line);min-width:0}
 .kv div:nth-child(odd){padding-left:0;border-right:1px solid var(--line)}
 .kv dt{font-size:12px;color:var(--sub);margin:0}
 .kv dd{margin:2px 0 0;font-size:14px;color:var(--ink);overflow-wrap:anywhere}
 #legal-list{margin:6px 0 0;padding-left:18px;font-size:13px;color:var(--sub)}
 #legal-list li{padding:2px 0}
 .notice{background:var(--surface);border:1px solid var(--line);border-left:3px solid var(--med);color:var(--ink);padding:10px 14px;border-radius:0;font-size:13px}
 footer.legal{border-top:1px solid var(--line);background:var(--surface);color:var(--sub);font-size:12px;padding:14px 0 18px}
 footer.legal p{margin:0}
 @media(max-width:900px){#checks-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
 @media(max-width:600px){
   .wrap{padding:0 16px}
   .kpis{grid-template-columns:repeat(2,minmax(0,1fr))}
   .kpi{padding:12px 10px}
   .kpi:nth-child(odd){border-left:none;padding-left:0}
   .kpi:nth-child(n+3){border-top:1px solid var(--line)}
   .kpi .v{font-size:26px}
   .kv{grid-template-columns:1fr}
   .kv div:nth-child(odd){border-right:none}
   .kv div{padding-left:0}
   #checks-grid{grid-template-columns:1fr;padding-left:0}
 }
</style></head>
<body>
<header><div class="wrap bar">
 <div class="brand"><h1>ARTEX Shield</h1><span class="pill">127.0.0.1 · READ-ONLY · HITL ENFORCED</span><span class="vh">ARTEX-Shield 로컬 대시보드</span></div>
 <div class="evid" id="evid-strip">증거 수준: <strong id="c-evid">-</strong></div>
</div></header>
<main class="wrap">
 <div id="empty" class="notice" hidden>표시할 리포트가 없습니다. 먼저 <code>python3 -m artex_shield lab</code> 또는 <code>detect</code>를 실행하세요.</div>
 <section class="kpis" aria-label="요약 지표">
  <div class="kpi"><div class="l">전체 경보</div><div class="v" id="c-alerts">-</div></div>
  <div class="kpi crit"><div class="l">CRITICAL</div><div class="v" id="c-crit">-</div></div>
  <div class="kpi"><div class="l">기대 룰 탐지율</div><div class="v" id="c-rate">-</div></div>
  <div class="kpi"><div class="l">확정 노출 (행)</div><div class="v" id="c-rows">-</div></div>
 </section>
 <section id="sec-alerts">
  <div class="sec-head"><h2>탐지 경보</h2><div class="filters" id="filters" role="group" aria-label="심각도 필터"></div></div>
  <div class="scroll"><table id="alerts"><thead><tr><th>룰</th><th>등급</th><th>출발지</th><th>호스트</th><th>근거</th><th>권고</th><th>HITL</th></tr></thead><tbody></tbody></table></div>
 </section>
 <details class="checks" id="checks-box" open>
  <summary><span id="checks-sum">검증 체크</span></summary>
  <div id="checks"><div id="checks-grid"></div></div>
 </details>
 <section id="sec-damage"><h2>6단계 피해규모 추정</h2><div id="damage"></div>
  <div class="notice" style="margin-top:12px">과징금 산정: (공란 유지) · 법정 신고·통지 요건은 [외부 변호사 최종 확인 필요]</div></section>
</main>
<footer class="legal"><div class="wrap"><p>ARTEX-Shield 로컬 대시보드 · 127.0.0.1 전용 · 읽기 전용 · 외부 통신 0건 · 파괴적 대응은 항상 사람 승인(HITL) 필요</p></div></footer>
<script>
function td(tr, text, cls){var c=document.createElement('td');c.textContent=text==null?'':String(text);if(cls)c.className=cls;tr.appendChild(c);}
var ORDER={critical:0,high:1,medium:2,low:3};
function lvl(a){return String(a.level||'').toLowerCase();}
function rank(a){var l=lvl(a);return ORDER.hasOwnProperty(l)?ORDER[l]:9;}
var ALERTS=[], FILTER='all';
function renderAlerts(){
 var tb=document.querySelector('#alerts tbody');tb.textContent='';
 ALERTS.filter(function(a){return FILTER==='all'||lvl(a)===FILTER;}).forEach(function(a){
  var l=lvl(a), tr=document.createElement('tr');tr.className=l;
  td(tr,a.rule_id,'rid');
  var c=document.createElement('td');var b=document.createElement('span');b.className='sev '+(ORDER.hasOwnProperty(l)?l:'other');b.textContent=(l||'-').toUpperCase();c.appendChild(b);tr.appendChild(c);
  td(tr,a.src_ip,'ip');td(tr,a.host,'host');td(tr,a.evidence_summary);td(tr,a.recommended_action);
  var h=document.createElement('td');var s=document.createElement('span');
  if(a.requires_hitl){s.className='hitl';s.textContent='HITL 필수';}else{s.className='info';s.textContent='알림';}
  h.appendChild(s);tr.appendChild(h);
  tb.appendChild(tr);});
}
function renderFilters(){
 var f=document.getElementById('filters');f.textContent='';
 var counts={critical:0,high:0,medium:0,low:0};ALERTS.forEach(function(a){var l=lvl(a);if(counts.hasOwnProperty(l))counts[l]++;});
 [['all','전체',ALERTS.length],['critical','Critical',counts.critical],['high','High',counts.high],['medium','Medium',counts.medium],['low','Low',counts.low]].forEach(function(x){
  var b=document.createElement('button');b.type='button';b.className='chip';b.dataset.level=x[0];
  b.textContent=x[1]+' '+x[2];b.setAttribute('aria-pressed',FILTER===x[0]?'true':'false');
  b.addEventListener('click',function(){FILTER=x[0];renderFilters();renderAlerts();});
  f.appendChild(b);});
}
fetch('/api/report').then(r=>r.json()).then(function(d){
 if(!d.available){document.getElementById('empty').hidden=false;return;}
 var alerts=(d.alerts||[]).slice(), dmg=d.damage_report||{}, s=(d.steps&&d.steps['3_detection'])||d.summary||{};
 ALERTS=alerts.map(function(a,i){return {a:a,i:i};}).sort(function(x,y){return rank(x.a)-rank(y.a)||x.i-y.i;}).map(function(x){return x.a;});
 document.getElementById('c-alerts').textContent=alerts.length;
 document.getElementById('c-crit').textContent=alerts.filter(function(a){return lvl(a)==='critical';}).length;
 document.getElementById('c-rate').textContent=(s.detection_rate_percent!=null?s.detection_rate_percent+'%':'-');
 document.getElementById('c-evid').textContent=dmg.evidence_level||'-';
 document.getElementById('c-rows').textContent=(dmg.confirmed_rows_exposed!=null?Number(dmg.confirmed_rows_exposed).toLocaleString():'-');
 renderFilters();renderAlerts();
 var grid=document.getElementById('checks-grid'), sum=document.getElementById('checks-sum');
 if(d.checks){
  var keys=Object.keys(d.checks), pass=keys.filter(function(k){return d.checks[k];}).length;
  sum.textContent='검증 체크 '+pass+'/'+keys.length+(pass===keys.length?' PASS':' (FAIL '+(keys.length-pass)+')');
  sum.className=(pass===keys.length?'ok':'bad');
  keys.forEach(function(k){var it=document.createElement('div');var st=document.createElement('span');st.className=d.checks[k]?'ok':'bad';st.textContent=d.checks[k]?'PASS':'FAIL';it.appendChild(st);it.appendChild(document.createTextNode('  '+k));grid.appendChild(it);});
 } else { sum.textContent='검증 체크 · 체크 정보 없음'; }
 var dm=document.getElementById('damage');
 var dl=document.createElement('dl');dl.className='kv';
 [['최초 침해 시점',dmg.earliest_compromise_at],['침해 계정',(dmg.compromised_accounts||[]).join(', ')],['영향 호스트',(dmg.affected_hosts||[]).join(', ')],
  ['확정 노출 / 상한 추정',(dmg.confirmed_rows_exposed||0)+'행 / 최대 '+(dmg.estimated_rows_upper_bound||0)+'행']].forEach(function(p){
   var w=document.createElement('div');var dt=document.createElement('dt');dt.textContent=p[0];var dd=document.createElement('dd');dd.textContent=(p[1]||'-');w.appendChild(dt);w.appendChild(dd);dl.appendChild(w);});
 dm.appendChild(dl);
 var ul2=document.createElement('ul');ul2.id='legal-list';(dmg.legal_notification_checklist||[]).forEach(function(i){var li=document.createElement('li');li.textContent=i.item+' — '+i.status;ul2.appendChild(li);});dm.appendChild(ul2);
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
