"""ARTEX-Shield 로컬 탐지 결과·피해추정 및 실시간 SSE 웹 대시보드 (127.0.0.1 바인딩 전용, 읽기 전용).

- 표준 라이브러리만 사용, 외부 CDN·폰트·스크립트 0건.
- 배치 리포트(JSON) 모드(BATCH)와 실시간 serve SSE(/events) 모드(LIVE)를 단일 CDO 디자인 토큰으로 지원한다.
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
 .mono,.pill,.sev,.hitl,.kpi .v,.kv dd,code,#checks-grid,.chip,.st-val,.st-badge{font-family:var(--mono);font-variant-numeric:tabular-nums}
 .wrap{max-width:1200px;margin:0 auto;padding:0 20px}
 .vh{position:absolute!important;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
 header{background:var(--canvas);border-bottom:1px solid var(--line)}
 header .bar{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;padding-top:14px;padding-bottom:14px}
 .brand{display:flex;align-items:center;gap:12px;flex-wrap:wrap;min-width:0}
 header h1{margin:0;font-size:20px;font-weight:700;letter-spacing:-0.2px}
 .pill{display:inline-block;border:1px solid var(--line);background:var(--surface);color:var(--sub);font-size:11px;letter-spacing:0.04em;padding:3px 8px;border-radius:3px;white-space:nowrap;max-width:100%}
 .evid{font-size:12px;color:var(--sub);border-left:3px solid var(--accent);padding:2px 0 2px 10px}
 .evid strong{color:var(--ink);font-weight:600}

 .status-strip{position:sticky;top:0;z-index:20;background:var(--surface);border-bottom:1px solid var(--line)}
 .status-strip .strip-inner{display:flex;align-items:center;justify-content:space-between;gap:10px 18px;flex-wrap:wrap;padding-top:8px;padding-bottom:8px;font-size:12px}
 .st-group{display:flex;align-items:center;gap:10px 16px;flex-wrap:wrap;min-width:0}
 .st-badge{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--line);background:var(--canvas);padding:2px 8px;border-radius:3px;font-size:11px;font-weight:700;letter-spacing:0.05em;white-space:nowrap}
 .st-badge.live{color:var(--pass);border-color:var(--pass)}
 .st-badge.reconn{color:var(--med);border-color:var(--med)}
 .st-badge.batch{color:var(--sub);border-color:var(--line)}
 .st-item{color:var(--sub);white-space:nowrap}
 .st-val{color:var(--ink);font-weight:600;margin-left:4px}
 .st-ctrl{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
 .pause-tag{font-family:var(--mono);font-variant-numeric:tabular-nums;font-size:11px;font-weight:700;color:var(--med);border:1px solid var(--med);padding:2px 7px;border-radius:3px;white-space:nowrap}

 main{padding-top:18px;padding-bottom:32px;display:grid;gap:22px;min-width:0}
 h2{margin:0 0 10px;font-size:16px;font-weight:700}
 section{min-width:0}

 .kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));border-top:1px solid var(--line);border-bottom:1px solid var(--line)}
 .kpi{padding:14px 18px;border-left:1px solid var(--line);min-width:0}
 .kpi:first-child{border-left:none;padding-left:0}
 .kpi .l{font-size:12px;color:var(--sub)}
 .kpi .v{font-size:30px;font-weight:700;line-height:1.2;margin-top:2px;white-space:nowrap}
 .kpi.crit .v{color:var(--ink)}
 .kpi.crit.has-crit .v{color:var(--crit)}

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
 tr.row-new td:first-child{border-left:2px solid var(--accent)}
 tr.critical.row-new td:first-child{border-left:2px solid var(--crit)}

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
 footer.legal{border-top:1px solid var(--line);background:var(--surface);color:var(--sub);font-size:12px;padding:12px 0 16px}
 .meta-bar{display:flex;align-items:center;justify-content:space-between;gap:6px 16px;flex-wrap:wrap;margin:0}
 .meta-bar span{min-width:0;overflow-wrap:anywhere}
 .meta-wh{font-family:var(--mono);font-variant-numeric:tabular-nums;color:var(--ink)}
 .meta-wh.off{color:var(--sub)}
 @media(max-width:900px){#checks-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
 tr.empty-row td{color:var(--sub);text-align:center;padding:24px 12px}
 @media(max-width:640px){
   .wrap{padding:0 16px}
   .pill{white-space:normal;overflow-wrap:anywhere}
   .chip{min-height:44px;padding:8px 12px;font-size:13px}
   .kpis{grid-template-columns:repeat(2,minmax(0,1fr))}
   .kpi{padding:12px 10px}
   .kpi:nth-child(odd){border-left:none;padding-left:0}
   .kpi:nth-child(n+3){border-top:1px solid var(--line)}
   .kpi .v{font-size:26px}
   .kv{grid-template-columns:1fr}
   .kv div:nth-child(odd){border-right:none}
   .kv div{padding-left:0}
   #checks-grid{grid-template-columns:1fr;padding-left:0}
   .scroll{overflow-x:visible}
   #alerts{min-width:0;width:100%;display:block}
   #alerts thead{display:none}
   #alerts tbody{display:grid;gap:10px}
   #alerts tr{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:6px 10px;background:var(--surface);border:1px solid var(--line);border-radius:4px;padding:12px}
   #alerts tr.critical{border-left:3px solid var(--crit)}
   #alerts tr.row-new{border-left:2px solid var(--accent)}
   #alerts tr.critical.row-new{border-left:3px solid var(--crit)}
   #alerts tr.critical td:first-child,#alerts tr.row-new td:first-child{border-left:none}
   #alerts tr.empty-row{display:block;padding:18px 12px}
   #alerts td{display:block;border-bottom:none;padding:0;white-space:normal;overflow-wrap:anywhere;min-width:0}
   #alerts td.rid{grid-column:1;font-weight:700;font-size:14px}
   #alerts td.col-sev{grid-column:2;justify-self:end}
   #alerts td.ip,#alerts td.host,#alerts td.col-ev,#alerts td.col-act,#alerts td.col-hitl{grid-column:1 / -1}
   #alerts td[data-label]::before{content:attr(data-label) " · ";color:var(--sub);font-family:var(--mono);font-size:11px;font-weight:600}
   #alerts td.col-hitl{padding-top:4px}
 }
</style></head>
<body>
<header><div class="wrap bar">
 <div class="brand"><h1>ARTEX Shield</h1><span class="pill">127.0.0.1 · READ-ONLY · HITL ENFORCED</span><span class="vh">ARTEX-Shield 로컬 대시보드</span></div>
 <div class="evid" id="evid-strip"><span id="evid-label">증거 수준</span>: <strong id="c-evid">-</strong></div>
</div></header>
<div class="status-strip" role="status" aria-live="polite" aria-label="스트림 상태">
 <div class="wrap strip-inner">
  <div class="st-group">
   <span id="st-badge" class="st-badge batch">BATCH</span>
   <span class="st-item">EPS<span class="st-val" id="st-eps">-</span></span>
   <span class="st-item">드롭<span class="st-val" id="st-drop">0</span></span>
   <span class="st-item">마지막 이벤트<span class="st-val" id="st-last">-</span></span>
  </div>
  <div class="st-ctrl" id="live-ctrl" hidden>
   <span id="pause-tag" class="pause-tag" hidden>AUTO-PAUSE</span>
   <button type="button" id="btn-pause" class="chip" aria-pressed="false">일시정지</button>
  </div>
 </div>
</div>
<main class="wrap">
 <div id="empty" class="notice" hidden>표시할 리포트가 없습니다. 먼저 <code>python3 -m artex_shield lab</code> 또는 <code>detect</code>를 실행하세요.</div>
 <section class="kpis" aria-label="요약 지표">
  <div class="kpi"><div class="l" id="l-kpi-1">전체 경보</div><div class="v" id="c-alerts">-</div></div>
  <div class="kpi crit" id="kpi-crit"><div class="l" id="l-kpi-2">CRITICAL</div><div class="v" id="c-crit">-</div></div>
  <div class="kpi"><div class="l" id="l-kpi-3">기대 룰 탐지율</div><div class="v" id="c-rate">-</div></div>
  <div class="kpi"><div class="l" id="l-kpi-4">확정 노출 (행)</div><div class="v" id="c-rows">-</div></div>
 </section>
 <section id="sec-alerts">
  <div class="sec-head"><h2>탐지 경보</h2><div class="filters" id="filters" role="group" aria-label="심각도 필터"></div></div>
  <div class="scroll" id="alerts-scroll"><table id="alerts"><thead><tr><th>룰</th><th>등급</th><th>출발지</th><th>호스트</th><th>근거</th><th>권고</th><th>HITL</th></tr></thead><tbody></tbody></table></div>
 </section>
 <details class="checks" id="checks-box" open>
  <summary><span id="checks-sum">검증 체크</span></summary>
  <div id="checks"><div id="checks-grid"></div></div>
 </details>
 <section id="sec-damage"><h2>6단계 피해규모 추정</h2><div id="damage"></div>
  <div class="notice" style="margin-top:12px">과징금 산정: (공란 유지) · 법정 신고·통지 요건은 [외부 변호사 최종 확인 필요]</div></section>
</main>
<footer class="legal"><div class="wrap"><div class="meta-bar">
 <span id="meta-wh" class="meta-wh off">Webhook Opt-in: OFF (기본)</span>
 <span id="meta-hitl">HITL 필수 · 127.0.0.1 전용 · 읽기 전용 · 자동 차단·보복 금지</span>
</div></div></footer>
<script>
function td(tr, text, cls){var c=document.createElement('td');c.textContent=text==null?'':String(text);if(cls)c.className=cls;tr.appendChild(c);}
var ORDER={critical:0,high:1,medium:2,low:3};
var MAX_ROWS=200;
function lvl(a){return String(a.level||a.severity||'').toLowerCase();}
function rank(a){var l=lvl(a);return ORDER.hasOwnProperty(l)?ORDER[l]:9;}
var ALERTS=[], FILTER='all', MODE='batch';
var PENDING_ALERTS=[], PENDING_METRICS=null;
var MANUAL_PAUSED=false, AUTO_PAUSED=false;
var NEW_IDS={};
var SEEN_IDS={};

function setStatusBadge(kind, label){
 var b=document.getElementById('st-badge');
 b.className='st-badge '+kind;
 b.textContent=label;
}
function fmtTime(ts){
 if(!ts)return '-';
 var d=new Date(String(ts));
 if(!isNaN(d.getTime())){
  var p=function(n){return n<10?'0'+n:String(n);};
  var hhmmss=p(d.getHours())+':'+p(d.getMinutes())+':'+p(d.getSeconds());
  var off=-d.getTimezoneOffset();
  var tz='';
  if(off===540){tz='KST';}
  else{
   try{
    var parts=new Intl.DateTimeFormat('en-US',{timeZoneName:'short'}).formatToParts(d);
    for(var i=0;i<parts.length;i++){if(parts[i].type==='timeZoneName'){tz=parts[i].value;break;}}
   }catch(_e){}
   if(!tz){tz=off===0?'UTC':('UTC'+(off>0?'+':'')+String(off/60));}
  }
  return hhmmss+' '+tz;
 }
 var s=String(ts);
 var m=s.match(/T(\d{2}:\d{2}:\d{2})/);
 return m?m[1]+'Z':s.slice(0,19);
}
function updateMetaBar(whEnabled, maskPii){
 var el=document.getElementById('meta-wh');
 if(whEnabled){
  el.className='meta-wh';
  el.textContent='Webhook Opt-in: ON · '+(maskPii!==false?'마스킹 적용':'마스킹 해제');
 } else {
  el.className='meta-wh off';
  el.textContent='Webhook Opt-in: OFF (기본)';
 }
}
function updatePauseUi(){
 var tag=document.getElementById('pause-tag');
 var btn=document.getElementById('btn-pause');
 var paused=MANUAL_PAUSED||AUTO_PAUSED;
 if(paused){
  var pending=PENDING_ALERTS.length;
  var base=MANUAL_PAUSED?'일시정지':'AUTO-PAUSE';
  tag.textContent=pending>0?(base+' (+'+pending+')'):base;
  tag.hidden=false;
 } else {
  tag.hidden=true;
 }
 btn.textContent=paused?'재개':'일시정지';
 btn.setAttribute('aria-pressed',paused?'true':'false');
}
function applyMetrics(m){
 if(!m)return;
 var eps=(typeof m.eps==='number')?m.eps.toFixed(1)+'/s':'0.0/s';
 document.getElementById('st-eps').textContent=eps;
 document.getElementById('st-drop').textContent=String(m.dropped||0);
 document.getElementById('st-last').textContent=fmtTime(m.last_event_at);
 if(MODE==='live'){
  document.getElementById('c-rate').textContent=Number(m.ingested||0).toLocaleString();
  document.getElementById('c-rows').textContent=m.webhook_enabled?Number(m.webhooks_sent||0).toLocaleString():'OFF';
  updateMetaBar(!!m.webhook_enabled, m.mask_pii);
 }
}
function tdLabeled(tr, text, cls, label){
 var c=document.createElement('td');c.textContent=text==null?'':String(text);
 if(cls)c.className=cls;
 if(label)c.setAttribute('data-label',label);
 tr.appendChild(c);
}
function renderAlerts(){
 var tb=document.querySelector('#alerts tbody');tb.textContent='';
 var now=Date.now();
 var rows=ALERTS.filter(function(a){return FILTER==='all'||lvl(a)===FILTER;});
 if(rows.length===0){
  var er=document.createElement('tr');er.className='empty-row';
  var ec=document.createElement('td');ec.colSpan=7;
  ec.textContent=ALERTS.length===0?'수신된 탐지 경보가 없습니다.':'선택한 등급('+FILTER.toUpperCase()+')에 해당하는 경보가 없습니다.';
  er.appendChild(ec);tb.appendChild(er);
  return;
 }
 rows.forEach(function(a){
  var l=lvl(a), tr=document.createElement('tr');
  var aid=a.alert_id||'';
  var isNew=aid&&NEW_IDS[aid]&&NEW_IDS[aid]>now;
  tr.className=l+(isNew?' row-new':'');
  if(aid)tr.dataset.aid=aid;
  td(tr,a.rule_id,'rid');
  var c=document.createElement('td');c.className='col-sev';var b=document.createElement('span');b.className='sev '+(ORDER.hasOwnProperty(l)?l:'other');b.textContent=(l||'-').toUpperCase();c.appendChild(b);tr.appendChild(c);
  tdLabeled(tr,a.src_ip||a.masked_ip,'ip','출발지');
  tdLabeled(tr,a.host||a.target_host,'host','호스트');
  tdLabeled(tr,a.evidence_summary||('events='+String(a.event_count||a.matched_count||1)),'col-ev','근거');
  tdLabeled(tr,a.recommended_action||'운영자 검토 및 승인(HITL)','col-act','권고');
  var h=document.createElement('td');h.className='col-hitl';var s=document.createElement('span');
  if(a.requires_hitl!==false){s.className='hitl';s.textContent='HITL 필수';}else{s.className='info';s.textContent='알림';}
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
function setCritKpi(n){
 document.getElementById('c-crit').textContent=String(n);
 var box=document.getElementById('kpi-crit');
 if(box)box.classList.toggle('has-crit',n>0);
}
function updateAlertKpis(){
 document.getElementById('c-alerts').textContent=String(ALERTS.length);
 setCritKpi(ALERTS.filter(function(a){return lvl(a)==='critical';}).length);
}
function flushLive(){
 if(PENDING_METRICS){applyMetrics(PENDING_METRICS);PENDING_METRICS=null;}
 if(MANUAL_PAUSED||AUTO_PAUSED){updatePauseUi();return;}
 if(PENDING_ALERTS.length===0){return;}
 var batch=PENDING_ALERTS.splice(0,PENDING_ALERTS.length);
 var expiry=Date.now()+1500;
 var added=[];
 for(var i=0;i<batch.length;i++){
  var a=batch[i], aid=a.alert_id||'';
  if(aid&&SEEN_IDS[aid])continue;
  if(aid){SEEN_IDS[aid]=true;NEW_IDS[aid]=expiry;}
  added.push(a);
 }
 if(added.length>0){
  ALERTS=added.reverse().concat(ALERTS);
  if(ALERTS.length>MAX_ROWS){ALERTS=ALERTS.slice(0,MAX_ROWS);}
  updateAlertKpis();
  renderFilters();
  renderAlerts();
  (function(ids){
   setTimeout(function(){
    for(var j=0;j<ids.length;j++){
     delete NEW_IDS[ids[j]];
     var row=document.querySelector('#alerts tbody tr[data-aid="'+ids[j]+'"]');
     if(row)row.classList.remove('row-new');
    }
   },1500);
  })(added.map(function(x){return x.alert_id||'';}).filter(Boolean));
 }
 updatePauseUi();
}
function initLiveMode(initial){
 MODE='live';
 setStatusBadge('live','● LIVE');
 document.getElementById('live-ctrl').hidden=false;
 document.getElementById('evid-label').textContent='수신 프리셋';
 document.getElementById('c-evid').textContent=String(initial.preset||'jsonl').toUpperCase();
 document.getElementById('l-kpi-3').textContent='수신 이벤트';
 document.getElementById('l-kpi-4').textContent='웹훅 전송';
 document.getElementById('checks-box').hidden=true;
 document.getElementById('sec-damage').hidden=true;

 var initAlerts=(initial.alerts||[]).slice(-MAX_ROWS).reverse();
 ALERTS=[];SEEN_IDS={};
 initAlerts.forEach(function(a){if(a.alert_id)SEEN_IDS[a.alert_id]=true;ALERTS.push(a);});
 updateAlertKpis();
 applyMetrics(initial.metrics||{});
 updateMetaBar(!!initial.webhook_enabled, initial.mask_pii);
 renderFilters();
 renderAlerts();

 function checkScrollPause(){
  var y=window.scrollY||document.documentElement.scrollTop||0;
  var sc=document.getElementById('alerts-scroll');
  var sy=sc?sc.scrollTop:0;
  if(y>8||sy>8){
   if(!AUTO_PAUSED){AUTO_PAUSED=true;updatePauseUi();}
  } else {
   if(AUTO_PAUSED){AUTO_PAUSED=false;updatePauseUi();if(!MANUAL_PAUSED)flushLive();}
  }
 }
 window.addEventListener('scroll',checkScrollPause,{passive:true});
 var scEl=document.getElementById('alerts-scroll');
 if(scEl)scEl.addEventListener('scroll',checkScrollPause,{passive:true});

 document.getElementById('btn-pause').addEventListener('click',function(){
  if(MANUAL_PAUSED||AUTO_PAUSED){
   MANUAL_PAUSED=false;AUTO_PAUSED=false;
   if((window.scrollY||0)>8)window.scrollTo(0,0);
   updatePauseUi();flushLive();
  } else {
   MANUAL_PAUSED=true;updatePauseUi();
  }
 });

 setInterval(flushLive,1000);

 if(typeof EventSource!=='undefined'){
  var es=new EventSource('/events');
  es.addEventListener('open',function(){setStatusBadge('live','● LIVE');});
  es.addEventListener('error',function(){setStatusBadge('reconn','RECONNECTING');});
  es.addEventListener('snapshot',function(ev){
   try{
    var s=JSON.parse(ev.data);
    setStatusBadge('live','● LIVE');
    if(s.metrics)applyMetrics(s.metrics);
    if(Array.isArray(s.alerts)&&ALERTS.length===0&&s.alerts.length>0){
     s.alerts.forEach(function(a){PENDING_ALERTS.push(a);});
     flushLive();
    }
   }catch(_e){}
  });
  es.addEventListener('alert',function(ev){
   try{PENDING_ALERTS.push(JSON.parse(ev.data));updatePauseUi();}catch(_e){}
  });
  es.addEventListener('metrics',function(ev){
   try{PENDING_METRICS=JSON.parse(ev.data);}catch(_e){}
  });
 }
}

fetch('/api/report').then(r=>r.json()).then(function(d){
 if(d&&d.mode==='live'){initLiveMode(d);return;}
 setStatusBadge('batch','BATCH');
 updateMetaBar(false,true);
 if(!d||!d.available){document.getElementById('empty').hidden=false;return;}
 var alerts=(d.alerts||[]).slice(), dmg=d.damage_report||{}, s=(d.steps&&d.steps['3_detection'])||d.summary||{};
 ALERTS=alerts.map(function(a,i){return {a:a,i:i};}).sort(function(x,y){return rank(x.a)-rank(y.a)||x.i-y.i;}).map(function(x){return x.a;}).slice(0,MAX_ROWS);
 document.getElementById('c-alerts').textContent=alerts.length;
 setCritKpi(alerts.filter(function(a){return lvl(a)==='critical';}).length);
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
        data["mode"] = "batch"
        data["source"] = str(report_path)
        return data
    return {"available": False, "mode": "batch"}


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
