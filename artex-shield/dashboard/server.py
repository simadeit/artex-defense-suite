"""ARTEX-Shield 로컬 탐지 결과·피해추정 및 실시간 SSE 웹 대시보드 (127.0.0.1 바인딩 전용, 읽기 전용).

- 표준 라이브러리만 사용, 외부 CDN·폰트·스크립트 0건.
- 배치 리포트(JSON) 모드(BATCH)와 실시간 serve SSE(/events) 모드(LIVE)를 단일 CDO 디자인 토큰으로 지원한다.
- Phase 3 DFIR Inspector Drawer & 방향성 공격 체인 그래프(SVG, settle-and-freeze 정적 레이아웃) 지원.
- 보안 헤더(CSP, nosniff, X-Frame-Options DENY) 적용, 화면 렌더링은 textContent / DOM API 기반.
"""

from __future__ import annotations

import json
import os
import re
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}

STANDARD_DISCLAIMER = "법률·손해사정 자문 아님 / 공식 포렌식 증거 아님 (추정 참고용)"

# 금전 피해액·과태료·법정 신고의무 단정 필드 차단 목록
FORBIDDEN_DFIR_KEYS = frozenset({
    "estimated_financial_loss",
    "financial_loss",
    "monetary_damage",
    "damage_krw",
    "damage_usd",
    "fine_amount",
    "penalty_amount",
    "administrative_fine",
    "mandatory_reporting",
    "reporting_deadline",
    "reporting_obligation",
    "legal_obligation",
    "legal_verdict",
    "is_reportable",
})

_ALERT_ID_RE = re.compile(r"^[A-Za-z0-9._:@-]{1,128}$")
_REPO_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_DFIR_SAMPLE = _REPO_ROOT / "tests" / "fixtures" / "dfir" / "dfir-inspector-graph.sample.json"
_DEFAULT_DFIR_LOG_GAP = _REPO_ROOT / "tests" / "fixtures" / "dfir" / "dfir-inspector-graph.log-gap.sample.json"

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
 .mono,.pill,.sev,.hitl,.kpi .v,.kv dd,code,#checks-grid,.chip,.st-val,.st-badge,.ins-id,.ins-hash,.tl-time,.tl-ref,.g-btn{font-family:var(--mono);font-variant-numeric:tabular-nums}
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
 .sec-head-left{display:flex;align-items:baseline;gap:10px;flex-wrap:wrap}
 .sec-head h2{margin:0}
 .sec-hint{font-size:12px;color:var(--sub)}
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
 #alerts tbody tr:not(.empty-row){cursor:pointer}
 #alerts tbody tr:not(.empty-row):hover{background:var(--surface)}
 #alerts tbody tr.is-selected{background:var(--surface2)}
 #alerts tbody tr:not(.empty-row):focus-visible{outline:2px solid var(--accent);outline-offset:-2px}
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

 /* Phase 3 DFIR Inspector Drawer (Flat Dark, No Glow/Blur/Physics) */
 .ins-scrim{position:fixed;inset:0;background:rgba(0,0,0,0.62);z-index:35}
 .ins-scrim[hidden]{display:none}
 .ins-drawer{position:fixed;top:0;right:0;width:580px;max-width:94vw;height:100vh;height:100dvh;background:var(--surface);border-left:1px solid var(--line);z-index:40;display:flex;flex-direction:column;min-width:0}
 .ins-drawer[hidden]{display:none}
 .ins-head{padding:14px 16px 12px;border-bottom:1px solid var(--line);background:var(--canvas);display:grid;gap:8px;flex-shrink:0}
 .ins-head-top{display:flex;align-items:flex-start;justify-content:space-between;gap:10px}
 .ins-title-wrap{display:flex;align-items:center;gap:8px;flex-wrap:wrap;min-width:0}
 .ins-id{font-size:12px;color:var(--sub);overflow-wrap:anywhere}
 .ins-rule{font-family:var(--mono);font-size:13px;font-weight:700;color:var(--ink);border:1px solid var(--line);background:var(--surface);padding:1px 7px;border-radius:3px;white-space:nowrap}
 .ins-close{background:var(--surface);color:var(--ink);border:1px solid var(--line);border-radius:3px;min-width:44px;min-height:44px;font-size:18px;line-height:1;cursor:pointer;flex-shrink:0;display:inline-flex;align-items:center;justify-content:center}
 .ins-close:hover{background:var(--surface2);border-color:var(--ink)}
 .ins-close:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
 .ins-meta-row{display:flex;align-items:center;justify-content:space-between;gap:8px 12px;flex-wrap:wrap;font-size:12px;color:var(--sub)}
 .ins-evid-badge{display:inline-flex;align-items:center;gap:5px;font-family:var(--mono);font-size:11px;font-weight:700;padding:2px 8px;border-radius:3px;border:1px solid var(--pass);color:var(--pass);background:var(--surface)}
 .ins-evid-badge.gap{border-color:var(--high);color:var(--high);background:var(--surface2)}
 .ins-gap-banner{border:1px solid var(--high);border-left:3px solid var(--high);background:var(--surface2);color:var(--ink);padding:8px 10px;font-size:12px;line-height:1.45}
 .ins-gap-banner strong{color:var(--high)}
 .ins-gap-banner[hidden]{display:none}

 .ins-tabs{display:flex;border-bottom:1px solid var(--line);background:var(--canvas);flex-shrink:0}
 .ins-tab{flex:1;background:transparent;border:none;border-bottom:2px solid transparent;color:var(--sub);font-size:13px;font-weight:600;padding:10px 12px;min-height:44px;cursor:pointer;text-align:center}
 .ins-tab:hover{color:var(--ink);background:var(--surface)}
 .ins-tab[aria-selected="true"]{color:var(--ink);border-bottom-color:var(--accent);background:var(--surface)}
 .ins-tab:focus-visible{outline:2px solid var(--accent);outline-offset:-2px}

 .ins-body{flex:1;overflow-y:auto;overflow-x:hidden;padding:14px 16px;display:grid;gap:14px;align-content:start;min-width:0}
 .ins-panel[hidden]{display:none}
 .ins-panel{display:grid;gap:14px;min-width:0}
 .ins-card{border:1px solid var(--line);background:var(--canvas);padding:12px;min-width:0}
 .ins-card h3{margin:0 0 8px;font-size:13px;font-weight:700;color:var(--ink);display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}
 .ins-kv{display:grid;grid-template-columns:116px minmax(0,1fr);gap:6px 10px;margin:0;font-size:12px}
 .ins-kv dt{color:var(--sub);margin:0}
 .ins-kv dd{margin:0;color:var(--ink);overflow-wrap:anywhere;min-width:0}
 .ins-hash{font-size:11px;color:var(--accent)}
 .ins-chip-list{display:flex;flex-wrap:wrap;gap:6px}
 .ins-tag{font-family:var(--mono);font-size:11px;border:1px solid var(--line);background:var(--surface);color:var(--ink);padding:2px 7px;border-radius:3px;max-width:100%;overflow-wrap:anywhere}
 .ins-tag.ok{border-color:var(--pass);color:var(--pass)}
 .ins-tag.warn{border-color:var(--high);color:var(--high)}
 .ins-tag.rule{border-color:var(--accent);color:var(--accent)}

 .tl-list{list-style:none;margin:0;padding:0;display:grid;gap:8px}
 .tl-item{border-left:2px solid var(--line);padding:6px 0 6px 10px;display:grid;gap:3px;min-width:0}
 .tl-item.alert{border-left-color:var(--high)}
 .tl-top{display:flex;align-items:center;gap:6px;flex-wrap:wrap;font-size:11px;color:var(--sub)}
 .tl-time{color:var(--ink);font-weight:600}
 .tl-sum{font-size:13px;color:var(--ink);overflow-wrap:anywhere}
 .tl-ref{font-size:11px;color:var(--sub)}

 /* Attack Chain Directed Graph (Settle-and-Freeze SVG) */
 .g-bar{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}
 .g-ctrls{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
 .g-btn{background:var(--surface2);color:var(--ink);border:1px solid var(--line);border-radius:3px;padding:4px 10px;min-height:36px;min-width:36px;font-size:12px;cursor:pointer}
 .g-btn:hover{border-color:var(--ink)}
 .g-btn:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
 .g-legend{display:flex;align-items:center;gap:10px;flex-wrap:wrap;font-size:11px;color:var(--sub)}
 .g-leg-item{display:inline-flex;align-items:center;gap:5px;white-space:nowrap}
 .g-leg-line{display:inline-block;width:16px;height:0;border-top:2px solid var(--accent)}
 .g-leg-line.gap{border-top:2px dashed var(--high)}
 .g-stage{border:1px solid var(--line);background:var(--canvas);overflow:auto;max-width:100%;height:286px;position:relative}
 .g-stage svg{display:block;user-select:none}
 .g-node{cursor:pointer}
 .g-node:focus-visible{outline:none}
 .g-edge-hit{cursor:pointer;stroke:transparent;stroke-width:12;fill:none}
 .g-detail{border:1px solid var(--line);background:var(--canvas);padding:10px 12px;font-size:12px;min-width:0}
 .g-detail-empty{color:var(--sub)}

 .ins-foot{padding:10px 16px;border-top:1px solid var(--line);background:var(--canvas);color:var(--sub);font-size:11px;line-height:1.4;flex-shrink:0}
 .ins-foot strong{color:var(--med);font-weight:600}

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
   .ins-drawer{width:100vw;max-width:100vw;left:0;right:0;border-left:none}
   .ins-kv{grid-template-columns:1fr}
   .g-btn{min-height:44px;min-width:44px}
   .g-stage{height:280px}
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
  <div class="sec-head">
   <div class="sec-head-left"><h2>탐지 경보</h2><span class="sec-hint">경보 행 클릭 → 우측 DFIR Inspector</span></div>
   <div class="filters" id="filters" role="group" aria-label="심각도 필터"></div>
  </div>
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

<div id="ins-scrim" class="ins-scrim" hidden></div>
<aside id="inspector-drawer" class="ins-drawer" role="dialog" aria-modal="true" aria-labelledby="ins-heading" hidden>
 <div class="ins-head">
  <div class="ins-head-top">
   <div class="ins-title-wrap">
    <h2 id="ins-heading" class="vh">DFIR Inspector</h2>
    <span id="ins-rule" class="ins-rule">-</span>
    <span id="ins-sev" class="sev other">-</span>
    <span id="ins-id" class="ins-id">-</span>
   </div>
   <button type="button" id="ins-close" class="ins-close" aria-label="Inspector 닫기">×</button>
  </div>
  <div class="ins-meta-row">
   <span id="ins-time" class="mono">-</span>
   <span id="ins-evid-badge" class="ins-evid-badge">확정</span>
  </div>
  <div id="ins-gap-banner" class="ins-gap-banner" role="alert" hidden>
   <strong>log_gap 경고 (추정 강등):</strong> <span id="ins-gap-text"></span>
  </div>
 </div>
 <div class="ins-tabs" role="tablist" aria-label="Inspector 보기 전환">
  <button type="button" id="tab-btn-timeline" class="ins-tab" role="tab" aria-selected="true" aria-controls="panel-timeline">타임라인 &amp; 증거</button>
  <button type="button" id="tab-btn-graph" class="ins-tab" role="tab" aria-selected="false" aria-controls="panel-graph">공격 체인 그래프</button>
 </div>
 <div class="ins-body">
  <div id="panel-timeline" class="ins-panel" role="tabpanel" aria-labelledby="tab-btn-timeline">
   <div class="ins-card">
    <h3><span>포렌식 해시 체인</span><span id="ins-chain-state" class="ins-tag ok">verified</span></h3>
    <dl class="ins-kv" id="ins-chain-kv"></dl>
   </div>
   <div class="ins-card">
    <h3><span>마스킹 자산 &amp; 출발지</span></h3>
    <dl class="ins-kv" id="ins-assets-kv"></dl>
   </div>
   <div class="ins-card">
    <h3><span>이벤트 타임라인</span><span id="ins-tl-count" class="ins-tag">0건</span></h3>
    <ol class="tl-list" id="ins-tl-list"></ol>
   </div>
  </div>
  <div id="panel-graph" class="ins-panel" role="tabpanel" aria-labelledby="tab-btn-graph" hidden>
   <div class="g-bar">
    <div class="g-ctrls" role="group" aria-label="그래프 줌 컨트롤">
     <button type="button" id="g-zoom-out" class="g-btn" aria-label="축소">−</button>
     <button type="button" id="g-zoom-reset" class="g-btn" aria-label="원래 크기">100%</button>
     <button type="button" id="g-zoom-in" class="g-btn" aria-label="확대">+</button>
     <button type="button" id="g-zoom-fit" class="g-btn" aria-label="전체 그래프 맞춤" aria-pressed="true">맞춤(Fit)</button>
    </div>
    <div class="g-legend">
     <span class="g-leg-item"><span class="g-leg-line"></span>관측됨 →</span>
     <span class="g-leg-item"><span class="g-leg-line gap"></span>log_gap 추정 →</span>
    </div>
   </div>
   <div class="g-stage" id="g-stage" aria-label="방향성 공격 체인 그래프"></div>
   <div class="g-detail" id="g-detail"><span class="g-detail-empty">노드 또는 엣지(→)를 클릭하면 상세 증거 메타데이터가 표시됩니다.</span></div>
  </div>
 </div>
 <div class="ins-foot" id="ins-disclaimer"><strong>면책:</strong> 법률·손해사정 자문 아님 / 공식 포렌식 증거 아님 (추정 참고용)</div>
</aside>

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
var SELECTED_AID=null;
var CURRENT_INSPECTOR=null;
var GRAPH_ZOOM=1.0;
var GRAPH_FIT=true;
var GRAPH_SELECTED_KEY=null;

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
function fmtKstFull(ts){
 if(!ts)return '-';
 var d=new Date(String(ts));
 if(isNaN(d.getTime()))return String(ts);
 var kst=new Date(d.getTime()+9*3600*1000);
 var p=function(n){return n<10?'0'+n:String(n);};
 return kst.getUTCFullYear()+'-'+p(kst.getUTCMonth()+1)+'-'+p(kst.getUTCDate())+' '+
        p(kst.getUTCHours())+':'+p(kst.getUTCMinutes())+':'+p(kst.getUTCSeconds())+' KST';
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
function alertKeyOf(a, idx){
 return String(a.alert_id||((a.rule_id||'R')+'-'+String(idx)));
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
 rows.forEach(function(a, idx){
  var l=lvl(a), tr=document.createElement('tr');
  var aid=alertKeyOf(a, idx);
  var isNew=a.alert_id&&NEW_IDS[a.alert_id]&&NEW_IDS[a.alert_id]>now;
  tr.className=l+(isNew?' row-new':'')+(SELECTED_AID===aid?' is-selected':'');
  tr.dataset.aid=aid;
  tr.tabIndex=0;
  tr.setAttribute('role','button');
  tr.setAttribute('aria-label',(a.rule_id||'경보')+' 상세 Inspector 열기');
  tr.addEventListener('click',function(){openInspector(a, aid);});
  tr.addEventListener('keydown',function(ev){if(ev.key==='Enter'||ev.key===' '){ev.preventDefault();openInspector(a, aid);}});
  td(tr,a.rule_id,'rid');
  var c=document.createElement('td');c.className='col-sev';var b=document.createElement('span');b.className='sev '+(ORDER.hasOwnProperty(l)?l:'other');b.textContent=(l||'-').toUpperCase();c.appendChild(b);tr.appendChild(c);
  tdLabeled(tr,a.src_ip_anon||a.src_ip||a.masked_ip||a.src_ip_masked,'ip','출발지');
  tdLabeled(tr,a.host||a.target_host,'host','호스트');
  tdLabeled(tr,a.evidence_summary||('events='+String(a.event_count||a.matched_count||1)),'col-ev','근거');
  tdLabeled(tr,a.recommended_action||'운영자 검토 및 승인(HITL)','col-act','권고');
  var h=document.createElement('td');h.className='col-hitl';var s=document.createElement('span');
  if(a.requires_hitl!==false&&a.hitl_required!==false){s.className='hitl';s.textContent='HITL 필수';}else{s.className='info';s.textContent='알림';}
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

/* === Phase 3 DFIR Inspector Drawer === */
function switchInspectorTab(tab){
 var isGraph=(tab==='graph');
 var bT=document.getElementById('tab-btn-timeline');
 var bG=document.getElementById('tab-btn-graph');
 var pT=document.getElementById('panel-timeline');
 var pG=document.getElementById('panel-graph');
 bT.setAttribute('aria-selected',isGraph?'false':'true');
 bG.setAttribute('aria-selected',isGraph?'true':'false');
 pT.hidden=isGraph;
 pG.hidden=!isGraph;
 if(isGraph&&CURRENT_INSPECTOR){renderAttackGraph(CURRENT_INSPECTOR.attack_chain_graph);}
}
function closeInspector(){
 document.getElementById('inspector-drawer').hidden=true;
 document.getElementById('ins-scrim').hidden=true;
 SELECTED_AID=null;
 document.querySelectorAll('#alerts tbody tr.is-selected').forEach(function(r){r.classList.remove('is-selected');});
}
function appendKv(dl, k, v, cls){
 var dt=document.createElement('dt');dt.textContent=k;
 var dd=document.createElement('dd');dd.textContent=(v==null||v==='')?'-':String(v);
 if(cls)dd.className=cls;
 dl.appendChild(dt);dl.appendChild(dd);
}
function buildFallbackInspector(a, aid){
 var ip=a.src_ip_anon||a.src_ip||a.masked_ip||a.src_ip_masked||'masked';
 var host=a.host||a.target_host||'unknown-host';
 var ts=a.timestamp_utc||a.timestamp||'';
 var hasGap=!!a.has_log_gap||Number(a.dropped_events_count||0)>0;
 return {
  schema_version:'dfir-inspector-graph.v1',
  alert:{
   alert_id:aid,rule_id:a.rule_id||'-',title:a.title||a.evidence_summary||'',
   level:lvl(a)||'medium',timestamp_utc:ts,src_ip_anon:ip,host:host,
   bundle_id:a.bundle_id||'-',chain_head_hash:a.chain_head_hash||'-',
   correlated_rules:a.correlated_rules||[],evidence_summary:a.evidence_summary||''
  },
  evidence_status:{
   evidence_level:hasGap?'추정':'확정',has_log_gap:hasGap,
   dropped_events_count:Number(a.dropped_events_count||0),
   parse_error_count:Number(a.parse_error_count||0),
   log_continuity_warnings:hasGap?['실시간 스트림 log_gap 감지: 증거 수준이 추정으로 강등되었습니다.']:[],
   chain_integrity:a.chain_head_hash?'verified':'unverified',
   bundle_id:a.bundle_id||'-',bundle_root_hash:a.chain_head_hash||'-',prev_bundle_hash:'-'
  },
  affected_assets:{hosts:[host],src_ips_masked:[ip],accounts_masked:[],tables:{},webshell_or_artifacts:[]},
  timeline:[{seq:1,kind:'alert',timestamp_utc:ts,event_type:'alert',host:host,summary:a.evidence_summary||a.rule_id||'탐지 경보',rule_ids:[a.rule_id||'-'],evidence_refs:[a.bundle_id||'live']}],
  attack_chain_graph:{
   nodes:[
    {id:'n-ip',node_type:'external_ip',label_masked:ip,first_seen_utc:ts,last_seen_utc:ts,compromise_confidence:hasGap?'inferred':'observed',evidence_refs:['live']},
    {id:'n-host',node_type:'host',label_masked:host,first_seen_utc:ts,last_seen_utc:ts,compromise_confidence:hasGap?'inferred':'observed',evidence_refs:['live']}
   ],
   edges:[
    {id:'e-1',source:'n-ip',target:'n-host',relation:'detect',rule_ids:[a.rule_id||'-'],timestamp_utc:ts,event_count:Number(a.event_count||a.matched_count||1),evidence_hash_refs:a.chain_head_hash?[a.chain_head_hash]:[],requires_hitl:true,is_gap_inferred:hasGap}
   ]
  },
  disclaimer:'법률·손해사정 자문 아님 / 공식 포렌식 증거 아님 (추정 참고용)'
 };
}
function renderInspectorPayload(data){
 CURRENT_INSPECTOR=data;
 GRAPH_ZOOM=1.0;
 GRAPH_FIT=true;
 GRAPH_SELECTED_KEY=null;
 var al=data.alert||{};
 var ev=data.evidence_status||{};
 var assets=data.affected_assets||{};
 var l=String(al.level||'').toLowerCase();
 document.getElementById('ins-rule').textContent=al.rule_id||'-';
 var sevEl=document.getElementById('ins-sev');
 sevEl.className='sev '+(ORDER.hasOwnProperty(l)?l:'other');
 sevEl.textContent=(l||'-').toUpperCase();
 document.getElementById('ins-id').textContent=al.alert_id||'-';
 document.getElementById('ins-time').textContent=fmtKstFull(al.timestamp_utc||al.timestamp);

 var hasGap=!!ev.has_log_gap||Number(ev.dropped_events_count||0)>0||Number(ev.parse_error_count||0)>0;
 var badge=document.getElementById('ins-evid-badge');
 var banner=document.getElementById('ins-gap-banner');
 var gapText=document.getElementById('ins-gap-text');
 if(hasGap){
  badge.className='ins-evid-badge gap';
  badge.textContent='추정 (log_gap)';
  var warns=Array.isArray(ev.log_continuity_warnings)&&ev.log_continuity_warnings.length>0
   ?ev.log_continuity_warnings.join(' ')
   :('로그 유실(드롭 '+String(ev.dropped_events_count||0)+'건)으로 인해 증거 수준이 추정으로 자동 강등되었습니다.');
  gapText.textContent=warns;
  banner.hidden=false;
 } else {
  badge.className='ins-evid-badge';
  badge.textContent=ev.evidence_level||'확정';
  banner.hidden=true;
 }

 var chainState=document.getElementById('ins-chain-state');
 var cStatus=String(ev.chain_integrity||'unverified');
 chainState.className='ins-tag '+(cStatus==='verified'?'ok':'warn');
 chainState.textContent=cStatus;

 var ckv=document.getElementById('ins-chain-kv');ckv.textContent='';
 appendKv(ckv,'bundle_id',ev.bundle_id||al.bundle_id||'-','mono');
 appendKv(ckv,'chain_head_hash',al.chain_head_hash||ev.bundle_root_hash||'-','ins-hash');
 appendKv(ckv,'prev_bundle_hash',ev.prev_bundle_hash||'-','ins-hash');
 appendKv(ckv,'유실 / 파싱오류',String(ev.dropped_events_count||0)+'건 / '+String(ev.parse_error_count||0)+'건','mono');

 var akv=document.getElementById('ins-assets-kv');akv.textContent='';
 var ips=Array.isArray(assets.src_ips_masked)&&assets.src_ips_masked.length?assets.src_ips_masked:[al.src_ip_anon||'-'];
 var hosts=Array.isArray(assets.hosts)&&assets.hosts.length?assets.hosts:[al.host||'-'];
 appendKv(akv,'출발지(마스킹)',ips.join(', '),'mono');
 appendKv(akv,'영향 호스트',hosts.join(', '),'mono');
 if(Array.isArray(assets.accounts_masked)&&assets.accounts_masked.length){
  appendKv(akv,'마스킹 계정',assets.accounts_masked.join(', '),'mono');
 }
 if(assets.tables&&typeof assets.tables==='object'){
  var tKeys=Object.keys(assets.tables);
  if(tKeys.length){
   appendKv(akv,'조회 테이블',tKeys.map(function(k){return k+' ('+Number(assets.tables[k]).toLocaleString()+'행)';}).join(', '),'mono');
  }
 }
 if(Array.isArray(assets.webshell_or_artifacts)&&assets.webshell_or_artifacts.length){
  appendKv(akv,'의심 아티팩트',assets.webshell_or_artifacts.map(function(w){return (w.host?w.host+':':'')+w.path;}).join(', '),'mono');
 }

 var tl=Array.isArray(data.timeline)?data.timeline:[];
 document.getElementById('ins-tl-count').textContent=String(tl.length)+'건';
 var tList=document.getElementById('ins-tl-list');tList.textContent='';
 tl.forEach(function(item){
  var li=document.createElement('li');
  li.className='tl-item '+(item.kind==='alert'?'alert':'event');
  var top=document.createElement('div');top.className='tl-top';
  var tEl=document.createElement('span');tEl.className='tl-time';tEl.textContent='#'+String(item.seq||'-')+' '+fmtKstFull(item.timestamp_utc);
  top.appendChild(tEl);
  if(item.host){var hEl=document.createElement('span');hEl.className='ins-tag';hEl.textContent=item.host;top.appendChild(hEl);}
  (item.rule_ids||[]).forEach(function(rid){var rEl=document.createElement('span');rEl.className='ins-tag rule';rEl.textContent=rid;top.appendChild(rEl);});
  li.appendChild(top);
  var sum=document.createElement('div');sum.className='tl-sum';sum.textContent=item.summary||'';
  li.appendChild(sum);
  if(Array.isArray(item.evidence_refs)&&item.evidence_refs.length){
   var ref=document.createElement('div');ref.className='tl-ref';ref.textContent='증거 참조: '+item.evidence_refs.join(', ');
   li.appendChild(ref);
  }
  tList.appendChild(li);
 });

 var disc=document.getElementById('ins-disclaimer');
 disc.textContent='';
 var st=document.createElement('strong');st.textContent='면책: ';
 disc.appendChild(st);
 disc.appendChild(document.createTextNode(data.disclaimer||'법률·손해사정 자문 아님 / 공식 포렌식 증거 아님 (추정 참고용)'));

 var gDetail=document.getElementById('g-detail');
 gDetail.textContent='';
 var emptySp=document.createElement('span');emptySp.className='g-detail-empty';
 emptySp.textContent='노드 또는 엣지(→)를 클릭하면 상세 증거 메타데이터가 표시됩니다.';
 gDetail.appendChild(emptySp);

 if(!document.getElementById('panel-graph').hidden){
  renderAttackGraph(data.attack_chain_graph);
 }
}
function openInspector(a, aid){
 SELECTED_AID=aid;
 document.querySelectorAll('#alerts tbody tr').forEach(function(r){
  r.classList.toggle('is-selected',r.dataset.aid===aid);
 });
 document.getElementById('ins-scrim').hidden=false;
 document.getElementById('inspector-drawer').hidden=false;
 renderInspectorPayload(buildFallbackInspector(a, aid));
 var url='/api/inspector/'+encodeURIComponent(aid);
 if(a.has_log_gap||Number(a.dropped_events_count||0)>0){url+='?scenario=log-gap';}
 fetch(url).then(function(r){return r.ok?r.json():null;}).then(function(d){
  if(d&&d.alert&&SELECTED_AID===aid){renderInspectorPayload(d);}
 }).catch(function(){});
}

/* === Deterministic Layered Directed SVG Attack Chain Graph (Settle-and-Freeze) === */
var SVG_NS='http://www.w3.org/2000/svg';
function svgEl(tag, attrs){
 var el=document.createElementNS(SVG_NS, tag);
 if(attrs){Object.keys(attrs).forEach(function(k){el.setAttribute(k, String(attrs[k]));});}
 return el;
}
var NODE_META={
 external_ip:{col:0,label:'IP',color:'#F97316'},
 host:{col:1,label:'HOST',color:'#38BDF8'},
 secret_artifact:{col:2,label:'SECRET',color:'#FBBF24'},
 account:{col:2,label:'ACCT',color:'#FBBF24'},
 db_table:{col:3,label:'DB',color:'#EF4444'},
 webshell_file:{col:3,label:'WEBSHELL',color:'#EF4444'},
 relay_proxy:{col:3,label:'RELAY',color:'#F97316'}
};
function showGraphDetail(kind, item){
 var box=document.getElementById('g-detail');box.textContent='';
 var dl=document.createElement('dl');dl.className='ins-kv';
 if(kind==='node'){
  appendKv(dl,'구분 / 유형','노드 · '+String(item.node_type||'-'),'mono');
  appendKv(dl,'라벨(마스킹)',item.label_masked||item.id,'mono');
  appendKv(dl,'신뢰도',item.compromise_confidence==='inferred'?'추정 (inferred)':'관측됨 (observed)','mono');
  appendKv(dl,'관측 구간',fmtKstFull(item.first_seen_utc)+' ~ '+fmtKstFull(item.last_seen_utc),'mono');
  appendKv(dl,'증거 참조',(item.evidence_refs||[]).join(', ')||'-','mono');
 } else {
  appendKv(dl,'구분 / 관계','엣지(→) · '+String(item.relation||'-'),'mono');
  appendKv(dl,'경로',String(item.source)+' → '+String(item.target),'mono');
  appendKv(dl,'룰 / 건수',(item.rule_ids||[]).join(', ')+' · '+String(item.event_count||1)+'건','mono');
  appendKv(dl,'시각(KST)',fmtKstFull(item.timestamp_utc),'mono');
  appendKv(dl,'log_gap 추정',item.is_gap_inferred?('예 ('+(item.gap_reason||'log_gap')+')'):'아니오 (관측됨)','mono');
  appendKv(dl,'증거 해시',(item.evidence_hash_refs||[]).map(function(h){return String(h).slice(0,16)+'…';}).join(', ')||'-','ins-hash');
 }
 box.appendChild(dl);
}
function renderAttackGraph(graph){
 var stage=document.getElementById('g-stage');stage.textContent='';
 var nodes=(graph&&Array.isArray(graph.nodes))?graph.nodes:[];
 var edges=(graph&&Array.isArray(graph.edges))?graph.edges:[];
 if(nodes.length===0){
  var p=document.createElement('div');p.style.padding='24px';p.style.color='#8B98A5';p.textContent='표시할 공격 체인 그래프 데이터가 없습니다.';
  stage.appendChild(p);return;
 }
 var exfilTargets={};
 edges.forEach(function(e){if(e.relation==='exfil_suspect'){exfilTargets[e.target]=true;}});

 var cols={0:[],1:[],2:[],3:[],4:[]};
 nodes.forEach(function(n){
  var meta=NODE_META[n.node_type]||{col:1,label:'NODE',color:'#8B98A5'};
  var c=(n.node_type==='external_ip'&&exfilTargets[n.id])?4:meta.col;
  cols[c].push(n);
 });
 var activeCols=Object.keys(cols).map(Number).filter(function(c){return cols[c].length>0;});
 var nodeW=150, nodeH=42, rowGap=22, padX=18, padY=18;
 function edgeLabelText(e){return (e.rule_ids&&e.rule_ids.length?e.rule_ids[0]:e.relation)+(e.is_gap_inferred?' · 추정':'');}
 function edgeLabelWidth(e){return Math.max(36, edgeLabelText(e).length*6.8+10);}
 /* 레이어 간 가로 간격: 가장 넓은 엣지 라벨 + 양쪽 여유(각 10px) 이상 확보 */
 var maxLblW=36;
 edges.forEach(function(e){maxLblW=Math.max(maxLblW, edgeLabelWidth(e));});
 var colGap=Math.max(104, Math.ceil(maxLblW)+24);
 var pos={};
 var maxRows=1;
 var colIndex={};
 activeCols.forEach(function(c, ci){colIndex[c]=ci;});
 activeCols.forEach(function(c, ci){
  var list=cols[c];
  if(list.length>maxRows)maxRows=list.length;
  var x=padX+ci*(nodeW+colGap);
  list.forEach(function(n, ri){
   pos[n.id]={x:x,y:padY+ri*(nodeH+rowGap),cx:x+nodeW/2,cy:padY+ri*(nodeH+rowGap)+nodeH/2,node:n,ci:ci};
  });
 });
 var baseW=padX*2+activeCols.length*nodeW+Math.max(0,activeCols.length-1)*colGap;
 var baseH=padY*2+maxRows*nodeH+Math.max(0,maxRows-1)*rowGap;
 var svg=svgEl('svg',{
  width:baseW,
  height:baseH,
  viewBox:'0 0 '+baseW+' '+baseH,
  preserveAspectRatio:'xMidYMid meet',
  role:'img',
  'aria-label':'방향성 공격 체인 그래프'
 });

 var defs=svgEl('defs');
 [['arrow-obs','#38BDF8'],['arrow-gap','#F97316'],['arrow-sel','#F5F5F7']].forEach(function(m){
  var mk=svgEl('marker',{id:m[0],viewBox:'0 0 10 10',refX:9,refY:5,markerWidth:7,markerHeight:7,orient:'auto-start-reverse'});
  mk.appendChild(svgEl('path',{d:'M 0 1 L 10 5 L 0 9 z',fill:m[1]}));
  defs.appendChild(mk);
 });
 svg.appendChild(defs);

 var nodeRects=nodes.filter(function(n){return !!pos[n.id];}).map(function(n){var p=pos[n.id];return {x:p.x,y:p.y,w:nodeW,h:nodeH};});
 function rectsHit(a,b,m){return a.x<b.x+b.w+m && b.x<a.x+a.w+m && a.y<b.y+b.h+m && b.y<a.y+a.h+m;}
 var placedLabels=[];
 var labelJobs=[];

 var edgeLayer=svgEl('g');
 edges.forEach(function(e){
  var s=pos[e.source], t=pos[e.target];
  if(!s||!t)return;
  var isGap=!!e.is_gap_inferred;
  var isSel=(GRAPH_SELECTED_KEY===('e:'+e.id));
  var x1,y1,x2,y2,dStr,lx,ly,bandL,bandR;
  var lblW=edgeLabelWidth(e);
  if(s.x===t.x){
   /* 같은 레이어 엣지: 우측 레이어 간 공간(마지막 레이어면 우측 바깥)으로 볼록하게 */
   var hasRight=(s.ci<activeCols.length-1);
   x1=s.x+nodeW;y1=s.cy;x2=t.x+nodeW;y2=t.cy;
   bandL=x1; bandR=hasRight?(x1+colGap):(x1+colGap);
   lx=x1+colGap/2;
   var bulge=Math.max(28, colGap/2);
   dStr='M '+x1+' '+y1+' C '+(x1+bulge)+' '+y1+', '+(x2+bulge)+' '+y2+', '+x2+' '+y2;
   ly=(y1+y2)/2;
  } else {
   var fwd=(t.x>s.x);
   x1=fwd?(s.x+nodeW):s.x;
   y1=s.cy;
   x2=fwd?t.x:(t.x+nodeW);
   y2=t.cy;
   var dx=(x2-x1)*0.45;
   dStr='M '+x1+' '+y1+' C '+(x1+dx)+' '+y1+', '+(x2-dx)+' '+y2+', '+x2+' '+y2;
   lx=(x1+x2)/2;ly=(y1+y2)/2;
   bandL=Math.min(x1,x2); bandR=Math.max(x1,x2);
  }
  var stroke=isSel?'#F5F5F7':(isGap?'#F97316':'#38BDF8');
  var marker=isSel?'url(#arrow-sel)':(isGap?'url(#arrow-gap)':'url(#arrow-obs)');
  var pathAttrs={d:dStr,fill:'none',stroke:stroke,'stroke-width':isSel?2.2:1.5,'marker-end':marker};
  if(isGap)pathAttrs['stroke-dasharray']='5 4';
  edgeLayer.appendChild(svgEl('path',pathAttrs));

  var hit=svgEl('path',{d:dStr,'class':'g-edge-hit'});
  hit.addEventListener('click',function(){GRAPH_SELECTED_KEY='e:'+e.id;showGraphDetail('edge',e);renderAttackGraph(graph);});
  edgeLayer.appendChild(hit);

  labelJobs.push({e:e,isGap:isGap,lx:lx,ly:ly,lblW:lblW,bandL:bandL,bandR:bandR,text:edgeLabelText(e)});
 });

 /* 라벨 배치: 레이어 사이(또는 마지막 레이어 우측) 여유 공간 안에만 배치 → 노드와 가로로 분리.
    여러 레이어를 건너뛰는 엣지는 출발~도착 사이 여유 공간 중 중앙에 가장 가까운 곳을 고르고,
    노드·다른 라벨과 겹치면 세로로 이동 */
 var corridors=[];
 for(var ci2=0;ci2<activeCols.length-1;ci2++){
  var gl=padX+ci2*(nodeW+colGap)+nodeW;
  corridors.push({l:gl,r:gl+colGap});
 }
 var lastRight=padX+(activeCols.length-1)*(nodeW+colGap)+nodeW;
 corridors.push({l:lastRight,r:lastRight+colGap});
 labelJobs.forEach(function(j){
  var half=j.lblW/2;
  var lx=j.lx;
  var best=null, bestD=Infinity;
  corridors.forEach(function(c){
   if(c.r-c.l < j.lblW+8)return;
   var cx=(c.l+c.r)/2;
   var d=Math.abs(cx-j.lx);
   if(d<bestD-0.01){bestD=d;best=c;}
  });
  if(best){
   lx=Math.min(Math.max(lx,(best.l+best.r)/2-0.01), (best.l+best.r)/2+0.01);
   lx=(best.l+best.r)/2;
   lx=Math.min(Math.max(lx, best.l+4+half), best.r-4-half);
  }
  var ly=j.ly;
  var cand=[0,-12,12,-24,24,-36,36,-48,48,-60,60,-72,72];
  for(var k=0;k<cand.length;k++){
   var r={x:lx-half,y:j.ly+cand[k]-9,w:j.lblW,h:16};
   var bad=nodeRects.some(function(nr){return rectsHit(r,nr,4);})||placedLabels.some(function(pr){return rectsHit(r,pr,3);});
   if(!bad){ly=j.ly+cand[k];break;}
  }
  placedLabels.push({x:lx-half,y:ly-9,w:j.lblW,h:16});
  var e=j.e;
  var lblG=svgEl('g',{'class':'g-edge-label',style:'cursor:pointer'});
  lblG.appendChild(svgEl('rect',{x:lx-half,y:ly-9,width:j.lblW,height:16,rx:2,fill:'#0D1014',stroke:j.isGap?'#F97316':'#2F3336','stroke-width':1}));
  var txt=svgEl('text',{x:lx,y:ly+3,'text-anchor':'middle',fill:j.isGap?'#F97316':'#8B98A5','font-size':10,'font-family':'ui-monospace,Menlo,Consolas,monospace'});
  txt.textContent=j.text;
  lblG.appendChild(txt);
  lblG.addEventListener('click',function(){GRAPH_SELECTED_KEY='e:'+e.id;showGraphDetail('edge',e);renderAttackGraph(graph);});
  edgeLayer.appendChild(lblG);
 });
 svg.appendChild(edgeLayer);

 var nodeLayer=svgEl('g');
 var labelFits=[];
 nodes.forEach(function(n){
  var p=pos[n.id];
  if(!p)return;
  var meta=NODE_META[n.node_type]||{label:'NODE',color:'#8B98A5'};
  var isSel=(GRAPH_SELECTED_KEY===('n:'+n.id));
  var g=svgEl('g',{'class':'g-node',tabindex:0,role:'button','aria-label':(meta.label+' '+n.label_masked)});
  g.appendChild(svgEl('rect',{
   x:p.x,y:p.y,width:nodeW,height:nodeH,rx:3,
   fill:isSel?'#16181C':'#0D1014',
   stroke:isSel?'#F5F5F7':meta.color,
   'stroke-width':isSel?2:1.2
  }));
  var tType=svgEl('text',{x:p.x+8,y:p.y+15,fill:meta.color,'font-size':10,'font-weight':'700','font-family':'ui-monospace,Menlo,Consolas,monospace'});
  tType.textContent=meta.label+(n.compromise_confidence==='inferred'?' · 추정':'');
  g.appendChild(tType);
  var rawLbl=String(n.label_masked||n.id);
  var tLbl=svgEl('text',{x:p.x+8,y:p.y+33,fill:'#F5F5F7','font-size':11,'font-family':'ui-monospace,Menlo,Consolas,monospace'});
  tLbl.textContent=rawLbl;
  var ttl=svgEl('title');ttl.textContent=rawLbl;tLbl.appendChild(ttl);
  g.appendChild(tLbl);
  labelFits.push({el:tLbl,raw:rawLbl,maxW:nodeW-16});
  var onSel=function(){GRAPH_SELECTED_KEY='n:'+n.id;showGraphDetail('node',n);renderAttackGraph(graph);};
  g.addEventListener('click',onSel);
  g.addEventListener('keydown',function(ev){if(ev.key==='Enter'||ev.key===' '){ev.preventDefault();onSel();}});
  nodeLayer.appendChild(g);
 });
 svg.appendChild(nodeLayer);
 stage.appendChild(svg);

 /* 노드 내부 텍스트: 실제 렌더 폭 기준으로 박스 안(좌우 8px 여백)에서 말줄임 */
 labelFits.forEach(function(f){
  var w=0;
  try{w=f.el.getComputedTextLength();}catch(err){w=0;}
  if(w<=f.maxW)return;
  var lo=0, hi=f.raw.length;
  while(lo<hi){
   var mid=Math.ceil((lo+hi)/2);
   f.el.textContent=f.raw.slice(0,mid)+'…';
   var cw=0;try{cw=f.el.getComputedTextLength();}catch(err){cw=f.maxW+1;}
   if(cw<=f.maxW)lo=mid;else hi=mid-1;
  }
  f.el.textContent=(lo>0?f.raw.slice(0,lo):'')+'…';
 });

 /* 전체 DAG 바운딩 박스(노드·엣지·라벨) + 패딩 → viewBox */
 var bb;
 try{bb=svg.getBBox();}catch(err){bb={x:0,y:0,width:baseW,height:baseH};}
 if(!bb||!(bb.width>0)||!(bb.height>0))bb={x:0,y:0,width:baseW,height:baseH};
 var pad=16;
 var vbX=bb.x-pad, vbY=bb.y-pad, vbW=bb.width+pad*2, vbH=bb.height+pad*2;
 svg.setAttribute('viewBox',vbX+' '+vbY+' '+vbW+' '+vbH);
 svg.setAttribute('preserveAspectRatio','xMidYMid meet');
 svg.setAttribute('data-fit',GRAPH_FIT?'true':'false');

 var stageW=Math.max(1, stage.clientWidth-2), stageH=Math.max(1, stage.clientHeight-2);
 var fitScale=Math.min(stageW/vbW, stageH/vbH);
 var pct;
 if(GRAPH_FIT){
  svg.setAttribute('width',stageW);
  svg.setAttribute('height',stageH);
  svg.style.maxWidth='100%';
  pct=fitScale;
 } else {
  svg.setAttribute('width',Math.round(vbW*GRAPH_ZOOM));
  svg.setAttribute('height',Math.round(vbH*GRAPH_ZOOM));
  svg.style.maxWidth='none';
  pct=GRAPH_ZOOM;
 }
 svg.setAttribute('data-scale',String(Math.round(pct*1000)/1000));
 document.getElementById('g-zoom-reset').textContent=Math.round(pct*100)+'%';
 var fitBtn=document.getElementById('g-zoom-fit');
 if(fitBtn)fitBtn.setAttribute('aria-pressed',GRAPH_FIT?'true':'false');
 stage.scrollLeft=0;stage.scrollTop=0;
}
function graphCurrentScale(){
 var svg=document.querySelector('#g-stage svg');
 var v=svg?parseFloat(svg.getAttribute('data-scale')):NaN;
 return isFinite(v)&&v>0?v:(GRAPH_FIT?1:GRAPH_ZOOM);
}

document.getElementById('ins-close').addEventListener('click',closeInspector);
document.getElementById('ins-scrim').addEventListener('click',closeInspector);
document.getElementById('tab-btn-timeline').addEventListener('click',function(){switchInspectorTab('timeline');});
document.getElementById('tab-btn-graph').addEventListener('click',function(){switchInspectorTab('graph');});
document.getElementById('g-zoom-out').addEventListener('click',function(){
 var cur=graphCurrentScale();
 GRAPH_FIT=false;
 GRAPH_ZOOM=Math.max(0.2, Math.round((cur-0.15)*100)/100);
 if(CURRENT_INSPECTOR)renderAttackGraph(CURRENT_INSPECTOR.attack_chain_graph);
});
document.getElementById('g-zoom-reset').addEventListener('click',function(){
 GRAPH_FIT=false;
 GRAPH_ZOOM=1.0;
 if(CURRENT_INSPECTOR)renderAttackGraph(CURRENT_INSPECTOR.attack_chain_graph);
});
document.getElementById('g-zoom-in').addEventListener('click',function(){
 var cur=graphCurrentScale();
 GRAPH_FIT=false;
 GRAPH_ZOOM=Math.min(2.0, Math.round((cur+0.15)*100)/100);
 if(CURRENT_INSPECTOR)renderAttackGraph(CURRENT_INSPECTOR.attack_chain_graph);
});
document.getElementById('g-zoom-fit').addEventListener('click',function(){
 GRAPH_FIT=true;
 if(CURRENT_INSPECTOR)renderAttackGraph(CURRENT_INSPECTOR.attack_chain_graph);
});
window.addEventListener('resize',function(){
 var pg=document.getElementById('panel-graph');
 if(GRAPH_FIT&&CURRENT_INSPECTOR&&pg&&!pg.hidden)renderAttackGraph(CURRENT_INSPECTOR.attack_chain_graph);
});
document.addEventListener('keydown',function(ev){
 if(ev.key==='Escape'&&!document.getElementById('inspector-drawer').hidden){closeInspector();}
});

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


def _sanitize_dfir_obj(obj: Any) -> Any:
    """금전 피해액·과태료·법정 신고의무 단정 필드를 재귀적으로 제거하고 regulatory_fine_estimate는 공란 유지한다."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if k in FORBIDDEN_DFIR_KEYS:
                continue
            if k == "regulatory_fine_estimate":
                out[k] = ""
                continue
            out[k] = _sanitize_dfir_obj(v)
        return out
    if isinstance(obj, list):
        return [_sanitize_dfir_obj(item) for item in obj]
    return obj


def _enforce_evidence_policy(ev: dict[str, Any]) -> dict[str, Any]:
    """log_gap 또는 이벤트 유실이 있으면 evidence_level을 반드시 '추정'으로 강등한다."""
    out = dict(ev)
    dropped = int(out.get("dropped_events_count") or 0)
    parse_err = int(out.get("parse_error_count") or 0)
    has_gap = bool(out.get("has_log_gap")) or dropped > 0 or parse_err > 0
    out["has_log_gap"] = has_gap
    out["dropped_events_count"] = dropped
    out["parse_error_count"] = parse_err
    if has_gap:
        out["evidence_level"] = "추정"
        warns = list(out.get("log_continuity_warnings") or [])
        if not warns:
            warns.append(f"로그 유실({dropped}건)로 인해 evidence_level을 '추정'으로 자동 강등했습니다.")
        out["log_continuity_warnings"] = warns
    elif not out.get("evidence_level"):
        out["evidence_level"] = "확정"
    return out


def load_report(report_path: Path | None) -> dict[str, Any]:
    if report_path and Path(report_path).exists():
        data = json.loads(Path(report_path).read_text(encoding="utf-8"))
        data["available"] = True
        data["mode"] = "batch"
        data["source"] = str(report_path)
        return data
    return {"available": False, "mode": "batch"}


def load_dfir_graph(
    graph_path: Path | None = None,
    *,
    report_data: dict[str, Any] | None = None,
    scenario: str = "default",
) -> dict[str, Any]:
    """DFIR 방향성 공격 체인 그래프 JSON을 로드하고 금지 필드 제거 및 log_gap 정책을 적용한다."""
    raw: dict[str, Any] | None = None
    if scenario == "log-gap" and _DEFAULT_DFIR_LOG_GAP.exists():
        raw = json.loads(_DEFAULT_DFIR_LOG_GAP.read_text(encoding="utf-8"))
    elif graph_path and Path(graph_path).exists():
        raw = json.loads(Path(graph_path).read_text(encoding="utf-8"))
    elif report_data and isinstance(report_data.get("dfir_graph"), dict):
        raw = dict(report_data["dfir_graph"])
    elif _DEFAULT_DFIR_SAMPLE.exists():
        raw = json.loads(_DEFAULT_DFIR_SAMPLE.read_text(encoding="utf-8"))

    if raw is None:
        return {
            "schema_version": "dfir-inspector-graph.v1",
            "available": False,
            "evidence_status": _enforce_evidence_policy({}),
            "timeline": [],
            "affected_assets": {},
            "attack_chain_graph": {"nodes": [], "edges": []},
            "disclaimer": STANDARD_DISCLAIMER,
        }

    sanitized = _sanitize_dfir_obj(raw)
    sanitized["available"] = True
    sanitized["evidence_status"] = _enforce_evidence_policy(sanitized.get("evidence_status") or {})
    sanitized["disclaimer"] = STANDARD_DISCLAIMER
    return sanitized


def build_inspector_payload(
    alert_id: str,
    report_data: dict[str, Any],
    dfir_graph: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """선택된 경보의 Inspector Drawer 페이로드를 생성한다."""
    alerts = report_data.get("alerts") if isinstance(report_data.get("alerts"), list) else []
    matched_alert: dict[str, Any] | None = None
    for idx, a in enumerate(alerts):
        if not isinstance(a, dict):
            continue
        key = str(a.get("alert_id") or f"{a.get('rule_id', 'R')}-{idx}")
        if key == alert_id or str(a.get("alert_id") or "") == alert_id:
            matched_alert = a
            break

    graph_doc = dfir_graph if dfir_graph is not None else load_dfir_graph(report_data=report_data)
    trigger_alerts = graph_doc.get("trigger_alerts") if isinstance(graph_doc.get("trigger_alerts"), list) else []
    matched_trigger: dict[str, Any] | None = None
    for ta in trigger_alerts:
        if isinstance(ta, dict) and str(ta.get("alert_id") or "") == alert_id:
            matched_trigger = ta
            break
    if matched_trigger is None and matched_alert is not None:
        rule_id = str(matched_alert.get("rule_id") or "")
        for ta in trigger_alerts:
            if isinstance(ta, dict) and str(ta.get("rule_id") or "") == rule_id:
                matched_trigger = ta
                break

    src = matched_alert or matched_trigger
    if src is None:
        return {"found": False, "error": "alert_not_found", "disclaimer": STANDARD_DISCLAIMER}

    ev_status = dict(graph_doc.get("evidence_status") or {})
    if matched_alert is not None:
        if matched_alert.get("has_log_gap") or int(matched_alert.get("dropped_events_count") or 0) > 0:
            ev_status["has_log_gap"] = True
            ev_status["dropped_events_count"] = max(
                int(ev_status.get("dropped_events_count") or 0),
                int(matched_alert.get("dropped_events_count") or 1),
            )
    ev_status = _enforce_evidence_policy(ev_status)

    src_ip_anon = (
        src.get("src_ip_anon")
        or src.get("src_ip_masked")
        or src.get("masked_ip")
        or src.get("src_ip")
        or "-"
    )
    host = src.get("host") or src.get("target_host") or "-"
    ts = src.get("timestamp_utc") or src.get("timestamp") or ""
    bundle_id = src.get("bundle_id") or (matched_trigger or {}).get("bundle_id") or ev_status.get("bundle_id") or "-"
    chain_head = (
        src.get("chain_head_hash")
        or (matched_trigger or {}).get("chain_head_hash")
        or ev_status.get("bundle_root_hash")
        or "-"
    )
    if bundle_id != "-":
        ev_status["bundle_id"] = bundle_id

    alert_summary = {
        "alert_id": str(src.get("alert_id") or alert_id),
        "rule_id": str(src.get("rule_id") or "-"),
        "title": str(src.get("title") or src.get("evidence_summary") or ""),
        "level": str(src.get("level") or src.get("severity") or "medium").lower(),
        "timestamp_utc": str(ts),
        "src_ip_anon": str(src_ip_anon),
        "host": str(host),
        "matched_count": int(src.get("matched_count") or src.get("event_count") or 1),
        "correlated_rules": list(src.get("correlated_rules") or []),
        "requires_hitl": bool(src.get("requires_hitl", src.get("hitl_required", True))),
        "evidence_summary": str(src.get("evidence_summary") or ""),
        "bundle_id": str(bundle_id),
        "chain_head_hash": str(chain_head),
    }

    graph_obj = graph_doc.get("attack_chain_graph") if isinstance(graph_doc.get("attack_chain_graph"), dict) else {}
    nodes = list(graph_obj.get("nodes") or [])
    edges = list(graph_obj.get("edges") or [])
    timeline = list(graph_doc.get("timeline") or [])
    affected = dict(graph_doc.get("affected_assets") or {})

    if not nodes:
        nodes = [
            {
                "id": "n-ip-1",
                "node_type": "external_ip",
                "label_masked": str(src_ip_anon),
                "first_seen_utc": str(ts),
                "last_seen_utc": str(ts),
                "compromise_confidence": "inferred" if ev_status["has_log_gap"] else "observed",
                "evidence_refs": [str(bundle_id)],
            },
            {
                "id": "n-host-1",
                "node_type": "host",
                "label_masked": str(host),
                "first_seen_utc": str(ts),
                "last_seen_utc": str(ts),
                "compromise_confidence": "inferred" if ev_status["has_log_gap"] else "observed",
                "evidence_refs": [str(bundle_id)],
            },
        ]
        edges = [
            {
                "id": "e-1",
                "source": "n-ip-1",
                "target": "n-host-1",
                "relation": "detect",
                "rule_ids": [alert_summary["rule_id"]],
                "timestamp_utc": str(ts),
                "event_count": alert_summary["matched_count"],
                "evidence_hash_refs": [str(chain_head)] if chain_head != "-" else [],
                "requires_hitl": alert_summary["requires_hitl"],
                "is_gap_inferred": bool(ev_status["has_log_gap"]),
            }
        ]
    if not timeline:
        timeline = [
            {
                "seq": 1,
                "kind": "alert",
                "timestamp_utc": str(ts),
                "event_type": "alert",
                "host": str(host),
                "summary": alert_summary["evidence_summary"] or alert_summary["title"] or alert_summary["rule_id"],
                "rule_ids": [alert_summary["rule_id"]],
                "evidence_refs": [str(bundle_id)],
            }
        ]

    payload = {
        "found": True,
        "schema_version": "dfir-inspector-graph.v1",
        "alert": alert_summary,
        "evidence_status": ev_status,
        "affected_assets": affected,
        "timeline": timeline,
        "attack_chain_graph": {"nodes": nodes, "edges": edges},
        "disclaimer": STANDARD_DISCLAIMER,
    }
    return _sanitize_dfir_obj(payload)


def _container_bind_allowed() -> bool:
    """컨테이너 내부 바인딩 예외: 환경변수 ARTEX_ALLOW_CONTAINER_BIND=1 일 때만 허용.
    이 경우에도 호스트 공개는 compose의 127.0.0.1 포트 게시로 루프백에 제한한다."""
    return os.environ.get("ARTEX_ALLOW_CONTAINER_BIND") == "1"


def make_dashboard_server(
    report_path: Path | None,
    host: str = "127.0.0.1",
    port: int = 8770,
    dfir_graph_path: Path | None = None,
) -> ThreadingHTTPServer:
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
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)
            scenario = (qs.get("scenario") or ["default"])[0]
            if path in ("/", "/index.html"):
                self._send(HTTPStatus.OK, html, "text/html; charset=utf-8")
            elif path == "/health":
                self._send(HTTPStatus.OK, b'{"status":"ok","service":"artex-shield-dashboard","binding":"loopback-only"}', "application/json")
            elif path == "/api/report":
                body = json.dumps(load_report(report_path), ensure_ascii=False).encode("utf-8")
                self._send(HTTPStatus.OK, body, "application/json; charset=utf-8")
            elif path == "/api/dfir/graph":
                report_data = load_report(report_path)
                graph_data = load_dfir_graph(dfir_graph_path, report_data=report_data, scenario=scenario)
                body = json.dumps(graph_data, ensure_ascii=False).encode("utf-8")
                self._send(HTTPStatus.OK, body, "application/json; charset=utf-8")
            elif path.startswith("/api/inspector/"):
                alert_id = unquote(path[len("/api/inspector/"):])
                if not alert_id or not _ALERT_ID_RE.match(alert_id):
                    self._send(HTTPStatus.BAD_REQUEST, b'{"error":"invalid_alert_id"}', "application/json")
                    return
                report_data = load_report(report_path)
                graph_data = load_dfir_graph(dfir_graph_path, report_data=report_data, scenario=scenario)
                payload = build_inspector_payload(alert_id, report_data, graph_data)
                if not payload.get("found"):
                    self._send(HTTPStatus.NOT_FOUND, json.dumps(payload, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")
                    return
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self._send(HTTPStatus.OK, body, "application/json; charset=utf-8")
            elif path == "/favicon.ico":
                self._send(HTTPStatus.NO_CONTENT, b"", "image/x-icon")
            else:
                self._send(HTTPStatus.NOT_FOUND, b'{"error":"not_found"}', "application/json")

    return ThreadingHTTPServer((host, port), Handler)


def serve_dashboard(
    report_path: Path | None,
    host: str = "127.0.0.1",
    port: int = 8770,
    dfir_graph_path: Path | None = None,
) -> None:
    server = make_dashboard_server(report_path, host, port, dfir_graph_path=dfir_graph_path)
    print(f"ARTEX-Shield 대시보드 실행 중: http://{host}:{server.server_address[1]} (루프백 전용 · 종료: Ctrl+C)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
