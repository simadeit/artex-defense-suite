"""ARTEX-Shield v0.5.0 원클릭 Shadow Mode 실시간 로컬 DFIR Inspector 대시보드.

- 표준 라이브러리 http.server 기반 (외부 웹 프레임워크 0건, 외부 CDN/폰트/스크립트 0건).
- 기본 127.0.0.1:8787 루프백 바인딩 (비루프백은 명시적 허용 또는 컨테이너 예외 시 경고와 함께만 허용).
- CDO UX 설계 반영:
  1. 상단 고정 바: 127.0.0.1 ONLY · READ-ONLY · ZERO OUTBOUND · NO AUTO-BLOCK (HITL) (README와 1:1 일치)
  2. 라이브 하트비트: 경보 0건이어도 '정상 감시 중 · 수신 이벤트 N건 · 외부 전송 0B' 펄스 표시
  3. 1-클릭 [샘플 공격 체인 체험] DEMO 토글 (내장 합성 R19 + CORR-G04 + log_gap, 1-클릭 실데이터 복귀)
  4. 보안 코드 -> CTO 평문 1줄 번역 + 하단 고정 '자동 차단 없음 · 확인 권장 사항'
  5. 완전 철수 1줄: docker compose down -v (흔적 0 완전 철수)
"""

from __future__ import annotations

import datetime as dt
import json
import stat
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from artex_shield import ensure_import_path
from artex_shield.ai_triage import (
    LEGAL_NOTICE,
    anonymize_alerts_for_triage,
    mask_sensitive_text,
    run_triage,
)
from artex_shield.health_report import DEFAULT_RULES, RULE_PLAIN_TRANSLATIONS, translate_rule
from artex_shield.standards import NON_CERTIFICATION_NOTICE, load_all_rule_standards

ensure_import_path()

from dashboard.server import (  # noqa: E402
    HTML as BASE_INSPECTOR_HTML,
    LOOPBACK_HOSTS,
    SECURITY_HEADERS,
    _ALERT_ID_RE,
    _container_bind_allowed,
    _sanitize_dfir_obj,
    build_inspector_payload,
    load_dfir_graph,
    load_report,
)

DEFAULT_DASHBOARD_PORT = 8787
MAX_ALERTS_LIMIT = 500
TRUST_BAR_BADGE = "127.0.0.1 ONLY · READ-ONLY · ZERO OUTBOUND · NO AUTO-BLOCK (HITL)"

# 내장 합성 DEMO 공격 체인 (실제 IP·회사명 0건, RFC-safe 익명 표기만 사용)
DEMO_SYNTHETIC_ALERTS: list[dict[str, Any]] = [
    {
        "alert_id": "demo-r19-001",
        "rule_id": "R19",
        "title": "Linux Webroot Script / Persistence Creation (DEMO)",
        "severity": "critical",
        "level": "critical",
        "src_ip_anon": "198.51.100.x",
        "host": "HOST-01",
        "timestamp_utc": "2026-12-25T14:05:12Z",
        "matched_count": 3,
        "evidence_summary": "웹루트(/var/www/html/.cache_sync.php) 신규 스크립트 생성 + cron 지속성 시도 (합성 DEMO)",
        "correlated_rules": ["R17", "R19"],
        "requires_hitl": True,
    },
    {
        "alert_id": "demo-corr-g04-002",
        "rule_id": "CORR-G04",
        "title": "CloudTrail Privilege Escalation -> Secret Enum -> Remote Exec (DEMO)",
        "severity": "critical",
        "level": "critical",
        "src_ip_anon": "198.51.100.x",
        "host": "HOST-CLOUD-01",
        "timestamp_utc": "2026-12-25T14:08:44Z",
        "matched_count": 4,
        "evidence_summary": "AttachRolePolicy -> BatchGetSecretValue -> SSM SendCommand 교차 상관 체인 (합성 DEMO)",
        "correlated_rules": ["R13", "R09", "R22"],
        "requires_hitl": True,
    },
    {
        "alert_id": "demo-log-gap-003",
        "rule_id": "log_gap",
        "title": "log_gap(queue_drop, 12건) — 로그 누락으로 추정 등급 (DEMO)",
        "severity": "medium",
        "level": "medium",
        "src_ip_anon": "unknown",
        "host": "HOST-01",
        "timestamp_utc": "2026-12-25T14:09:00Z",
        "matched_count": 12,
        "evidence_summary": "로그 수집 버퍼 12건 드롭 감지 — 해당 구간은 추정 등급으로 표기 (합성 DEMO)",
        "correlated_rules": [],
        "requires_hitl": True,
    },
]

_TOP_TRUST_BAR_HTML = f"""
<div id="artex-trust-bar" style="position:sticky;top:0;z-index:40;background:#0b1220;border-bottom:1px solid #1e293b;padding:8px 20px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;color:#e2e8f0;">
  <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
    <span id="trust-badge-text" style="padding:3px 9px;border:1px solid #22c55e;border-radius:4px;background:#052e16;color:#86efac;font-weight:700;letter-spacing:0.03em;">{TRUST_BAR_BADGE}</span>
    <span id="heartbeat-pill" style="display:inline-flex;align-items:center;gap:6px;padding:3px 9px;border:1px solid #334155;border-radius:4px;background:#111827;color:#cbd5e1;">
      <span id="heartbeat-dot" style="width:8px;height:8px;border-radius:50%;background:#22c55e;display:inline-block;"></span>
      <span id="heartbeat-text">정상 감시 중 · 수신 이벤트 0건 · 외부 전송 0B</span>
    </span>
  </div>
  <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
    <button id="demo-toggle-btn" type="button" style="cursor:pointer;padding:4px 10px;border-radius:4px;border:1px solid #3b82f6;background:#1d4ed8;color:#ffffff;font-weight:700;font-size:12px;">[샘플 공격 체인 체험]</button>
  </div>
</div>
<div id="demo-mode-banner" style="display:none;background:#451a03;border-bottom:1px solid #f59e0b;color:#fde68a;padding:8px 20px;font-size:12.5px;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;">
  <span><strong>DEMO MODE</strong> — 내장 합성 공격 체인(<code>R19</code> 웹루트 스크립트 생성 + <code>CORR-G04</code> CloudTrail 교차 상관 + <code>log_gap</code>)을 체험 중입니다. 실제 운영 데이터가 아닙니다.</span>
  <button id="demo-exit-btn" type="button" style="cursor:pointer;padding:3px 9px;border-radius:4px;border:1px solid #fcd34d;background:#78350f;color:#fef3c7;font-weight:700;font-size:12px;">[실데이터로 복귀]</button>
</div>
"""

_SHADOW_LIVE_WIDGET = """
<section id="shadow-live-panel" class="card" style="margin:16px 24px;padding:16px;border:1px solid #263042;background:#111827;border-radius:8px;">
  <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:12px;">
    <div>
      <strong style="font-size:15px;color:#f8fafc;">Shadow Mode Live · Evidence Receipts &amp; CTO 평문 번역</strong>
      <span id="shadow-live-mode" style="margin-left:8px;font-size:12px;padding:2px 8px;border:1px solid #334155;border-radius:4px;color:#93c5fd;">LIVE</span>
      <button id="std-toggle-btn" type="button" style="margin-left:8px;font-size:11px;padding:2px 8px;border:1px solid #334155;border-radius:4px;background:#0b0f17;color:#94a3b8;cursor:pointer;">표준·ASN 표시: OFF</button>
    </div>
    <div style="font-size:12px;color:#94a3b8;">
      <span>자동 차단: OFF (HITL 필수)</span> · <span id="shadow-live-updated">갱신 대기</span>
    </div>
  </div>
  <div id="shadow-live-kpis" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin-bottom:12px;">
    <div style="padding:10px;border:1px solid #1f2937;background:#0b0f17;border-radius:6px;">
      <div style="font-size:11px;color:#94a3b8;">총 경보</div>
      <div id="kpi-total-alerts" style="font-size:20px;font-weight:700;color:#f8fafc;">-</div>
    </div>
    <div style="padding:10px;border:1px solid #1f2937;background:#0b0f17;border-radius:6px;">
      <div style="font-size:11px;color:#94a3b8;">HIGH / CRITICAL / CORR-*</div>
      <div id="kpi-high-alerts" style="font-size:20px;font-weight:700;color:#fca5a5;">-</div>
    </div>
    <div style="padding:10px;border:1px solid #1f2937;background:#0b0f17;border-radius:6px;">
      <div style="font-size:11px;color:#94a3b8;">영속 상태 / 솔트 권한</div>
      <div id="kpi-state-status" style="font-size:14px;font-weight:600;color:#cbd5e1;">-</div>
    </div>
    <div style="padding:10px;border:1px solid #1f2937;background:#0b0f17;border-radius:6px;">
      <div style="font-size:11px;color:#94a3b8;">증거 영수증 (SHA-256)</div>
      <div id="kpi-receipt-id" style="font-size:13px;font-weight:600;color:#86efac;">-</div>
    </div>
  </div>
  <div id="shadow-plain-signals" style="padding:10px;border:1px solid #1f2937;background:#0b0f17;border-radius:6px;font-size:13px;color:#cbd5e1;margin-bottom:10px;">
    시그널 평문 번역을 불러오는 중...
  </div>
  <div id="shadow-receipts-box" style="padding:10px;border:1px solid #1f2937;background:#0b0f17;border-radius:6px;font-size:13px;color:#cbd5e1;">
    증거 영수증 및 Triage 요약을 불러오는 중...
  </div>
  <div id="shadow-recommended-action" style="margin-top:10px;padding:8px 10px;border-left:3px solid #60a5fa;background:#0b0f17;font-size:12.5px;color:#e2e8f0;">
    자동 차단 없음 · 확인 권장 사항: 경보 0건 시 정상 감시 중입니다. 우측 상단 <strong>[샘플 공격 체인 체험]</strong>으로 R19·CORR-G04 탐지 화면을 즉시 미리 볼 수 있습니다.
  </div>
</section>
<footer id="artex-undo-footer" style="margin:12px 24px 24px 24px;padding:10px 14px;border:1px solid #1f2937;background:#0b0f17;border-radius:6px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;font-size:12px;color:#94a3b8;">
  <span>완전 철수 (흔적 0 삭제): <code style="color:#f8fafc;background:#1e293b;padding:2px 6px;border-radius:4px;">docker compose down -v</code></span>
  <span>__TRUST_BAR_BADGE__</span>
</footer>
<script>
(function(){
  var demoMode = new URLSearchParams(location.search).get('demo') === '1';
  var showStandards = __SHOW_STANDARDS_INIT__ || new URLSearchParams(location.search).get('show_standards') === '1';
  var STANDARDS_NOTICE = '__STANDARDS_NOTICE__';
  function formatStdPills(a){
    var pills = [];
    if(showStandards && a && a.standards){
      (a.standards.owasp_agentic || []).forEach(function(x){ pills.push('OWASP ' + x); });
      (a.standards.cwe || []).forEach(function(x){ pills.push(x); });
      (a.standards.opencre_ref || []).forEach(function(x){ pills.push('CRE ' + x); });
    }
    if(a && (a.src_asn || a.src_asn_org || a.src_country)){
      var asnParts = [a.src_asn || '', a.src_asn_org || '', a.src_country ? '(' + a.src_country + ')' : ''].filter(Boolean);
      if(asnParts.length) pills.push('ASN ' + asnParts.join(' '));
    }
    return pills;
  }
  function updateStdToggleBtn(){
    var sb = document.getElementById('std-toggle-btn');
    if(!sb) return;
    sb.textContent = '표준·ASN 표시: ' + (showStandards ? 'ON' : 'OFF');
    sb.style.borderColor = showStandards ? '#60a5fa' : '#334155';
    sb.style.color = showStandards ? '#dbeafe' : '#94a3b8';
  }
  var savedMetrics = null;
  var METRIC_IDS = ['c-evid','st-eps','st-last','c-rate','c-rows'];
  function setTxt(id, v){ var el = document.getElementById(id); if(el) el.textContent = v; }
  function applyDemoMetrics(){
    if(demoMode){
      if(!savedMetrics){
        savedMetrics = {};
        METRIC_IDS.forEach(function(id){ var el = document.getElementById(id); savedMetrics[id] = el ? el.textContent : '-'; });
      }
      setTxt('c-evid', '합성 DEMO');
      setTxt('st-eps', '42.0 (DEMO)');
      setTxt('st-last', '방금 전 (DEMO)');
      setTxt('c-rate', '100% (3/3)');
      setTxt('c-rows', '0행 (DEMO)');
    } else if(savedMetrics){
      METRIC_IDS.forEach(function(id){ setTxt(id, savedMetrics[id]); });
      savedMetrics = null;
    }
  }
  function decorateAlertRows(){
    // 행 클릭 힌트('› 상세') + '근거' 칸 평문 1줄 우선 노출(원문 기술 체인은 보조 줄).
    var headRow = document.querySelector('#alerts thead tr');
    if(headRow && !headRow.querySelector('th.col-detail')){
      var th = document.createElement('th');
      th.className = 'col-detail';
      th.textContent = '상세';
      headRow.appendChild(th);
    }
    var byId = {};
    (typeof ALERTS !== 'undefined' ? ALERTS : []).forEach(function(a, i){ byId[alertKeyOf(a, i)] = a; });
    document.querySelectorAll('#alerts tbody tr').forEach(function(tr){
      if(tr.classList.contains('empty-row')){
        var ec = tr.querySelector('td');
        if(ec) ec.colSpan = 8;
        return;
      }
      var a = byId[tr.dataset.aid] || {};
      var ev = tr.querySelector('td.col-ev');
      if(ev && a.plain_ko && !ev.querySelector('.ev-plain')){
        var raw = ev.textContent;
        ev.textContent = '';
        var p1 = document.createElement('span'); p1.className = 'ev-plain'; p1.textContent = a.plain_ko;
        ev.appendChild(p1);
        if(raw && raw !== a.plain_ko){
          var p2 = document.createElement('span'); p2.className = 'ev-raw'; p2.textContent = '원문: ' + raw;
          ev.appendChild(p2);
        }
      }
      if(ev){
        var oldMeta = ev.querySelector('.ev-std-meta');
        if(oldMeta) oldMeta.remove();
        var pills = formatStdPills(a);
        if(pills.length){
          var box = document.createElement('div');
          box.className = 'ev-std-meta';
          pills.forEach(function(txt){
            var sp = document.createElement('span');
            sp.className = 'std-pill';
            sp.textContent = txt;
            box.appendChild(sp);
          });
          var note = document.createElement('span');
          note.className = 'std-note';
          note.textContent = '참고용 식별자(인증 아님)';
          box.appendChild(note);
          ev.appendChild(box);
        }
      }
      if(!tr.querySelector('td.col-detail')){
        var td = document.createElement('td');
        td.className = 'col-detail';
        td.setAttribute('data-label', '상세');
        var hint = document.createElement('span');
        hint.className = 'row-detail-hint';
        hint.textContent = '› 상세';
        td.appendChild(hint);
        tr.appendChild(td);
      }
    });
  }
  function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[c];});}
  function updateDemoChrome(){
    var banner = document.getElementById('demo-mode-banner');
    var btn = document.getElementById('demo-toggle-btn');
    var modeTag = document.getElementById('shadow-live-mode');
    if(banner) banner.style.display = demoMode ? 'flex' : 'none';
    if(btn){
      // DEMO 중 복귀 버튼은 호박색 DEMO 배너 우측 1곳에만 둔다(중복 CTA 제거).
      btn.style.display = demoMode ? 'none' : '';
      btn.textContent = '[샘플 공격 체인 체험]';
    }
    applyDemoMetrics();
    if(modeTag) modeTag.textContent = demoMode ? 'DEMO' : 'LIVE';
  }
  async function refreshShadow(){
    try{
      var q = demoMode ? '?demo=1' : '';
      var sRes = await fetch('/api/summary' + q);
      if(!sRes.ok) return;
      var s = await sRes.json();
      var total = (s.alerts && s.alerts.total) || 0;
      var high = (s.alerts && s.alerts.high_priority_count) || 0;
      document.getElementById('kpi-total-alerts').textContent = String(total);
      document.getElementById('kpi-high-alerts').textContent = String(high);
      var hb = s.heartbeat || {};
      var evObs = hb.events_observed != null ? hb.events_observed : total;
      var hbEl = document.getElementById('heartbeat-text');
      if(hbEl){
        hbEl.textContent = (demoMode ? 'DEMO 체험 중' : '정상 감시 중') + ' · 수신 이벤트 ' + evObs + '건 · 외부 전송 0B';
      }
      var st = s.state_file || {};
      document.getElementById('kpi-state-status').textContent = st.exists ? (st.size_bytes + ' B / salt ' + (st.salt_mode_octal || 'n/a')) : '미생성 (단발/대기)';
      var rc = s.triage || {};
      document.getElementById('kpi-receipt-id').textContent = rc.receipt_id || 'offline';

      var aRes = await fetch('/api/alerts' + (demoMode ? '?demo=1&limit=10' : '?limit=10'));
      if(aRes.ok){
        var aDoc = await aRes.json();
        var list = aDoc.alerts || [];
        var sigBox = document.getElementById('shadow-plain-signals');
        var recBox = document.getElementById('shadow-recommended-action');
        if(list.length === 0){
          sigBox.innerHTML = '<span style="color:#86efac;"><strong>현재 탐지된 이상 징후 0건</strong></span> — 정상 감시 중(외부 전송 0B). 우측 상단 <code>[샘플 공격 체인 체험]</code> 버튼으로 R19·CORR-G04 화면을 바로 체험할 수 있습니다.';
          recBox.innerHTML = '자동 차단 없음 · 확인 권장 사항: 현재 추가 조치 불필요 (정상 감시 유지)';
        } else {
          var rows = '<div style="font-size:12px;color:#93c5fd;margin-bottom:6px;"><strong>보안 코드 → CTO 평문 1줄 번역</strong></div>';
          list.slice(0, 6).forEach(function(it){
            rows += '<div style="padding:6px 0;border-top:1px solid #1f2937;">';
            rows += '<code><strong>' + esc(it.rule_id) + '</strong></code> ';
            rows += '<span style="font-size:11px;padding:1px 6px;border-radius:3px;background:#1e293b;color:#fca5a5;">' + esc(String(it.severity||'medium').toUpperCase()) + '</span> ';
            rows += '<span>' + esc(it.plain_ko || it.title || '') + '</span>';
            if(it.plain_en){ rows += ' <span style="color:#94a3b8;font-size:11.5px;">(' + esc(it.plain_en) + ')</span>'; }
            rows += '</div>';
          });
          sigBox.innerHTML = rows;
          var firstCheck = list[0].recommended_check || '관련 호스트 로그 및 인증 이력 확인';
          recBox.innerHTML = '자동 차단 없음 · 확인 권장 사항: <strong>' + esc(firstCheck) + '</strong>';
        }
      }

      var rRes = await fetch('/api/receipts' + q);
      if(rRes.ok){
        var r = await rRes.json();
        var rcpt = r.evidence_receipt || {};
        var items = r.items || r.triage_items || [];
        var box = document.getElementById('shadow-receipts-box');
        if(items.length === 0){
          box.innerHTML = 'HIGH/CRITICAL/CORR-* 대상 경보가 없습니다. (Receipt <code>' + esc(rcpt.receipt_id || '-') + '</code> · 평문 IP 위반 ' + esc(rcpt.plaintext_ip_count || 0) + '건)';
        } else {
          var html = '<div style="margin-bottom:6px;color:#93c5fd;">Receipt <code>' + esc(rcpt.receipt_id) + '</code> · SHA-256 <code>' + esc((rcpt.payload_sha256||'').slice(0,16)) + '...</code> · Provider: <strong>' + esc(r.provider_effective||'offline') + '</strong></div>';
          items.slice(0,5).forEach(function(it){
            html += '<div style="margin-top:8px;padding-top:8px;border-top:1px solid #1f2937;">';
            html += '<div><strong>' + esc(it.rule_id) + '</strong> (' + esc(it.severity) + ' · ' + esc(it.alert_count) + '건)</div>';
            (it.summary_lines||[]).forEach(function(ln){ html += '<div style="margin-top:2px;">• ' + esc(ln) + '</div>'; });
            html += '</div>';
          });
          box.innerHTML = html;
        }
      }
      document.getElementById('shadow-live-updated').textContent = '최근 갱신: ' + new Date().toLocaleTimeString();
    }catch(_e){}
  }
  async function refreshMainTable(){
    // DEMO 토글 시 상단 '탐지 경보' 표(행 클릭 → 우측 DFIR Inspector)도 같은 모드로 다시 불러온다.
    try{
      var qp = [];
      if(demoMode) qp.push('demo=1');
      if(showStandards) qp.push('show_standards=1');
      var res = await fetch('/api/report' + (qp.length ? '?' + qp.join('&') : ''));
      if(!res.ok) return;
      var d = await res.json();
      var emptyEl = document.getElementById('empty');
      var alerts = (d && d.alerts) ? d.alerts.slice() : [];
      if(!d || (!d.available && alerts.length === 0)){
        if(emptyEl) emptyEl.hidden = false;
        ALERTS = [];
        document.getElementById('c-alerts').textContent = '-';
        setCritKpi(0);
        renderFilters(); renderAlerts(); decorateAlertRows();
        return;
      }
      if(emptyEl) emptyEl.hidden = true;
      ALERTS = alerts.map(function(a,i){return {a:a,i:i};}).sort(function(x,y){return rank(x.a)-rank(y.a)||x.i-y.i;}).map(function(x){return x.a;}).slice(0,MAX_ROWS);
      document.getElementById('c-alerts').textContent = String(alerts.length);
      setCritKpi(alerts.filter(function(a){return lvl(a)==='critical';}).length);
      renderFilters(); renderAlerts(); decorateAlertRows();
    }catch(_e){}
  }
  var tBtn = document.getElementById('demo-toggle-btn');
  if(tBtn){ tBtn.addEventListener('click', function(){ demoMode = !demoMode; updateDemoChrome(); refreshShadow(); refreshMainTable(); }); }
  var eBtn = document.getElementById('demo-exit-btn');
  if(eBtn){ eBtn.addEventListener('click', function(){ demoMode = false; updateDemoChrome(); refreshShadow(); refreshMainTable(); }); }
  var sBtn = document.getElementById('std-toggle-btn');
  if(sBtn){
    sBtn.addEventListener('click', function(){
      showStandards = !showStandards;
      updateStdToggleBtn();
      refreshMainTable();
    });
  }
  // 공격 흐름 상세 (DFIR) 드로어에 표준 식별자·ASN 참고 블록 주입 (데이터 존재 시)
  var drawerEl = document.getElementById('inspector-drawer');
  if(drawerEl && typeof MutationObserver !== 'undefined'){
    var renderDrawerStd = function(){
      var body = document.getElementById('ins-body');
      if(!body || drawerEl.hidden) return;
      var existing = body.querySelector('.ins-std-box');
      if(existing) existing.remove();
      var aid = typeof SELECTED_AID !== 'undefined' ? SELECTED_AID : null;
      if(!aid || typeof ALERTS === 'undefined') return;
      var match = null;
      ALERTS.forEach(function(a, i){ if(alertKeyOf(a, i) === aid) match = a; });
      if(!match) return;
      var pills = formatStdPills(match);
      if(!pills.length) return;
      var box = document.createElement('div');
      box.className = 'ins-std-box';
      box.innerHTML = '<div class="ins-std-title">참고 표준 식별자 · ASN (오프라인)</div>' +
        '<div class="ev-std-meta">' + pills.map(function(p){ return '<span class="std-pill">' + esc(p) + '</span>'; }).join('') + '</div>' +
        '<div class="std-note">' + esc(STANDARDS_NOTICE) + '</div>';
      body.insertBefore(box, body.firstChild);
    };
    new MutationObserver(renderDrawerStd).observe(drawerEl, { attributes: true, attributeFilter: ['hidden'], childList: true, subtree: true });
  }
  updateStdToggleBtn();
  updateDemoChrome();
  refreshShadow();
  if(demoMode || showStandards){ refreshMainTable(); }
  decorateAlertRows();
  setTimeout(decorateAlertRows, 800);
  setInterval(refreshShadow, 5000);
})();
</script>
"""


_ONBOARDING_STYLE = """<style>
.row-detail-hint{display:inline-block;padding:1px 7px;border:1px solid #334155;border-radius:3px;color:#93c5fd;font-size:11px;white-space:nowrap}
#alerts tbody tr[data-aid]{cursor:pointer}
#alerts tbody tr[data-aid]:hover .row-detail-hint{border-color:#60a5fa;color:#dbeafe}
.ev-plain{display:block;color:#e2e8f0}
.ev-raw{display:block;margin-top:2px;color:#94a3b8;font-size:11px}
.ev-std-meta{display:flex;flex-wrap:wrap;align-items:center;gap:4px;margin-top:4px}
.std-pill{display:inline-block;padding:1px 6px;border:1px solid #334155;border-radius:3px;background:#0f172a;color:#93c5fd;font-size:10.5px;font-family:ui-monospace,monospace}
.std-note{font-size:10.5px;color:#94a3b8;margin-left:2px}
.ins-std-box{margin:0 0 10px 0;padding:8px 10px;border:1px solid #1f2937;border-radius:6px;background:#0b0f17}
.ins-std-title{font-size:11.5px;font-weight:600;color:#cbd5e1;margin-bottom:4px}
</style>"""


def build_shadow_dashboard_html(*, show_standards: bool = False) -> str:
    html_out = BASE_INSPECTOR_HTML
    if "<body>" in html_out:
        html_out = html_out.replace("<body>", "<body>\n" + _TOP_TRUST_BAR_HTML, 1)
    else:
        html_out = _TOP_TRUST_BAR_HTML + html_out
    widget = (
        _SHADOW_LIVE_WIDGET
        .replace("__TRUST_BAR_BADGE__", TRUST_BAR_BADGE)
        .replace("__SHOW_STANDARDS_INIT__", "true" if show_standards else "false")
        .replace("__STANDARDS_NOTICE__", NON_CERTIFICATION_NOTICE)
    )
    if "</body>" in html_out:
        html_out = html_out.replace("</body>", widget + "\n</body>", 1)
    else:
        html_out = html_out + widget
    # 온보딩 평문화: 타이틀 옆 중복 회색 알약 제거 + 'DFIR Inspector' → '공격 흐름 상세 (DFIR)'
    html_out = html_out.replace('<span class="pill">127.0.0.1 · READ-ONLY · HITL ENFORCED</span>', '', 1)
    html_out = html_out.replace('경보 행 클릭 → 우측 DFIR Inspector', '경보 행 클릭(› 상세) → 우측 공격 흐름 상세 (DFIR)')
    html_out = html_out.replace('DFIR Inspector', '공격 흐름 상세 (DFIR)')
    html_out = html_out.replace('상세 Inspector 열기', '공격 흐름 상세 열기')
    html_out = html_out.replace('</head>', _ONBOARDING_STYLE + '\n</head>', 1)
    return html_out


SHADOW_DASHBOARD_HTML = build_shadow_dashboard_html()


def _has_traversal(raw_path: str) -> bool:
    low = raw_path.lower()
    if "\x00" in raw_path or ".." in raw_path or "\\" in raw_path:
        return True
    if "%2e" in low or "%5c" in low or "%00" in low:
        return True
    decoded = unquote(raw_path)
    if ".." in decoded or "\\" in decoded or "\x00" in decoded:
        return True
    return False


def _is_demo_query(qs: dict[str, list[str]]) -> bool:
    val = ((qs.get("demo") or ["0"])[0] or "").strip().lower()
    return val in {"1", "true", "yes", "on"}


def _enrich_plain_translations(
    alerts: list[dict[str, Any]],
    *,
    raw_alerts: list[dict[str, Any]] | None = None,
    standards_registry: dict[str, dict[str, list[str]]] | None = None,
    include_standards: bool = False,
) -> list[dict[str, Any]]:
    enriched: list[dict[str, Any]] = []
    for idx, a in enumerate(alerts):
        item = dict(a)
        rid = str(item.get("rule_id") or "UNKNOWN").upper()
        tr = translate_rule(rid)
        item["plain_ko"] = tr["ko"]
        item["plain_en"] = tr["en"]
        item["recommended_check"] = tr["check"]
        src_raw = raw_alerts[idx] if raw_alerts and idx < len(raw_alerts) else a
        for k in ("src_asn", "src_asn_org", "src_country"):
            val = src_raw.get(k)
            if val:
                item[k] = mask_sensitive_text(str(val))
        if include_standards and standards_registry and rid in standards_registry:
            item["standards"] = standards_registry[rid]
        enriched.append(item)
    return enriched


def _read_alerts_live(alerts_path: Path | None, report_path: Path | None) -> list[dict[str, Any]]:
    if alerts_path is not None and alerts_path.exists():
        rows: list[dict[str, Any]] = []
        for line in alerts_path.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                rows.append(obj)
        return rows
    if report_path is not None and report_path.exists():
        rep = load_report(report_path)
        alerts = rep.get("alerts")
        if isinstance(alerts, list):
            return [a for a in alerts if isinstance(a, dict)]
    return []


def _read_state_metadata(state_file: Path | None) -> dict[str, Any]:
    if state_file is None or not state_file.exists():
        return {
            "configured": state_file is not None,
            "exists": False,
            "size_bytes": 0,
            "mtime_utc": None,
            "salt_file_exists": False,
            "salt_mode_octal": None,
        }
    st = state_file.stat()
    mtime_utc = dt.datetime.fromtimestamp(st.st_mtime, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    salt_path = Path(str(state_file) + ".salt")
    salt_exists = salt_path.exists()
    salt_mode = oct(stat.S_IMODE(salt_path.stat().st_mode)) if salt_exists else None
    return {
        "configured": True,
        "exists": True,
        "size_bytes": st.st_size,
        "mtime_utc": mtime_utc,
        "salt_file_exists": salt_exists,
        "salt_mode_octal": salt_mode,
    }


def _read_triage_live(triage_path: Path | None, alerts: list[dict[str, Any]], *, demo: bool = False) -> dict[str, Any]:
    if not demo and triage_path is not None and triage_path.exists():
        try:
            data = json.loads(triage_path.read_text(encoding="utf-8", errors="replace"))
            if isinstance(data, dict) and "evidence_receipt" in data:
                return _sanitize_dfir_obj(data)
        except json.JSONDecodeError:
            pass
    return run_triage(alerts, provider="offline")


def _summarize_alerts(alerts: list[dict[str, Any]]) -> dict[str, Any]:
    by_sev: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    high_priority = 0
    for a in alerts:
        sev = str(a.get("severity") or a.get("level") or "unknown").lower()
        rid = str(a.get("rule_id") or "UNKNOWN").upper()
        by_sev[sev] = by_sev.get(sev, 0) + 1
        by_rule[rid] = by_rule.get(rid, 0) + 1
        if sev in {"high", "critical"} or rid.startswith("CORR-"):
            high_priority += 1
    return {
        "total": len(alerts),
        "high_priority_count": high_priority,
        "by_severity": by_sev,
        "by_rule": by_rule,
    }


def make_shadow_dashboard_server(
    report_path: Path | None = None,
    *,
    alerts_path: Path | None = None,
    state_file: Path | None = None,
    triage_path: Path | None = None,
    dfir_graph_path: Path | None = None,
    host: str = "127.0.0.1",
    port: int = DEFAULT_DASHBOARD_PORT,
    allow_non_loopback: bool = False,
    show_standards: bool = False,
) -> ThreadingHTTPServer:
    """실시간 Shadow Mode + DFIR Inspector 로컬 대시보드 서버를 생성한다."""
    is_loopback = host in LOOPBACK_HOSTS
    if not is_loopback:
        if allow_non_loopback or _container_bind_allowed():
            print(
                f"[경고][dashboard] 비루프백 주소({host})에 바인딩합니다. "
                "호스트 방화벽 또는 Docker 포트 매핑을 127.0.0.1로 제한하세요.",
                file=sys.stderr,
            )
        else:
            raise ValueError(
                f"대시보드는 기본적으로 루프백(127.0.0.1)에만 바인딩합니다: {host!r} "
                "(명시적 --host 지정 또는 ARTEX_ALLOW_CONTAINER_BIND=1 필요)"
            )

    standards_registry = load_all_rule_standards(DEFAULT_RULES) if DEFAULT_RULES.exists() else {}
    html_bytes = build_shadow_dashboard_html(show_standards=show_standards).encode("utf-8")
    live_mode = any(p is not None for p in (alerts_path, state_file, triage_path))
    binding_label = "loopback-only" if is_loopback else "explicit-host"

    class ShadowDashboardHandler(BaseHTTPRequestHandler):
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

        def _send_json(self, code: int, payload: Any) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self._send(code, body, "application/json; charset=utf-8")

        def do_GET(self) -> None:  # noqa: N802
            if _has_traversal(self.path):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_path"})
                return

            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)
            scenario = (qs.get("scenario") or ["default"])[0]
            demo = _is_demo_query(qs)

            if path in ("/", "/index.html"):
                self._send(HTTPStatus.OK, html_bytes, "text/html; charset=utf-8")
                return

            if path in ("/api/health", "/health"):
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "status": "ok",
                        "service": "artex-shield-dashboard",
                        "mode": "shadow-live" if live_mode else "batch",
                        "binding": binding_label,
                        "trust_badge": TRUST_BAR_BADGE,
                        "outbound_bytes": 0,
                        "auto_action_disabled": True,
                    },
                )
                return

            if path == "/api/demo/scenario":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "demo_mode": True,
                        "alerts": _enrich_plain_translations(DEMO_SYNTHETIC_ALERTS),
                        "trust_badge": TRUST_BAR_BADGE,
                        "auto_action_disabled": True,
                    },
                )
                return

            if path == "/api/summary":
                alerts = list(DEMO_SYNTHETIC_ALERTS) if demo else _read_alerts_live(alerts_path, report_path)
                state_meta = _read_state_metadata(state_file)
                triage_doc = _read_triage_live(triage_path, alerts, demo=demo)
                rcpt = triage_doc.get("evidence_receipt") or {}
                events_observed = sum(int(a.get("matched_count") or 1) for a in alerts)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "status": "ok",
                        "mode": "demo" if demo else ("shadow-live" if live_mode else "batch"),
                        "demo_mode": demo,
                        "trust_badge": TRUST_BAR_BADGE,
                        "heartbeat": {
                            "status": "healthy",
                            "events_observed": events_observed,
                            "outbound_bytes": 0,
                        },
                        "alerts": _summarize_alerts(alerts),
                        "state_file": state_meta,
                        "triage": {
                            "provider_effective": triage_doc.get("provider_effective", "offline"),
                            "eligible_alerts": triage_doc.get("eligible_alerts", 0),
                            "receipt_id": rcpt.get("receipt_id"),
                            "payload_sha256": rcpt.get("payload_sha256"),
                            "plaintext_ip_count": rcpt.get("plaintext_ip_count", 0),
                        },
                        "plain_translations_count": len(RULE_PLAIN_TRANSLATIONS),
                        "undo_command": "docker compose down -v",
                        "auto_action_disabled": True,
                        "legal_notice": LEGAL_NOTICE,
                    },
                )
                return

            if path == "/api/alerts":
                alerts = list(DEMO_SYNTHETIC_ALERTS) if demo else _read_alerts_live(alerts_path, report_path)
                sev_filter = {
                    s.strip().lower()
                    for raw in qs.get("severity", [])
                    for s in raw.split(",")
                    if s.strip()
                }
                if sev_filter:
                    alerts = [
                        a
                        for a in alerts
                        if str(a.get("severity") or a.get("level") or "").lower() in sev_filter
                    ]
                try:
                    limit = int((qs.get("limit") or ["200"])[0])
                except ValueError:
                    limit = 200
                limit = max(1, min(limit, MAX_ALERTS_LIMIT))
                sliced = alerts[-limit:]
                req_std = show_standards or ((qs.get("show_standards") or ["0"])[0].strip().lower() in {"1", "true", "yes", "on"})
                sanitized = _enrich_plain_translations(
                    anonymize_alerts_for_triage(sliced),
                    raw_alerts=sliced,
                    standards_registry=standards_registry,
                    include_standards=req_std,
                )
                payload_alerts: dict[str, Any] = {
                    "total": len(alerts),
                    "returned": len(sanitized),
                    "demo_mode": demo,
                    "show_standards": req_std,
                    "alerts": sanitized,
                    "auto_action_disabled": True,
                }
                if req_std:
                    payload_alerts["standards_notice"] = NON_CERTIFICATION_NOTICE
                self._send_json(HTTPStatus.OK, payload_alerts)
                return

            if path == "/api/receipts":
                alerts = list(DEMO_SYNTHETIC_ALERTS) if demo else _read_alerts_live(alerts_path, report_path)
                triage_doc = _read_triage_live(triage_path, alerts, demo=demo)
                self._send_json(HTTPStatus.OK, triage_doc)
                return

            if path == "/api/report":
                rep = load_report(report_path)
                if demo or (alerts_path is not None and alerts_path.exists()):
                    live_alerts = list(DEMO_SYNTHETIC_ALERTS) if demo else _read_alerts_live(alerts_path, None)
                    rep = dict(rep)
                    if demo:
                        # DEMO 합성 체인은 리포트 파일이 없어도 탐지 경보 표·DFIR Inspector에 표시한다.
                        rep["available"] = True
                        rep["demo_mode"] = True
                    rep["alerts"] = [
                        {
                            "alert_id": mask_sensitive_text(str(a.get("alert_id") or f"al-{idx+1}")),
                            "rule_id": str(a.get("rule_id") or "UNKNOWN"),
                            "title": mask_sensitive_text(str(a.get("title") or "")),
                            "level": str(a.get("level") or a.get("severity") or "medium").lower(),
                            "severity": str(a.get("severity") or a.get("level") or "medium").lower(),
                            "src_ip_anon": mask_sensitive_text(str(a.get("src_ip_anon") or a.get("src_ip") or "unknown")),
                            "host": mask_sensitive_text(str(a.get("host") or "unknown")),
                            "timestamp_utc": str(a.get("timestamp_utc") or a.get("timestamp") or ""),
                            "matched_count": int(a.get("matched_count") or 1),
                            "evidence_summary": mask_sensitive_text(str(a.get("evidence_summary") or "")),
                            "correlated_rules": list(a.get("correlated_rules") or []),
                            "requires_hitl": True,
                            "plain_ko": translate_rule(str(a.get("rule_id") or "UNKNOWN"))["ko"],
                            **(
                                {"standards": standards_registry[str(a.get("rule_id") or "").upper()]}
                                if (show_standards or ((qs.get("show_standards") or ["0"])[0].strip().lower() in {"1", "true", "yes", "on"}))
                                and str(a.get("rule_id") or "").upper() in standards_registry
                                else {}
                            ),
                            **{
                                k: mask_sensitive_text(str(a[k]))
                                for k in ("src_asn", "src_asn_org", "src_country")
                                if a.get(k)
                            },
                        }
                        for idx, a in enumerate(live_alerts[-MAX_ALERTS_LIMIT:])
                    ]
                self._send_json(HTTPStatus.OK, _sanitize_dfir_obj(rep))
                return

            if path == "/api/dfir/graph":
                report_data = load_report(report_path)
                graph_data = load_dfir_graph(dfir_graph_path, report_data=report_data, scenario=scenario)
                self._send_json(HTTPStatus.OK, graph_data)
                return

            if path.startswith("/api/inspector/"):
                alert_id = unquote(path[len("/api/inspector/") :])
                if not alert_id or not _ALERT_ID_RE.match(alert_id):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_alert_id"})
                    return
                report_data = load_report(report_path)
                graph_data = load_dfir_graph(dfir_graph_path, report_data=report_data, scenario=scenario)
                payload = build_inspector_payload(alert_id, report_data, graph_data)
                req_std_ins = show_standards or ((qs.get("show_standards") or ["0"])[0].strip().lower() in {"1", "true", "yes", "on"})
                if payload.get("found") and isinstance(payload.get("alert"), dict):
                    ins_rid = str(payload["alert"].get("rule_id") or "").upper()
                    if req_std_ins and ins_rid in standards_registry:
                        payload["standards"] = standards_registry[ins_rid]
                        payload["standards_notice"] = NON_CERTIFICATION_NOTICE
                code = HTTPStatus.OK if payload.get("found") else HTTPStatus.NOT_FOUND
                self._send_json(code, payload)
                return

            if path == "/favicon.ico":
                self._send(HTTPStatus.NO_CONTENT, b"", "image/x-icon")
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    return ThreadingHTTPServer((host, port), ShadowDashboardHandler)


def serve_shadow_dashboard(
    report_path: Path | None = None,
    *,
    alerts_path: Path | None = None,
    state_file: Path | None = None,
    triage_path: Path | None = None,
    dfir_graph_path: Path | None = None,
    host: str = "127.0.0.1",
    port: int = DEFAULT_DASHBOARD_PORT,
    allow_non_loopback: bool = False,
    show_standards: bool = False,
) -> None:
    server = make_shadow_dashboard_server(
        report_path,
        alerts_path=alerts_path,
        state_file=state_file,
        triage_path=triage_path,
        dfir_graph_path=dfir_graph_path,
        host=host,
        port=port,
        allow_non_loopback=allow_non_loopback,
        show_standards=show_standards,
    )
    print(f"ARTEX-Shield Shadow Mode 대시보드: http://{host}:{port}  (종료: Ctrl+C)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
