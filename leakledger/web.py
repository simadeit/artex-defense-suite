"""유출장부 (LeakLedger) 로컬 웹 UI 서버 — 2단계 제품급 반응형 한국어 UI.

특징:
- Python 표준 라이브러리(http.server)만 사용, 127.0.0.1 루프백 바인딩 강제.
- 외부 스크립트·외부 CDN·외부 폰트·외부 API 호출 0건 (100% 온디바이스).
- 보안 헤더: CSP(default-src 'self' 'unsafe-inline'), X-Content-Type-Options: nosniff,
  X-Frame-Options: DENY, Referrer-Policy: no-referrer.
- 탭 구성: ① 유출 건 등록·목록 ② S1·S2·S3 공식 대응 가이드 ③ 영세기업 문답형 체크리스트 ④ 내보내기.
- 화면 렌더링은 textContent 기반으로만 수행해 저장 데이터의 HTML 주입을 차단한다.
- 영세기업 탭은 smallbiz_qa.py 결과를 그대로 표시하며 피해액·과징금·신고 의무 여부를 산출하지 않는다.
"""

from __future__ import annotations

import json
import os
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

from .db import ALLOWED_LEAKED_FIELDS, DEFAULT_CHECKLIST_ITEMS, LedgerDB
from .guides import list_guides
from .smallbiz_qa import QUESTIONS, evaluate_smallbiz_qa

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}

SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": (
        "default-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def _container_bind_allowed() -> bool:
    """컨테이너 내부 바인딩 예외: 환경변수 ARTEX_ALLOW_CONTAINER_BIND=1 일 때만 허용.
    이 경우에도 호스트 공개는 compose의 127.0.0.1 포트 게시로 루프백에 제한한다."""
    return os.environ.get("ARTEX_ALLOW_CONTAINER_BIND") == "1"


def ensure_loopback(host: str) -> str:
    """127.0.0.1 등 루프백 주소 외 바인딩을 거부한다."""
    if host not in LOOPBACK_HOSTS and not _container_bind_allowed():
        raise ValueError(f"로컬 웹 UI는 루프백(127.0.0.1)에만 바인딩할 수 있습니다: {host!r}")
    return host


HTML_TEMPLATE = r"""<!doctype html>
<html lang="ko">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>유출장부 (LeakLedger) — 온디바이스 개인정보 유출 대응 원장</title>
  <style>
    :root { --bg:#f4f6fa; --card:#fff; --ink:#17202a; --muted:#5b6b7b; --accent:#1d4ed8; --accent-soft:#e8eefc;
            --line:#dde3ea; --ok:#15803d; --ok-bg:#dcfce7; --warn-bg:#fffbeb; --warn:#b45309; --warn-ink:#78350f; }
    * { box-sizing:border-box; }
    body { margin:0; font-family:system-ui,-apple-system,"Apple SD Gothic Neo","Malgun Gothic","Noto Sans KR",sans-serif;
           background:var(--bg); color:var(--ink); line-height:1.55; }
    header { background:linear-gradient(135deg,#0f172a,#1e3a8a); color:#fff; padding:20px 24px; }
    header h1 { margin:0; font-size:22px; letter-spacing:-0.2px; }
    header p { margin:6px 0 0; font-size:13px; color:#cbd5e1; }
    .wrap { max-width:1080px; margin:0 auto; padding:0 16px; }
    main { padding-bottom:48px; }
    .summary { display:grid; grid-template-columns:repeat(3,1fr); gap:14px; margin:18px 0; }
    .stat { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:16px 18px; }
    .stat .label { font-size:13px; color:var(--muted); }
    .stat .value { font-size:28px; font-weight:700; margin-top:2px; }
    .progress { height:10px; background:#e5e9f0; border-radius:999px; overflow:hidden; margin-top:10px; }
    .progress > div { height:100%; width:0; background:linear-gradient(90deg,#22c55e,#15803d); transition:width .25s; }
    nav.tabs { display:flex; gap:6px; overflow-x:auto; border-bottom:2px solid var(--line); margin-bottom:16px; }
    nav.tabs button { background:transparent; color:var(--muted); border:none; border-bottom:3px solid transparent;
                      padding:10px 14px; font-size:14px; font-weight:600; white-space:nowrap; border-radius:6px 6px 0 0; margin-bottom:-2px; }
    nav.tabs button[aria-selected="true"] { color:var(--accent); border-bottom-color:var(--accent); background:var(--accent-soft); }
    .panel { display:none; }
    .panel.active { display:grid; gap:16px; }
    .card { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:18px; }
    .card h2 { margin:0 0 10px; font-size:17px; }
    .notice { background:var(--warn-bg); border:1px solid #f59e0b; color:var(--warn-ink); padding:10px 14px; border-radius:8px; font-size:13px; }
    .notice.danger { background:#fef2f2; border-color:#ef4444; color:#7f1d1d; }
    label { display:block; font-weight:600; font-size:13px; margin:10px 0 4px; }
    input[type=text], input[type=search], textarea, select { width:100%; padding:8px 10px; border:1px solid var(--line);
           border-radius:8px; font-size:14px; font-family:inherit; background:#fff; }
    .grid2 { display:grid; grid-template-columns:1fr 1fr; gap:12px; }
    .chips { display:flex; flex-wrap:wrap; gap:8px; margin-top:6px; }
    .chip { background:#f1f5f9; border:1px solid var(--line); border-radius:16px; padding:4px 10px; font-size:13px; cursor:pointer; margin:0; font-weight:500; }
    button { background:var(--accent); color:#fff; border:none; border-radius:8px; padding:8px 14px; font-size:14px; cursor:pointer; font-family:inherit; }
    button.secondary { background:#475569; }
    button:focus-visible, input:focus-visible, select:focus-visible, textarea:focus-visible { outline:2px solid #93c5fd; outline-offset:2px; }
    .row { display:flex; gap:8px; flex-wrap:wrap; align-items:center; }
    .toolbar { display:grid; grid-template-columns:2fr 1fr; gap:10px; margin-bottom:8px; }
    .inc { border:1px solid var(--line); border-radius:10px; padding:12px 14px; margin-top:10px; }
    .badge { display:inline-block; background:#e2e8f0; padding:2px 8px; border-radius:12px; font-size:12px; margin-left:6px; }
    .badge.done { background:var(--ok-bg); color:var(--ok); }
    .check-item { display:block; font-weight:400; margin:4px 0; font-size:13px; }
    .mini-progress { height:6px; background:#e5e9f0; border-radius:999px; overflow:hidden; margin:6px 0; }
    .mini-progress > div { height:100%; background:#3b82f6; }
    .guide { border-left:4px solid var(--accent); padding:4px 0 4px 14px; margin:16px 0; }
    .guide h3 { margin:0 0 4px; }
    .link-row { display:flex; gap:8px; align-items:center; flex-wrap:wrap; margin:6px 0; }
    code.url { background:#f1f5f9; padding:3px 8px; border-radius:6px; font-size:13px; user-select:all; }
    .muted { color:var(--muted); font-size:12px; }
    .toast { position:fixed; bottom:18px; left:50%; transform:translateX(-50%); background:#0f172a; color:#fff;
             padding:8px 16px; border-radius:999px; font-size:13px; opacity:0; transition:opacity .2s; pointer-events:none; }
    .toast.show { opacity:1; }
    ul.clean { padding-left:18px; margin:6px 0; }
    @media (max-width: 720px) {
      .summary { grid-template-columns:1fr; }
      .grid2, .toolbar { grid-template-columns:1fr; }
      header h1 { font-size:19px; }
    }
  </style>
</head>
<body>
  <header>
    <div class="wrap">
      <h1>유출장부 (LeakLedger)</h1>
      <p>100% 로컬 기기 저장 · 외부 통신 0건 · 개인·소상공인 대응 원장 (Apache-2.0 초안 [외부 변호사 최종 확인 필요])</p>
    </div>
  </header>
  <main class="wrap">
    <section class="summary" aria-label="요약">
      <div class="stat"><div class="label">총 등록 건수</div><div class="value" id="stat-total">0</div><div class="muted">완료 <span id="stat-done">0</span>건</div></div>
      <div class="stat"><div class="label">미완료 조치 건수</div><div class="value" id="stat-pending">0</div><div class="muted">남은 체크리스트 항목 합계</div></div>
      <div class="stat"><div class="label">완료율</div><div class="value"><span id="stat-rate">0</span>%</div>
        <div class="progress" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0" id="stat-progress"><div id="stat-bar"></div></div></div>
    </section>

    <nav class="tabs" role="tablist" aria-label="유출장부 메뉴">
      <button role="tab" id="tab-ledger" aria-controls="panel-ledger" aria-selected="true">① 유출 건 등록·목록</button>
      <button role="tab" id="tab-guides" aria-controls="panel-guides" aria-selected="false">② S1·S2·S3 공식 대응 가이드</button>
      <button role="tab" id="tab-smallbiz" aria-controls="panel-smallbiz" aria-selected="false">③ 영세기업 문답형 체크리스트</button>
      <button role="tab" id="tab-export" aria-controls="panel-export" aria-selected="false">④ 내보내기</button>
    </nav>

    <section class="panel active" id="panel-ledger" role="tabpanel" aria-labelledby="tab-ledger">
      <div class="notice">
        <strong>안전 원칙:</strong> 비밀번호, 주민등록번호, 카드번호, 인증코드 원문은 절대 입력하지 마세요.
        메모에 전화번호·이메일 등이 들어가면 자동 마스킹되어 저장됩니다.
      </div>
      <div class="card">
        <h2>유출 안내 등록</h2>
        <form id="add-form">
          <div class="grid2">
            <div>
              <label for="org">피해 기관 또는 서비스명 *</label>
              <input id="org" type="text" required placeholder="예: ○○쇼핑몰" />
            </div>
            <div>
              <label for="noticed">인지 일시 (선택)</label>
              <input id="noticed" type="text" placeholder="예: 2026-12-24" />
            </div>
          </div>
          <label>유출 안내된 항목 (복수 선택)</label>
          <div id="field-chips" class="chips"></div>
          <label for="memo">메모 (선택 — 민감정보 원문 입력 금지)</label>
          <textarea id="memo" rows="2" placeholder="예: 공식 앱 공지사항에서 확인함"></textarea>
          <div class="row" style="margin-top:12px;"><button type="submit">원장에 저장</button><span id="add-msg" class="muted"></span></div>
        </form>
      </div>
      <div class="card">
        <h2>나의 유출 대응 원장</h2>
        <div class="toolbar">
          <input id="search" type="search" placeholder="기관명·유출 항목·메모 검색" aria-label="검색" />
          <select id="filter-status" aria-label="상태 필터">
            <option value="all">전체 상태</option>
            <option value="open">진행 중(open)</option>
            <option value="done">조치 완료(done)</option>
          </select>
        </div>
        <div id="incident-list" class="muted">불러오는 중...</div>
      </div>
    </section>

    <section class="panel" id="panel-guides" role="tabpanel" aria-labelledby="tab-guides">
      <div class="notice danger">
        <strong>직접 입력 원칙:</strong> 메일·문자 속 링크를 누르지 말고, 아래 공식 주소를 <strong>브라우저 주소창에 직접 입력</strong>하거나 공식 앱으로 접속하세요.
        유출장부는 어떤 사이트에도 대신 로그인하거나 정보를 입력하지 않습니다.
      </div>
      <div class="card"><div id="guides"></div></div>
    </section>

    <section class="panel" id="panel-smallbiz" role="tabpanel" aria-labelledby="tab-smallbiz">
      <div class="notice">
        <strong>별도 모듈 안내:</strong> 영세기업·소상공인용 초기 점검 도구입니다. 결과로 <strong>영향 건수 참고 구간</strong>과
        <strong>초동 30분 체크리스트</strong>만 제공합니다. 피해액·과징금·법정 신고 의무 여부는 산출하지 않으며,
        법적 판단은 <strong>[외부 변호사 최종 확인 필요]</strong> 사항입니다.
      </div>
      <div class="card">
        <h2>문답형 초기 점검</h2>
        <form id="sb-form"><div id="sb-questions"></div>
          <div class="row" style="margin-top:12px;"><button type="submit">참고 구간·초동 체크리스트 보기</button></div>
        </form>
      </div>
      <div class="card" id="sb-result-card" hidden>
        <h2>점검 결과 (참고용)</h2>
        <div id="sb-result"></div>
      </div>
    </section>

    <section class="panel" id="panel-export" role="tabpanel" aria-labelledby="tab-export">
      <div class="card">
        <h2>원장 내보내기</h2>
        <p class="muted">내보낸 파일은 이 기기에만 저장됩니다. 마스킹된 내용이라도 타인과 공유하지 마세요.</p>
        <div class="row">
          <a href="/api/export.json" download="leakledger-export.json"><button type="button">JSON 내보내기</button></a>
          <a href="/api/export.csv" download="leakledger-export.csv"><button type="button" class="secondary">CSV 내보내기</button></a>
        </div>
        <h3 style="margin-top:18px;">미리보기 (JSON)</h3>
        <pre id="export-preview" style="background:#f8fafc;border:1px solid var(--line);border-radius:8px;padding:10px;max-height:320px;overflow:auto;font-size:12px;"></pre>
      </div>
    </section>
  </main>
  <div class="toast" id="toast" role="status" aria-live="polite"></div>
  <script>
    const CHECKLIST = __CHECKLIST__;
    const FIELDS = __FIELDS__;
    const GUIDES = __GUIDES__;
    const SB_QUESTIONS = __SB_QUESTIONS__;
    let INCIDENTS = [];

    function el(tag, cls, text) {
      var n = document.createElement(tag);
      if (cls) n.className = cls;
      if (text !== undefined && text !== null) n.textContent = String(text);
      return n;
    }
    function toast(msg) {
      var t = document.getElementById('toast');
      t.textContent = msg;
      t.classList.add('show');
      setTimeout(function() { t.classList.remove('show'); }, 1600);
    }

    // 탭 전환
    var tabs = Array.prototype.slice.call(document.querySelectorAll('nav.tabs button'));
    function activateTab(id) {
      tabs.forEach(function(b) {
        var on = b.id === id;
        b.setAttribute('aria-selected', on ? 'true' : 'false');
        document.getElementById(b.getAttribute('aria-controls')).classList.toggle('active', on);
      });
      if (id === 'tab-export') loadExportPreview();
      try { history.replaceState(null, '', '#' + id.replace('tab-', '')); } catch (e) {}
    }
    tabs.forEach(function(b) { b.addEventListener('click', function() { activateTab(b.id); }); });
    (function() {
      var h = (location.hash || '').replace('#', '');
      if (h && document.getElementById('tab-' + h)) activateTab('tab-' + h);
    })();

    // 등록 폼 항목 칩
    var chipsEl = document.getElementById('field-chips');
    FIELDS.forEach(function(f, idx) {
      var lbl = el('label', 'chip');
      var cb = document.createElement('input');
      cb.type = 'checkbox'; cb.value = f; cb.id = 'f_' + idx;
      lbl.appendChild(cb); lbl.appendChild(document.createTextNode(' ' + f));
      chipsEl.appendChild(lbl);
    });

    // 가이드
    var guidesEl = document.getElementById('guides');
    GUIDES.forEach(function(g) {
      var div = el('div', 'guide');
      div.appendChild(el('h3', null, g.id + '. ' + g.title));
      div.appendChild(el('p', null, g.summary));
      var steps = el('ul', 'clean');
      g.steps.forEach(function(s) { steps.appendChild(el('li', null, s)); });
      div.appendChild(steps);
      if (g.never_do && g.never_do.length) {
        div.appendChild(el('p', 'muted', '하지 말아야 할 것:'));
        var nd = el('ul', 'clean');
        g.never_do.forEach(function(s) { nd.appendChild(el('li', null, s)); });
        div.appendChild(nd);
      }
      div.appendChild(el('p', 'muted', '공식 안내 주소 (주소창에 직접 입력):'));
      g.official_links.forEach(function(l) {
        var row = el('div', 'link-row');
        row.appendChild(el('strong', null, l.name));
        row.appendChild(el('code', 'url', l.url));
        var btn = el('button', 'secondary', '주소 복사');
        btn.type = 'button';
        btn.addEventListener('click', function() {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(l.url).then(function() { toast('주소를 복사했습니다. 주소창에 붙여넣어 접속하세요.'); },
              function() { toast('복사 실패 — 주소를 직접 입력하세요.'); });
          } else { toast('이 브라우저는 복사를 지원하지 않습니다. 주소를 직접 입력하세요.'); }
        });
        row.appendChild(btn);
        row.appendChild(el('span', 'muted', l.note));
        div.appendChild(row);
      });
      guidesEl.appendChild(div);
    });

    // 요약 카드
    function renderSummary() {
      var total = INCIDENTS.length, done = 0, checks = 0, checked = 0;
      INCIDENTS.forEach(function(inc) {
        if (inc.status === 'done') done++;
        CHECKLIST.forEach(function(c) { checks++; if (inc.checklist[c.key]) checked++; });
      });
      var rate = checks ? Math.round(checked * 100 / checks) : 0;
      document.getElementById('stat-total').textContent = total;
      document.getElementById('stat-done').textContent = done;
      document.getElementById('stat-pending').textContent = checks - checked;
      document.getElementById('stat-rate').textContent = rate;
      document.getElementById('stat-bar').style.width = rate + '%';
      document.getElementById('stat-progress').setAttribute('aria-valuenow', rate);
    }

    // 목록 + 검색/필터
    function renderList() {
      var q = document.getElementById('search').value.trim().toLowerCase();
      var st = document.getElementById('filter-status').value;
      var listEl = document.getElementById('incident-list');
      listEl.textContent = '';
      if (!INCIDENTS.length) { listEl.appendChild(el('p', 'muted', '아직 등록된 유출 안내가 없습니다.')); return; }
      var shown = INCIDENTS.filter(function(inc) {
        if (st !== 'all' && inc.status !== st) return false;
        if (!q) return true;
        var hay = (inc.organization + ' ' + inc.leaked_items.join(' ') + ' ' + (inc.memo || '')).toLowerCase();
        return hay.indexOf(q) !== -1;
      });
      if (!shown.length) { listEl.appendChild(el('p', 'muted', '검색·필터 조건에 맞는 항목이 없습니다.')); return; }
      shown.forEach(function(inc) {
        var wrap = el('div', 'inc');
        var head = el('div');
        head.appendChild(el('strong', null, '#' + inc.id + ' ' + inc.organization));
        head.appendChild(el('span', inc.status === 'done' ? 'badge done' : 'badge', inc.status + ' (' + inc.progress + ')'));
        head.appendChild(el('span', 'muted', '  인지: ' + inc.noticed_at));
        wrap.appendChild(head);
        var parts = String(inc.progress || '0/0').split('/');
        var mp = el('div', 'mini-progress'); var mb = el('div');
        mb.style.width = (parseInt(parts[1], 10) ? Math.round(parseInt(parts[0], 10) * 100 / parseInt(parts[1], 10)) : 0) + '%';
        mp.appendChild(mb); wrap.appendChild(mp);
        wrap.appendChild(el('div', 'muted', '항목(마스킹 표시): ' + inc.leaked_items.join(', ')));
        if (inc.memo) wrap.appendChild(el('div', 'muted', '메모: ' + inc.memo));
        var box = el('div'); box.style.marginTop = '6px';
        CHECKLIST.forEach(function(c) {
          var lbl = el('label', 'check-item');
          var cb = document.createElement('input');
          cb.type = 'checkbox'; cb.checked = !!inc.checklist[c.key];
          cb.addEventListener('change', function() { toggleCheck(inc.id, c.key, cb.checked); });
          lbl.appendChild(cb); lbl.appendChild(document.createTextNode(' [' + c.when + '] ' + c.label));
          box.appendChild(lbl);
        });
        wrap.appendChild(box);
        listEl.appendChild(wrap);
      });
    }

    async function loadIncidents() {
      var res = await fetch('/api/incidents');
      var data = await res.json();
      INCIDENTS = data.incidents;
      renderSummary();
      renderList();
    }
    async function toggleCheck(id, key, done) {
      await fetch('/api/incidents/' + id + '/check', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ key: key, done: done })
      });
      loadIncidents();
    }
    document.getElementById('search').addEventListener('input', renderList);
    document.getElementById('filter-status').addEventListener('change', renderList);

    document.getElementById('add-form').addEventListener('submit', async function(e) {
      e.preventDefault();
      var org = document.getElementById('org').value;
      var noticed = document.getElementById('noticed').value;
      var memo = document.getElementById('memo').value;
      var items = Array.from(chipsEl.querySelectorAll('input:checked')).map(function(i) { return i.value; });
      var res = await fetch('/api/incidents', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ organization: org, leaked_items: items, noticed_at: noticed || null, memo: memo })
      });
      var msg = document.getElementById('add-msg');
      if (res.status === 201) { e.target.reset(); msg.textContent = '저장했습니다.'; toast('원장에 저장했습니다.'); }
      else { var err = await res.json(); msg.textContent = '저장 실패: ' + (err.error || res.status); }
      loadIncidents();
    });

    // 영세기업 문답
    var sbWrap = document.getElementById('sb-questions');
    SB_QUESTIONS.forEach(function(q) {
      var lbl = el('label', null, q.prompt); lbl.setAttribute('for', 'sb_' + q.id);
      var sel = document.createElement('select'); sel.id = 'sb_' + q.id; sel.dataset.qid = q.id;
      Object.keys(q.choices).forEach(function(k) {
        var o = document.createElement('option'); o.value = k; o.textContent = q.choices[k]; sel.appendChild(o);
      });
      sbWrap.appendChild(lbl); sbWrap.appendChild(sel);
    });
    document.getElementById('sb-form').addEventListener('submit', async function(e) {
      e.preventDefault();
      var answers = {};
      sbWrap.querySelectorAll('select').forEach(function(s) { answers[s.dataset.qid] = s.value; });
      var res = await fetch('/api/smallbiz', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(answers) });
      var r = await res.json();
      var out = document.getElementById('sb-result'); out.textContent = '';
      out.appendChild(el('p', null, r.affected_range_label));
      out.appendChild(el('p', 'muted', '신뢰 수준: ' + r.confidence_level));
      out.appendChild(el('strong', null, '초동 30분 체크리스트'));
      var ul = el('ul', 'clean'); (r.checklist_30min || []).forEach(function(s) { ul.appendChild(el('li', null, s)); }); out.appendChild(ul);
      out.appendChild(el('strong', null, '다음 확인 단계'));
      var ul2 = el('ul', 'clean'); (r.next_verification_steps || []).forEach(function(s) { ul2.appendChild(el('li', null, s)); }); out.appendChild(ul2);
      out.appendChild(el('div', 'notice', r.disclaimer));
      document.getElementById('sb-result-card').hidden = false;
    });

    async function loadExportPreview() {
      var res = await fetch('/api/export.json');
      document.getElementById('export-preview').textContent = await res.text();
    }

    loadIncidents();
  </script>
</body>
</html>
"""


def render_index_html() -> str:
    checklist_meta = json.dumps(
        [{"key": k, "when": w, "label": lbl} for k, w, lbl in DEFAULT_CHECKLIST_ITEMS],
        ensure_ascii=False,
    )
    field_options = json.dumps(list(ALLOWED_LEAKED_FIELDS), ensure_ascii=False)
    guides_json = json.dumps(list_guides(), ensure_ascii=False)
    questions_json = json.dumps(
        [{"id": q["id"], "prompt": q["prompt"], "choices": q["choices"]} for q in QUESTIONS],
        ensure_ascii=False,
    )
    # </script> 조기 종료 방지를 위해 '<'를 이스케이프한다.
    def safe(s: str) -> str:
        return s.replace("<", "\u003c")

    return (
        HTML_TEMPLATE.replace("__CHECKLIST__", safe(checklist_meta))
        .replace("__FIELDS__", safe(field_options))
        .replace("__GUIDES__", safe(guides_json))
        .replace("__SB_QUESTIONS__", safe(questions_json))
    )


def make_server(db: LedgerDB, host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    ensure_loopback(host)
    html_bytes = render_index_html().encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        server_version = "LeakLedger"
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(
            self,
            code: int,
            body: bytes,
            content_type: str,
            extra: dict[str, str] | None = None,
        ) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, payload: Any) -> None:
            self._send(
                code,
                json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                "application/json; charset=utf-8",
            )

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path == "/" or path == "/index.html":
                self._send(HTTPStatus.OK, html_bytes, "text/html; charset=utf-8")
            elif path == "/health":
                self._json(HTTPStatus.OK, {"status": "ok", "service": "leakledger", "binding": "loopback-only"})
            elif path == "/favicon.ico":
                self._send(HTTPStatus.NO_CONTENT, b"", "image/x-icon")
            elif path == "/api/incidents":
                self._json(HTTPStatus.OK, {"incidents": db.list_incidents()})
            elif path == "/api/guides":
                self._json(HTTPStatus.OK, {"guides": list_guides()})
            elif path == "/api/smallbiz/questions":
                self._json(HTTPStatus.OK, {"questions": list(QUESTIONS)})
            elif path == "/api/export.json":
                self._send(
                    HTTPStatus.OK,
                    db.export_json().encode("utf-8"),
                    "application/json; charset=utf-8",
                    {"Content-Disposition": 'attachment; filename="leakledger-export.json"'},
                )
            elif path == "/api/export.csv":
                self._send(
                    HTTPStatus.OK,
                    ("﻿" + db.export_csv()).encode("utf-8"),
                    "text/csv; charset=utf-8",
                    {"Content-Disposition": 'attachment; filename="leakledger-export.csv"'},
                )
            else:
                self._json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            length = int(self.headers.get("Content-Length", "0") or 0)
            raw = self.rfile.read(min(length, 65536))
            try:
                body = json.loads(raw.decode("utf-8") or "{}")
            except (json.JSONDecodeError, UnicodeDecodeError):
                self._json(HTTPStatus.BAD_REQUEST, {"error": "invalid_json"})
                return
            if not isinstance(body, dict):
                self._json(HTTPStatus.BAD_REQUEST, {"error": "invalid_json_object"})
                return

            if path == "/api/incidents":
                try:
                    rec = db.add_incident(
                        organization=str(body.get("organization", "")),
                        leaked_items=[str(x) for x in (body.get("leaked_items") or [])],
                        noticed_at=body.get("noticed_at"),
                        memo=str(body.get("memo", "")),
                    )
                except ValueError as exc:
                    self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._json(HTTPStatus.CREATED, rec)
                return

            if path == "/api/smallbiz":
                answers = {str(k): str(v) for k, v in body.items()}
                self._json(HTTPStatus.OK, evaluate_smallbiz_qa(answers).to_dict())
                return

            parts = [p for p in path.split("/") if p]
            if len(parts) == 4 and parts[0] == "api" and parts[1] == "incidents" and parts[3] == "check":
                try:
                    inc_id = int(parts[2])
                    rec = db.update_check(inc_id, str(body.get("key", "")), bool(body.get("done", False)))
                except (ValueError, KeyError) as exc:
                    self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                if rec is None:
                    self._json(HTTPStatus.NOT_FOUND, {"error": "incident_not_found"})
                    return
                self._json(HTTPStatus.OK, rec)
                return

            self._json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    return ThreadingHTTPServer((host, port), Handler)


def serve_web(db: LedgerDB, host: str = "127.0.0.1", port: int = 8765) -> None:
    server = make_server(db, host=host, port=port)
    print(f"유출장부 로컬 웹 UI 실행 중: http://{host}:{port} (루프백 전용 · 종료: Ctrl+C)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
