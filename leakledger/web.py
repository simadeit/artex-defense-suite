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
    :root { --canvas:#FFFFFF; --surface:#F7F9F9; --line:#E2E8F0; --ink:#0F1419; --sub:#536471; --muted:#5B6B78;
            --ok:#15803D; --ok-bg:#ECFDF5; --warn:#B45309; --warn-bg:#FFFBEB; --danger:#B91C1C; --danger-bg:#FEF2F2;
            --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace; }
    * { box-sizing:border-box; }
    html, body { max-width:100%; }
    body { margin:0; font-family:system-ui,-apple-system,"Apple SD Gothic Neo","Malgun Gothic","Noto Sans KR",sans-serif;
           background:var(--canvas); color:var(--ink); line-height:1.55; font-size:15px; }
    .num, .mono, code, .pill, .stat .value, .badge { font-family:var(--mono); font-variant-numeric:tabular-nums; }
    .vh { position:absolute !important; width:1px; height:1px; padding:0; margin:-1px; overflow:hidden; clip:rect(0 0 0 0); white-space:nowrap; border:0; }
    .wrap { max-width:1080px; margin:0 auto; padding:0 20px; }

    /* 헤더: 플랫 화이트 + 1px 헤어라인 */
    header.top { background:var(--canvas); color:var(--ink); border-bottom:1px solid var(--line); }
    header.top .bar { display:flex; align-items:center; justify-content:space-between; gap:12px; min-height:60px; padding-top:10px; padding-bottom:10px; }
    .brand { display:flex; align-items:center; gap:10px; min-width:0; }
    header.top h1 { margin:0; font-size:20px; font-weight:700; letter-spacing:-0.2px; white-space:nowrap; }
    .pill { display:inline-block; border:1px solid var(--line); background:var(--surface); color:var(--sub);
            font-size:11px; letter-spacing:0.04em; padding:2px 8px; border-radius:4px; white-space:nowrap; }

    /* 탭: X식 플랫 언더라인 */
    nav.tabs { display:flex; gap:4px; overflow-x:auto; border-bottom:1px solid var(--line); background:var(--canvas); }
    nav.tabs button { background:transparent; color:var(--sub); border:none; border-bottom:2px solid transparent;
                      padding:12px 14px; min-height:44px; font-size:15px; font-weight:500; white-space:nowrap;
                      border-radius:0; margin-bottom:-1px; }
    nav.tabs button:hover { color:var(--ink); }
    nav.tabs button[aria-selected="true"] { color:var(--ink); font-weight:700; border-bottom-color:var(--ink); background:transparent; }

    main { padding-top:20px; padding-bottom:40px; }
    .panel { display:none; }
    .panel.active { display:grid; gap:20px; }

    /* KPI (탭 1 전용) */
    .summary { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); border-top:1px solid var(--line); border-bottom:1px solid var(--line); }
    .stat { padding:16px 18px; border-left:1px solid var(--line); min-width:0; }
    .stat:first-child { border-left:none; padding-left:0; }
    .stat .label { font-size:13px; color:var(--sub); }
    .stat .value { font-size:30px; font-weight:700; line-height:1.2; margin-top:2px; }
    .stat .sub { font-size:12px; color:var(--muted); margin-top:2px; }
    .progress { height:4px; background:var(--line); overflow:hidden; margin-top:8px; max-width:220px; }
    .progress > div { height:100%; width:0; background:var(--ok); transition:width .25s; }

    /* 섹션: 카드 없이 헤어라인 + 여백 */
    .section { padding:0; min-width:0; }
    .section + .section { border-top:1px solid var(--line); padding-top:20px; }
    h2 { margin:0 0 12px; font-size:18px; font-weight:700; letter-spacing:-0.2px; }
    h3 { font-size:15px; }

    .notice { background:var(--warn-bg); border:1px solid var(--line); border-left:3px solid var(--warn); color:var(--ink);
              padding:10px 14px; border-radius:0; font-size:13px; }
    .notice.danger { background:var(--danger-bg); border-left-color:var(--danger); }

    label { display:block; font-weight:600; font-size:13px; margin:12px 0 6px; }
    input[type=text], input[type=search], textarea, select { width:100%; padding:9px 10px; border:1px solid #CBD5E1;
           border-radius:4px; font-size:14px; font-family:inherit; background:var(--canvas); color:var(--ink); min-height:40px; }
    .grid2 { display:grid; grid-template-columns:repeat(auto-fit,minmax(240px,1fr)); gap:12px; }
    .chips { display:flex; flex-wrap:wrap; gap:8px; margin-top:6px; }
    .chip { display:inline-flex; align-items:center; gap:6px; background:var(--canvas); border:1px solid var(--line); border-radius:4px;
            padding:6px 10px; min-height:40px; font-size:13px; cursor:pointer; margin:0; font-weight:500; }
    .chip input { width:16px; height:16px; margin:0; accent-color:var(--ink); }

    button { background:var(--ink); color:#FFFFFF; border:1px solid var(--ink); border-radius:4px; padding:8px 16px; min-height:40px;
             font-size:14px; font-weight:600; cursor:pointer; font-family:inherit; }
    button.secondary { background:var(--canvas); color:var(--ink); border:1px solid var(--ink); }
    button.outline { background:var(--canvas); color:var(--ink); border:1px solid var(--ink); font-weight:500; padding:6px 12px; min-height:36px; font-size:13px; }
    button.outline.copied { border-color:var(--ok); color:var(--ok); }
    button:focus-visible, input:focus-visible, select:focus-visible, textarea:focus-visible { outline:2px solid var(--ink); outline-offset:2px; }
    .row { display:flex; gap:8px; flex-wrap:wrap; align-items:center; }
    .toolbar { display:grid; grid-template-columns:2fr 1fr; gap:10px; margin-bottom:4px; }

    /* 원장: 1단 플랫 리스트 */
    .inc { border-top:1px solid var(--line); padding:16px 0; }
    .inc:first-child { border-top:none; padding-top:8px; }
    .inc-head { display:flex; flex-wrap:wrap; align-items:baseline; gap:4px 8px; }
    .inc-head strong { font-size:16px; }
    .inc-head .iid { font-family:var(--mono); font-variant-numeric:tabular-nums; color:var(--sub); margin-right:4px; }
    .badge { display:inline-block; background:var(--surface); border:1px solid var(--line); color:var(--sub); padding:1px 7px; border-radius:4px; font-size:12px; }
    .badge.open { background:var(--warn-bg); border-color:var(--warn-bg); color:var(--warn); }
    .badge.done { background:var(--ok-bg); border-color:var(--ok-bg); color:var(--ok); }
    .mini-progress { height:3px; background:var(--line); overflow:hidden; margin:8px 0; max-width:320px; }
    .mini-progress > div { height:100%; background:var(--ink); }
    .checks { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); column-gap:24px; margin-top:6px; }
    .check-item { display:flex; align-items:center; gap:10px; font-weight:400; margin:0; font-size:14px; min-height:40px; cursor:pointer; word-break:keep-all; }
    .check-item input { width:18px; height:18px; flex:none; margin:0; accent-color:var(--ink); }

    .guide { border-top:1px solid var(--line); padding:16px 0 4px; }
    .guide:first-child { border-top:none; padding-top:0; }
    .guide h3 { margin:0 0 4px; font-size:16px; }
    ol.steps { list-style:none; padding-left:0; margin:6px 0; }
    ol.steps li { padding:3px 0; }
    .link-row { display:flex; gap:8px; align-items:center; flex-wrap:wrap; margin:8px 0; }
    code.url { background:var(--surface); border:1px solid var(--line); padding:3px 8px; border-radius:4px; font-size:13px; user-select:all; word-break:break-all; }
    .muted { color:var(--muted); font-size:12px; }
    .toast { position:fixed; bottom:18px; left:50%; transform:translateX(-50%); background:var(--ink); color:#FFFFFF;
             padding:8px 16px; border-radius:4px; font-size:13px; opacity:0; transition:opacity .2s; pointer-events:none; max-width:calc(100vw - 32px); }
    .toast.show { opacity:1; }
    ul.clean { padding-left:18px; margin:6px 0; }

    .narrow { max-width:720px; }
    #sb-questions label { margin-top:14px; }
    #add-form-section[hidden] { display:none; }

    pre#export-preview { background:#0F1419; color:#E2E8F0; border:1px solid #0F1419; border-radius:4px; padding:14px;
        max-height:420px; overflow:auto; font-size:12px; line-height:1.5; font-family:var(--mono); font-variant-numeric:tabular-nums;
        white-space:pre; margin:0; }

    footer.legal { border-top:1px solid var(--line); background:var(--surface); color:var(--sub); font-size:12px; padding:16px 0 20px; }
    footer.legal p { margin:0; }
    footer.legal strong { color:var(--ink); }

    @media (max-width: 600px) {
      .wrap { padding:0 16px; }
      header.top h1 { font-size:18px; }
      .pill { font-size:10px; padding:2px 6px; }
      nav.tabs button { padding:12px 10px; font-size:14px; }
      .summary { grid-template-columns:repeat(3,1fr); }
      .stat { padding:12px 10px; }
      .stat .value { font-size:26px; }
      .toolbar { grid-template-columns:1fr; }
      .checks { grid-template-columns:1fr; }
    }
  </style>
</head>
<body>
  <header class="top">
    <div class="wrap bar">
      <div class="brand">
        <h1>유출장부<span class="vh"> (LeakLedger)</span></h1>
        <span class="pill">LOCAL · 127.0.0.1</span>
      </div>
      <button type="button" id="btn-add" aria-controls="add-form-section" aria-expanded="false">+ 유출 건 등록</button>
    </div>
  </header>

  <nav class="tabs wrap" role="tablist" aria-label="유출장부 메뉴">
      <button role="tab" id="tab-ledger" aria-controls="panel-ledger" aria-selected="true"><span class="vh">① 유출 건 등록·목록</span>원장</button>
      <button role="tab" id="tab-guides" aria-controls="panel-guides" aria-selected="false"><span class="vh">② S1·S2·S3 공식 대응 가이드</span>대응 가이드</button>
      <button role="tab" id="tab-smallbiz" aria-controls="panel-smallbiz" aria-selected="false"><span class="vh">③ 영세기업 문답형 체크리스트</span>소상공인 점검</button>
      <button role="tab" id="tab-export" aria-controls="panel-export" aria-selected="false"><span class="vh">④ 내보내기</span>내보내기</button>
  </nav>

  <main class="wrap">
    <section class="panel active" id="panel-ledger" role="tabpanel" aria-labelledby="tab-ledger">
      <section class="summary" aria-label="요약">
        <div class="stat"><div class="label">등록</div><div class="value" id="stat-total">0</div><div class="sub">완료 <span id="stat-done" class="num">0</span>건</div></div>
        <div class="stat"><div class="label">남은 조치</div><div class="value" id="stat-pending">0</div><div class="sub">남은 체크리스트 항목 합계</div></div>
        <div class="stat"><div class="label">완료율</div><div class="value"><span id="stat-rate">0</span>%</div>
          <div class="progress" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0" id="stat-progress"><div id="stat-bar"></div></div></div>
      </section>

      <div class="section">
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

      <div class="section" id="add-form-section" hidden>
        <h2>유출 안내 등록</h2>
        <div class="notice">
          <strong>안전 원칙:</strong> 비밀번호, 주민등록번호, 카드번호, 인증코드 원문은 절대 입력하지 마세요.
          메모에 전화번호·이메일 등이 들어가면 자동 마스킹되어 저장됩니다.
        </div>
        <form id="add-form" class="narrow">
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
          <div class="row" style="margin-top:14px;"><button type="submit">원장에 저장</button><button type="button" class="secondary" id="btn-cancel-add">닫기</button><span id="add-msg" class="muted"></span></div>
        </form>
      </div>
    </section>

    <section class="panel" id="panel-guides" role="tabpanel" aria-labelledby="tab-guides">
      <div class="notice danger">
        <strong>직접 입력 원칙:</strong> 메일·문자 속 링크를 누르지 말고, 아래 공식 주소를 <strong>브라우저 주소창에 직접 입력</strong>하거나 공식 앱으로 접속하세요.
        유출장부는 어떤 사이트에도 대신 로그인하거나 정보를 입력하지 않습니다.
      </div>
      <div class="section"><div id="guides"></div></div>
    </section>

    <section class="panel" id="panel-smallbiz" role="tabpanel" aria-labelledby="tab-smallbiz">
      <div class="notice">
        <strong>별도 모듈 안내:</strong> 영세기업·소상공인용 초기 점검 도구입니다. 결과로 <strong>영향 건수 참고 구간</strong>과
        <strong>초동 30분 체크리스트</strong>만 제공합니다. 피해액·과징금·법정 신고 의무 여부는 산출하지 않으며,
        법적 판단은 <strong>[외부 변호사 최종 확인 필요]</strong> 사항입니다.
      </div>
      <div class="section narrow">
        <h2>문답형 초기 점검</h2>
        <form id="sb-form"><div id="sb-questions"></div>
          <div class="row" style="margin-top:16px;"><button type="submit">참고 구간·초동 체크리스트 보기</button></div>
        </form>
      </div>
      <div class="section narrow" id="sb-result-card" hidden>
        <h2>점검 결과 (참고용)</h2>
        <div id="sb-result"></div>
      </div>
    </section>

    <section class="panel" id="panel-export" role="tabpanel" aria-labelledby="tab-export">
      <div class="section">
        <h2>원장 내보내기</h2>
        <p class="muted">내보낸 파일은 이 기기에만 저장됩니다. 마스킹된 내용이라도 타인과 공유하지 마세요.</p>
        <div class="row">
          <a href="/api/export.json" download="leakledger-export.json"><button type="button">JSON 내보내기</button></a>
          <a href="/api/export.csv" download="leakledger-export.csv"><button type="button" class="secondary">CSV 내보내기</button></a>
        </div>
        <h3 style="margin:20px 0 8px;">미리보기 (JSON)</h3>
        <pre id="export-preview"></pre>
      </div>
    </section>
  </main>

  <footer class="legal">
    <div class="wrap">
      <p>유출장부 (LeakLedger) · 100% 로컬 기기 저장 · 외부 통신 0건 · 개인·소상공인 대응 원장 (Apache-2.0 초안 [외부 변호사 최종 확인 필요])</p>
    </div>
  </footer>
  <div class="toast" id="toast" role="status" aria-live="polite"></div>
  <script>
    const CHECKLIST = __CHECKLIST__;
    const FIELDS = __FIELDS__;
    const GUIDES = __GUIDES__;
    const SB_QUESTIONS = __SB_QUESTIONS__;
    let INCIDENTS = [];
    let LOADED = false;
    let FORM_USER_SET = false;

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

    // 등록 폼 인라인 토글: 등록 건수 0일 때만 기본 펼침
    var addSection = document.getElementById('add-form-section');
    var btnAdd = document.getElementById('btn-add');
    function setFormOpen(open) {
      addSection.hidden = !open;
      btnAdd.setAttribute('aria-expanded', open ? 'true' : 'false');
    }
    function syncFormDefault() {
      if (!FORM_USER_SET && LOADED) setFormOpen(INCIDENTS.length === 0);
    }
    btnAdd.addEventListener('click', function() {
      FORM_USER_SET = true;
      activateTab('tab-ledger');
      var open = addSection.hidden;
      setFormOpen(open);
      if (open) { addSection.scrollIntoView({ behavior: 'smooth', block: 'start' }); document.getElementById('org').focus({ preventScroll: true }); }
    });
    document.getElementById('btn-cancel-add').addEventListener('click', function() { FORM_USER_SET = true; setFormOpen(false); });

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
      lbl.appendChild(cb); lbl.appendChild(document.createTextNode(f));
      chipsEl.appendChild(lbl);
    });

    // 가이드 (단계 문구에 이미 "1." 번호가 있으므로 <ol> + list-style:none으로 이중 불릿 제거)
    var guidesEl = document.getElementById('guides');
    GUIDES.forEach(function(g) {
      var div = el('div', 'guide');
      div.appendChild(el('h3', null, g.id + '. ' + g.title));
      div.appendChild(el('p', null, g.summary));
      var steps = el('ol', 'steps');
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
        var btn = el('button', 'outline', '주소 복사');
        btn.type = 'button';
        btn.addEventListener('click', function() {
          function done() {
            btn.textContent = '복사됨'; btn.classList.add('copied');
            toast('주소를 복사했습니다. 주소창에 붙여넣어 접속하세요.');
            setTimeout(function() { btn.textContent = '주소 복사'; btn.classList.remove('copied'); }, 1800);
          }
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(l.url).then(done,
              function() { toast('복사 실패 — 주소를 직접 입력하세요.'); });
          } else { toast('이 브라우저는 복사를 지원하지 않습니다. 주소를 직접 입력하세요.'); }
        });
        row.appendChild(btn);
        row.appendChild(el('span', 'muted', l.note));
        div.appendChild(row);
      });
      guidesEl.appendChild(div);
    });

    // 요약 KPI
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

    // 목록 + 검색/필터 (1단 플랫 리스트)
    function renderList() {
      var q = document.getElementById('search').value.trim().toLowerCase();
      var st = document.getElementById('filter-status').value;
      var listEl = document.getElementById('incident-list');
      listEl.textContent = '';
      if (!INCIDENTS.length) { listEl.appendChild(el('p', 'muted', '아직 등록된 유출 안내가 없습니다. 위의 "+ 유출 건 등록"으로 시작하세요.')); return; }
      var shown = INCIDENTS.filter(function(inc) {
        if (st !== 'all' && inc.status !== st) return false;
        if (!q) return true;
        var hay = (inc.organization + ' ' + inc.leaked_items.join(' ') + ' ' + (inc.memo || '')).toLowerCase();
        return hay.indexOf(q) !== -1;
      });
      if (!shown.length) { listEl.appendChild(el('p', 'muted', '검색·필터 조건에 맞는 항목이 없습니다.')); return; }
      shown.forEach(function(inc) {
        var wrap = el('div', 'inc');
        var head = el('div', 'inc-head');
        var strong = el('strong');
        strong.appendChild(el('span', 'iid', '#' + inc.id));
        strong.appendChild(document.createTextNode(inc.organization));
        head.appendChild(strong);
        head.appendChild(el('span', 'badge ' + (inc.status === 'done' ? 'done' : 'open'), inc.status + ' (' + inc.progress + ')'));
        head.appendChild(el('span', 'muted num', '인지: ' + inc.noticed_at));
        wrap.appendChild(head);
        var parts = String(inc.progress || '0/0').split('/');
        var mp = el('div', 'mini-progress'); var mb = el('div');
        mb.style.width = (parseInt(parts[1], 10) ? Math.round(parseInt(parts[0], 10) * 100 / parseInt(parts[1], 10)) : 0) + '%';
        mp.appendChild(mb); wrap.appendChild(mp);
        wrap.appendChild(el('div', 'muted', '항목(마스킹 표시): ' + inc.leaked_items.join(', ')));
        if (inc.memo) wrap.appendChild(el('div', 'muted', '메모: ' + inc.memo));
        var box = el('div', 'checks');
        CHECKLIST.forEach(function(c) {
          var lbl = el('label', 'check-item');
          var cb = document.createElement('input');
          cb.type = 'checkbox'; cb.checked = !!inc.checklist[c.key];
          cb.addEventListener('change', function() { toggleCheck(inc.id, c.key, cb.checked); });
          lbl.appendChild(cb); lbl.appendChild(document.createTextNode('[' + c.when + '] ' + c.label));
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
      LOADED = true;
      renderSummary();
      renderList();
      syncFormDefault();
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
      if (res.status === 201) { e.target.reset(); msg.textContent = '저장했습니다.'; toast('원장에 저장했습니다.'); FORM_USER_SET = true; setFormOpen(false); }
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
