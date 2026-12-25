"""ARTEX-Shield v0.5.0 원클릭 Shadow Mode 실시간 로컬 DFIR Inspector 대시보드.

- 표준 라이브러리 http.server 기반 (외부 웹 프레임워크 0건, 외부 CDN/폰트/스크립트 0건).
- 기본 127.0.0.1:8787 루프백 바인딩 (비루프백은 명시적 허용 또는 컨테이너 예외 시 경고와 함께만 허용).
- 기존 CDO 96/100 PASS 정적 HTML DFIR Inspector UI를 기반으로,
  실시간 경보(--alerts)·영속 상태(--state-file)·증거 영수증/Triage(--triage) 라이브 패널과
  /api/health, /api/summary, /api/alerts, /api/receipts JSON API를 제공한다.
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

_SHADOW_LIVE_WIDGET = """
<section id="shadow-live-panel" class="card" style="margin:16px 24px;padding:16px;border:1px solid #263042;background:#111827;border-radius:8px;">
  <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:12px;">
    <div>
      <strong style="font-size:15px;color:#f8fafc;">Shadow Mode Live · Evidence Receipts &amp; Opt-in AI Triage</strong>
      <span id="shadow-live-mode" style="margin-left:8px;font-size:12px;padding:2px 8px;border:1px solid #334155;border-radius:4px;color:#93c5fd;">LIVE</span>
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
  <div id="shadow-receipts-box" style="padding:10px;border:1px solid #1f2937;background:#0b0f17;border-radius:6px;font-size:13px;color:#cbd5e1;">
    증거 영수증 및 Triage 요약을 불러오는 중...
  </div>
</section>
<script>
(function(){
  function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[c];});}
  async function refreshShadow(){
    try{
      var sRes = await fetch('/api/summary');
      if(!sRes.ok) return;
      var s = await sRes.json();
      document.getElementById('kpi-total-alerts').textContent = String(s.alerts ? s.alerts.total : 0);
      document.getElementById('kpi-high-alerts').textContent = String(s.alerts ? s.alerts.high_priority_count : 0);
      var st = s.state_file || {};
      document.getElementById('kpi-state-status').textContent = st.exists ? (st.size_bytes + ' B / salt:' + (st.salt_mode_octal || 'none')) : '미연결';
      var rRes = await fetch('/api/receipts');
      if(rRes.ok){
        var r = await rRes.json();
        var rcpt = r.evidence_receipt || {};
        document.getElementById('kpi-receipt-id').textContent = rcpt.receipt_id || '없음';
        var box = document.getElementById('shadow-receipts-box');
        var items = r.triage_items || [];
        if(!items.length){
          box.innerHTML = '<div>고위험(HIGH/CRITICAL/CORR-*) 경보가 없습니다. (평문 IP 잔류: 0건 · Provider: ' + esc(r.provider_effective || 'offline') + ')</div>';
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
  refreshShadow();
  setInterval(refreshShadow, 5000);
})();
</script>
"""


def build_shadow_dashboard_html() -> str:
    if "</body>" in BASE_INSPECTOR_HTML:
        return BASE_INSPECTOR_HTML.replace("</body>", _SHADOW_LIVE_WIDGET + "\n</body>", 1)
    return BASE_INSPECTOR_HTML + _SHADOW_LIVE_WIDGET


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


def _read_triage_live(triage_path: Path | None, alerts: list[dict[str, Any]]) -> dict[str, Any]:
    if triage_path is not None and triage_path.exists():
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

    html_bytes = SHADOW_DASHBOARD_HTML.encode("utf-8")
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
                        "auto_action_disabled": True,
                    },
                )
                return

            if path == "/api/summary":
                alerts = _read_alerts_live(alerts_path, report_path)
                state_meta = _read_state_metadata(state_file)
                triage_doc = _read_triage_live(triage_path, alerts)
                rcpt = triage_doc.get("evidence_receipt") or {}
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "status": "ok",
                        "mode": "shadow-live" if live_mode else "batch",
                        "alerts": _summarize_alerts(alerts),
                        "state_file": state_meta,
                        "triage": {
                            "provider_effective": triage_doc.get("provider_effective", "offline"),
                            "eligible_alerts": triage_doc.get("eligible_alerts", 0),
                            "receipt_id": rcpt.get("receipt_id"),
                            "payload_sha256": rcpt.get("payload_sha256"),
                            "plaintext_ip_count": rcpt.get("plaintext_ip_count", 0),
                        },
                        "auto_action_disabled": True,
                        "legal_notice": LEGAL_NOTICE,
                    },
                )
                return

            if path == "/api/alerts":
                alerts = _read_alerts_live(alerts_path, report_path)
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
                sanitized = anonymize_alerts_for_triage(sliced)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "total": len(alerts),
                        "returned": len(sanitized),
                        "alerts": sanitized,
                        "auto_action_disabled": True,
                    },
                )
                return

            if path == "/api/receipts":
                alerts = _read_alerts_live(alerts_path, report_path)
                triage_doc = _read_triage_live(triage_path, alerts)
                self._send_json(HTTPStatus.OK, triage_doc)
                return

            if path == "/api/report":
                rep = load_report(report_path)
                if alerts_path is not None and alerts_path.exists():
                    live_alerts = _read_alerts_live(alerts_path, None)
                    rep = dict(rep)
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
    )
    print(
        f"ARTEX-Shield Shadow 대시보드 실행 중: http://{host}:{server.server_address[1]} "
        "(읽기 전용 · 자동 차단 OFF · 종료: Ctrl+C)"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
