"""ARTEX-Shield 얇은 실시간 CLI 런너 (watch · serve).

- 운영 서버 외부에서 단방향 수신(stdin 파이프 또는 127.0.0.1 HTTP /ingest).
- 파괴적 조치(자동 차단·보복) 없음, HITL 원칙 유지.
- 외부 웹훅 전송은 기본 OFF(명시적 --webhook-url Opt-in 시에만 마스킹 허용 필드 전송).
- Falco™ is a trademark of the CNCF (독립 비제휴 클린룸 파서).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import queue
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterable, TextIO
from urllib.parse import urlparse

from .detector import SigmaDetector
from .parsers import FALCO_TRADEMARK_NOTICE, StreamNormalizer
from .webhook import HITL_NOTICE, format_masked_webhook_payload, redact_sensitive, send_masked_webhook

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_LINE_BYTES = 65_536
MAX_BODY_BYTES = 4 * 1024 * 1024
HMAC_REPLAY_WINDOW_SECS = 300


def find_rust_matcher(root: Path) -> Path | None:
    """로컬에 빌드된 Rust artex-log-matcher 바이너리가 있으면 경로를 반환한다."""
    repo = root.parent
    candidates = [
        repo / "rust" / "artex-log-matcher" / "target" / "release" / "artex-log-matcher",
        repo / "rust" / "artex-log-matcher" / "target" / "debug" / "artex-log-matcher",
    ]
    for c in candidates:
        if c.is_file() and os.access(c, os.X_OK):
            return c
    return None


@dataclass
class WatchSummary:
    processed: int = 0
    normalized: int = 0
    ignored: int = 0
    dropped: int = 0
    parse_errors: int = 0
    stderr_reclassified: int = 0
    alerts_emitted: int = 0
    webhooks_sent: int = 0
    webhook_failures: int = 0
    engine_used: str = "python"


_PRIORITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _alert_priority_rank(alert: dict[str, Any]) -> int:
    lvl = str(alert.get("level", alert.get("severity", ""))).lower()
    return _PRIORITY_RANK.get(lvl, 4)


def _target_key_for_alert(evidence_summary: str) -> str:
    token = ""
    for part in str(evidence_summary or "").split():
        if part.startswith("/"):
            token = part.rstrip(",.:;")
            break
    if not token:
        return "-"
    segs = [":id" if (s and s.isdigit()) else s for s in token.split("/")]
    return "/".join(segs) or "-"


def _parse_alert_epoch(ts: Any) -> int | None:
    if not isinstance(ts, str):
        return None
    s = ts.strip()
    if len(s) < 19:
        return None
    if s.endswith("Z") or s.endswith("z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


class AsyncPriorityWebhookDispatcher:
    """CRITICAL/HIGH 최우선 비동기 웹훅 디스패처(Alert Storm Breaker 포함).

    - 백그라운드 워커 스레드가 PriorityQueue에서 HIGH/CRITICAL을 MEDIUM/LOW보다 먼저 전송한다.
    - LOW/MEDIUM 백로그가 상한(max_low_backlog)을 넘으면 초과 저위험 웹훅을 드롭해
      고위험 경보 전송 지연을 방지한다(Alert Storm Breaker).
    """

    def __init__(
        self,
        webhook_url: str,
        *,
        mask_pii: bool = True,
        max_low_backlog: int = 200,
    ) -> None:
        self.webhook_url = webhook_url
        self.mask_pii = mask_pii
        self.max_low_backlog = max(1, max_low_backlog)
        self._pq: queue.PriorityQueue[tuple[int, int, dict[str, Any] | None]] = queue.PriorityQueue()
        self._lock = threading.Lock()
        self._low_queued = 0
        self.sent = 0
        self.failures = 0
        self.dropped_low = 0
        self._closed = False
        self._worker = threading.Thread(target=self._run, name="artex-webhook-worker", daemon=True)
        self._worker.start()

    def enqueue(self, alert: dict[str, Any], seq: int) -> None:
        rank = _alert_priority_rank(alert)
        with self._lock:
            if self._closed:
                return
            if rank >= 2:
                if self._low_queued >= self.max_low_backlog:
                    self.dropped_low += 1
                    return
                self._low_queued += 1
        self._pq.put((rank, seq, alert))

    def _run(self) -> None:
        while True:
            rank, seq, alert = self._pq.get()
            try:
                if alert is None:
                    return
                if rank >= 2:
                    with self._lock:
                        self._low_queued = max(0, self._low_queued - 1)
                ok, _, _ = send_masked_webhook(
                    self.webhook_url,
                    alert,
                    mask_pii=self.mask_pii,
                    dry_run=False,
                    seq=seq,
                )
                with self._lock:
                    if ok:
                        self.sent += 1
                    else:
                        self.failures += 1
            finally:
                self._pq.task_done()

    def close(self, timeout: float = 30.0) -> tuple[int, int]:
        with self._lock:
            if not self._closed:
                self._closed = True
                # rank=99 sentinel: 모든 고위험(0,1)·중저위험(2,3) 처리 후 종료
                self._pq.put((99, 10**12, None))
        self._worker.join(timeout=timeout)
        with self._lock:
            return self.sent, self.failures


class LocalStreamEvaluator:
    """Rust 바이너리 미존재 시에도 동작하는 순수 Python 유한 윈도우 스트림 평가기.

    Rust stream.rs와 동일한 4-튜플 쿨다운 중복 억제 및 HIGH/CRITICAL 우선 정렬을 적용한다.
    """

    def __init__(
        self,
        rules_dir: Path,
        thresholds_path: Path | None,
        *,
        max_window: int = 5000,
        critical_cooldown_secs: int = 300,
        high_cooldown_secs: int = 900,
    ) -> None:
        self.detector = SigmaDetector(rules_dir, thresholds_path, trust_approved=False)
        self.window: deque[dict[str, Any]] = deque(maxlen=max_window)
        self.critical_cooldown_secs = critical_cooldown_secs
        self.high_cooldown_secs = high_cooldown_secs
        # key=(rule_id, host, src_ip, target_key) -> (last_alert_epoch, last_ts_str, suppressed)
        self._cooldowns: dict[tuple[str, str, str, str], tuple[int, str, int]] = {}
        self._watermark: int | None = None
        self._seq = 0

    def push_and_eval(self, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not events:
            return []
        now_ep = int(time.time())
        for ev in events:
            ep = _parse_alert_epoch(ev.get("timestamp"))
            if ep is not None:
                self._watermark = ep if self._watermark is None else max(self._watermark, ep)
            self.window.append(ev)
        alerts = self.detector.evaluate_events(list(self.window))
        # HIGH/CRITICAL 최우선 정렬
        alerts.sort(key=lambda a: 0 if str(a.level).lower() in ("critical", "high") else 1)
        clock = self._watermark if self._watermark is not None else now_ep
        emitted: list[dict[str, Any]] = []
        for a in alerts:
            lvl = str(a.level).lower()
            tkey = _target_key_for_alert(a.evidence_summary)
            key = (a.rule_id, a.host, a.src_ip, tkey)
            cooldown = self.critical_cooldown_secs if lvl == "critical" else self.high_cooldown_secs
            ts_str = str(a.timestamp or "")
            alert_ep = _parse_alert_epoch(ts_str)
            if alert_ep is None:
                alert_ep = clock
            prev = self._cooldowns.get(key)
            if prev is not None:
                last_ep, last_ts, suppressed = prev
                same_or_older = (bool(ts_str) and ts_str == last_ts) or (bool(ts_str) and alert_ep <= last_ep)
                within_cd = (alert_ep >= last_ep) and ((alert_ep - last_ep) < cooldown)
                if same_or_older or within_cd:
                    self._cooldowns[key] = (last_ep, last_ts, suppressed + 1)
                    continue
            suppressed_prev = prev[2] if prev is not None else 0
            self._cooldowns[key] = (alert_ep, ts_str, 0)
            self._seq += 1
            d = a.to_dict()
            d["alert_id"] = f"py-{self._seq}"
            d["suppressed_since_last"] = suppressed_prev
            emitted.append(d)
        return emitted


def run_watch_stream(
    lines: Iterable[str],
    *,
    rules_dir: Path,
    thresholds_path: Path | None = None,
    preset: str = "jsonl",
    ignore_paths: list[str] | None = None,
    dry_run: bool = False,
    mask_pii: bool = True,
    webhook_url: str | None = None,
    out_stream: TextIO | None = None,
    use_rust: bool = True,
    shield_root: Path | None = None,
    snapshot_dir: Path | None = None,
    leakledger_dir: Path | None = None,
) -> tuple[list[dict[str, Any]], WatchSummary]:
    """입력 라인 스트림을 정규화하고 실시간 증분 탐지 및 Opt-in 비동기 마스킹 웹훅을 수행한다."""
    summary = WatchSummary()
    normalizer = StreamNormalizer(preset=preset, ignore_paths=ignore_paths)
    all_alerts: list[dict[str, Any]] = []
    emit_lock = threading.Lock()
    seq_counter = [0]

    dispatcher: AsyncPriorityWebhookDispatcher | None = None
    if webhook_url and not dry_run:
        dispatcher = AsyncPriorityWebhookDispatcher(webhook_url, mask_pii=mask_pii)

    def _emit_alert(alert: dict[str, Any]) -> None:
        with emit_lock:
            seq_counter[0] += 1
            seq = seq_counter[0]
            all_alerts.append(alert)
            if out_stream is not None:
                out_doc = format_masked_webhook_payload(alert, mask_pii=mask_pii, seq=seq) if mask_pii else alert
                out_stream.write(json.dumps(out_doc, ensure_ascii=False) + "\n")
                out_stream.flush()
        if dispatcher is not None:
            dispatcher.enqueue(alert, seq)

    rust_bin = find_rust_matcher(shield_root) if (use_rust and shield_root is not None) else None
    if rust_bin is not None:
        summary.engine_used = "rust"
        cmd = [str(rust_bin), "stream", "--rules", str(rules_dir), "--stdin"]
        if thresholds_path and thresholds_path.exists():
            cmd += ["--thresholds", str(thresholds_path)]
        if snapshot_dir:
            cmd += ["--snapshot-dir", str(snapshot_dir)]
        if leakledger_dir:
            cmd += ["--leakledger-dir", str(leakledger_dir)]
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

        def _read_stdout() -> None:
            assert proc.stdout is not None
            for alert_line in proc.stdout:
                s = alert_line.strip()
                if not s:
                    continue
                try:
                    alert = json.loads(s)
                except json.JSONDecodeError:
                    continue
                _emit_alert(alert)

        def _drain_stderr() -> None:
            assert proc.stderr is not None
            for _ in proc.stderr:
                pass

        t_out = threading.Thread(target=_read_stdout, name="artex-rust-stdout", daemon=True)
        t_err = threading.Thread(target=_drain_stderr, name="artex-rust-stderr", daemon=True)
        t_out.start()
        t_err.start()
        try:
            for raw_line in lines:
                if not raw_line.strip():
                    continue
                summary.processed += 1
                if len(raw_line.encode("utf-8", errors="replace")) > MAX_LINE_BYTES:
                    summary.dropped += 1
                    continue
                evs = normalizer.feed_line(raw_line)
                for ev in evs:
                    summary.normalized += 1
                    try:
                        proc.stdin.write(json.dumps(ev, ensure_ascii=False) + "\n")
                    except BrokenPipeError:
                        break
            for ev in normalizer.flush():
                summary.normalized += 1
                try:
                    proc.stdin.write(json.dumps(ev, ensure_ascii=False) + "\n")
                except BrokenPipeError:
                    break
            try:
                proc.stdin.flush()
                proc.stdin.close()
            except BrokenPipeError:
                pass
            t_out.join(timeout=60)
            t_err.join(timeout=10)
            proc.wait(timeout=30)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
    else:
        summary.engine_used = "python"
        evaluator = LocalStreamEvaluator(rules_dir, thresholds_path)
        batch: list[dict[str, Any]] = []
        for raw_line in lines:
            if not raw_line.strip():
                continue
            summary.processed += 1
            if len(raw_line.encode("utf-8", errors="replace")) > MAX_LINE_BYTES:
                summary.dropped += 1
                continue
            evs = normalizer.feed_line(raw_line)
            if evs:
                summary.normalized += len(evs)
                batch.extend(evs)
                if len(batch) >= 32:
                    for al in evaluator.push_and_eval(batch):
                        _emit_alert(al)
                    batch.clear()
        flushed = normalizer.flush()
        if flushed:
            summary.normalized += len(flushed)
            batch.extend(flushed)
        if batch:
            for al in evaluator.push_and_eval(batch):
                _emit_alert(al)

    if dispatcher is not None:
        sent, failures = dispatcher.close(timeout=60.0)
        summary.webhooks_sent = sent
        summary.webhook_failures = failures

    summary.ignored = normalizer.ignored_count
    summary.parse_errors = normalizer.parse_errors
    summary.stderr_reclassified = normalizer.stderr_reclassified
    summary.alerts_emitted = len(all_alerts)

    if out_stream is not None:
        out_stream.flush()
    return all_alerts, summary


def build_startup_banner(
    host: str,
    port: int,
    *,
    preset: str,
    token: str | None = None,
    hmac_enabled: bool = False,
    dry_run: bool = False,
    webhook_enabled: bool = False,
) -> str:
    """3초 안에 복사·실행 가능한 curl 스모크 테스트 배너 및 HITL 1줄 고지를 생성한다."""
    auth_hdr = " -H 'Authorization: Bearer <YOUR_TOKEN>'" if token else ""
    hmac_note = " (HMAC-SHA256 서명 활성)" if hmac_enabled else ""
    curl_cmd = (
        f"curl -sS -X POST http://{host}:{port}/ingest"
        f"{auth_hdr} -H 'Content-Type: application/json'"
        ''' -d '{"timestamp":"2026-12-25T00:00:00Z","event_type":"web_access","host":"demo","path":"/api/health","status_code":"200"}' '''.strip()
    )
    lines = [
        f"ARTEX-Shield Realtime Ingest Server listening on http://{host}:{port} (preset={preset}{hmac_note})",
        f"Live SSE Dashboard: http://{host}:{port}/  (SSE: /events · loop-back 127.0.0.1 only)",
        f"Mode: dry_run={dry_run} | webhook_opt_in={webhook_enabled} | mask_pii=ON(default)",
        HITL_NOTICE,
        f"3-second smoke test: {curl_cmd}",
    ]
    if preset == "falco":
        lines.append(FALCO_TRADEMARK_NOTICE)
    return "\n".join(lines)


def _verify_auth(
    headers: Any,
    body: bytes,
    *,
    bearer_token: str | None,
    hmac_secret: str | None,
    now_epoch: int | None = None,
) -> tuple[bool, str]:
    if bearer_token:
        auth = headers.get("Authorization", "")
        expected = f"Bearer {bearer_token}"
        if not hmac.compare_digest(auth, expected):
            return False, "invalid or missing Bearer token"
    if hmac_secret:
        sig = headers.get("X-Artex-Signature", "")
        ts_raw = headers.get("X-Artex-Timestamp", "")
        if not sig or not ts_raw:
            return False, "missing HMAC headers"
        try:
            ts_val = int(ts_raw)
        except ValueError:
            return False, "invalid X-Artex-Timestamp"
        now = int(time.time()) if now_epoch is None else now_epoch
        if abs(now - ts_val) > HMAC_REPLAY_WINDOW_SECS:
            return False, "HMAC timestamp outside replay window"
        provided = sig[7:] if sig.startswith("sha256=") else sig
        msg = ts_raw.encode("utf-8") + b"." + body
        expected_hex = hmac.new(hmac_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(provided.lower(), expected_hex.lower()):
            return False, "invalid HMAC signature"
    return True, "ok"


def _split_ingest_body(body: bytes) -> tuple[list[str], int]:
    """단건 JSON / JSON 배열 / NDJSON 본문을 라인 목록으로 분해한다."""
    text = body.decode("utf-8", errors="replace").strip()
    if not text:
        return [], 0
    if text.startswith("["):
        try:
            arr = json.loads(text)
            if isinstance(arr, list):
                lines: list[str] = []
                dropped = 0
                for item in arr:
                    s = json.dumps(item, ensure_ascii=False)
                    if len(s.encode("utf-8")) > MAX_LINE_BYTES:
                        dropped += 1
                    else:
                        lines.append(s)
                return lines, dropped
        except json.JSONDecodeError:
            pass
    lines = []
    dropped = 0
    for raw in text.splitlines():
        s = raw.strip()
        if not s:
            continue
        if len(s.encode("utf-8")) > MAX_LINE_BYTES:
            dropped += 1
            continue
        lines.append(s)
    return lines, dropped


def _load_dashboard_assets() -> tuple[bytes, dict[str, str]]:
    """대시보드 HTML과 보안 헤더를 로드한다 (표준 라이브러리·127.0.0.1 전용)."""
    shield_root = Path(__file__).resolve().parent.parent
    if str(shield_root) not in sys.path:
        sys.path.insert(0, str(shield_root))
    from dashboard.server import HTML, SECURITY_HEADERS

    return HTML.encode("utf-8"), dict(SECURITY_HEADERS)


def _format_sse_frame(event_name: str, payload: dict[str, Any]) -> bytes:
    data = json.dumps(payload, ensure_ascii=False)
    return f"event: {event_name}\ndata: {data}\n\n".encode("utf-8")


@dataclass
class IngestServerState:
    rules_dir: Path
    thresholds_path: Path | None
    preset: str = "jsonl"
    ignore_paths: list[str] = field(default_factory=list)
    bearer_token: str | None = None
    hmac_secret: str | None = None
    dry_run: bool = False
    mask_pii: bool = True
    webhook_url: str | None = None
    out_path: Path | None = None
    lock: threading.Lock = field(default_factory=threading.Lock)
    ingested: int = 0
    dropped: int = 0
    alerts_total: int = 0
    webhooks_sent: int = 0
    last_event_at: str | None = None
    recent_alerts: list[dict[str, Any]] = field(default_factory=list)
    event_timestamps: deque[float] = field(default_factory=lambda: deque(maxlen=10_000))
    _sse_subscribers: list[queue.Queue[tuple[str, dict[str, Any]]]] = field(default_factory=list)
    shutdown_event: threading.Event = field(default_factory=threading.Event)
    normalizer: StreamNormalizer = field(init=False)
    evaluator: LocalStreamEvaluator = field(init=False)

    def __post_init__(self) -> None:
        self.normalizer = StreamNormalizer(preset=self.preset, ignore_paths=self.ignore_paths)
        self.evaluator = LocalStreamEvaluator(self.rules_dir, self.thresholds_path)

    def _compute_eps_locked(self, now_mono: float) -> float:
        cutoff = now_mono - 10.0
        while self.event_timestamps and self.event_timestamps[0] < cutoff:
            self.event_timestamps.popleft()
        if not self.event_timestamps:
            return 0.0
        span = max(1.0, min(10.0, now_mono - self.event_timestamps[0] + 0.001))
        return round(len(self.event_timestamps) / span, 2)

    def _metrics_locked(self, now_mono: float | None = None) -> dict[str, Any]:
        now_m = time.monotonic() if now_mono is None else now_mono
        return {
            "ingested": self.ingested,
            "dropped": self.dropped,
            "ignored": self.normalizer.ignored_count,
            "parse_errors": self.normalizer.parse_errors,
            "alerts_total": self.alerts_total,
            "webhooks_sent": self.webhooks_sent,
            "eps": self._compute_eps_locked(now_m),
            "last_event_at": self.last_event_at,
            "webhook_enabled": bool(self.webhook_url and not self.dry_run),
            "mask_pii": self.mask_pii,
        }

    def snapshot_doc(self) -> dict[str, Any]:
        with self.lock:
            metrics = self._metrics_locked()
            return {
                "available": True,
                "mode": "live",
                "preset": self.preset,
                "webhook_enabled": metrics["webhook_enabled"],
                "mask_pii": self.mask_pii,
                "hitl_notice": HITL_NOTICE,
                "metrics": metrics,
                "alerts": list(self.recent_alerts[-200:]),
            }

    def subscribe_sse(self) -> queue.Queue[tuple[str, dict[str, Any]]]:
        q: queue.Queue[tuple[str, dict[str, Any]]] = queue.Queue(maxsize=256)
        with self.lock:
            self._sse_subscribers.append(q)
        return q

    def unsubscribe_sse(self, q: queue.Queue[tuple[str, dict[str, Any]]]) -> None:
        with self.lock:
            if q in self._sse_subscribers:
                self._sse_subscribers.remove(q)

    def _broadcast_locked(self, event_name: str, payload: dict[str, Any]) -> None:
        for q in list(self._sse_subscribers):
            try:
                q.put_nowait((event_name, payload))
            except queue.Full:
                try:
                    q.get_nowait()
                except queue.Empty:
                    pass
                try:
                    q.put_nowait((event_name, payload))
                except queue.Full:
                    pass

    def _build_dashboard_alert(self, alert: dict[str, Any], masked: dict[str, Any]) -> dict[str, Any]:
        """로컬 127.0.0.1 SSE 대시보드용 마스킹 경보 레코드를 생성한다."""
        doc = dict(masked)
        doc["level"] = masked["severity"]
        doc["src_ip"] = masked["masked_ip"]
        doc["host"] = masked["target_host"]
        doc["evidence_summary"] = redact_sensitive(
            alert.get("evidence_summary") or f"events={masked['event_count']}",
            mask_pii=self.mask_pii,
            max_len=160,
        )
        doc["recommended_action"] = redact_sensitive(
            alert.get("recommended_action") or "운영자 검토 및 승인(HITL)",
            mask_pii=self.mask_pii,
            max_len=160,
        )
        doc["requires_hitl"] = bool(alert.get("requires_hitl", True))
        return doc

    def process_lines(self, lines: list[str], dropped_oversized: int) -> tuple[int, int, int]:
        with self.lock:
            now_mono = time.monotonic()
            self.dropped += dropped_oversized
            norm_events: list[dict[str, Any]] = []
            for ln in lines:
                norm_events.extend(self.normalizer.feed_line(ln))
            norm_events.extend(self.normalizer.flush())
            if norm_events:
                self.ingested += len(norm_events)
                for _ in range(len(norm_events)):
                    self.event_timestamps.append(now_mono)
                last_ts = norm_events[-1].get("timestamp")
                self.last_event_at = (
                    str(last_ts)
                    if last_ts
                    else datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                )
            new_alerts = self.evaluator.push_and_eval(norm_events)
            for alert in new_alerts:
                self.alerts_total += 1
                masked = format_masked_webhook_payload(alert, mask_pii=self.mask_pii, seq=self.alerts_total)
                dash_alert = self._build_dashboard_alert(alert, masked)
                self.recent_alerts.append(dash_alert)
                if len(self.recent_alerts) > 200:
                    self.recent_alerts = self.recent_alerts[-200:]
                if self.out_path is not None:
                    self.out_path.parent.mkdir(parents=True, exist_ok=True)
                    with self.out_path.open("a", encoding="utf-8") as fh:
                        fh.write(json.dumps(masked if self.mask_pii else alert, ensure_ascii=False) + "\n")
                if self.webhook_url and not self.dry_run:
                    ok, _, _ = send_masked_webhook(
                        self.webhook_url,
                        alert,
                        mask_pii=self.mask_pii,
                        dry_run=False,
                        seq=self.alerts_total,
                    )
                    if ok:
                        self.webhooks_sent += 1
                self._broadcast_locked("alert", dash_alert)
            if norm_events or dropped_oversized or new_alerts:
                self._broadcast_locked("metrics", self._metrics_locked(now_mono))
            return len(norm_events), dropped_oversized, len(new_alerts)


def create_ingest_server(
    host: str,
    port: int,
    state: IngestServerState,
) -> ThreadingHTTPServer:
    """127.0.0.1 루프백 전용 HTTP 수신 및 실시간 SSE 대시보드 서버를 생성한다."""
    if host not in LOOPBACK_HOSTS:
        raise ValueError(f"보안 정책 위반: 루프백 주소(127.0.0.1/localhost/::1)만 바인딩할 수 있습니다 (요청: {host!r})")

    dashboard_html, sec_headers = _load_dashboard_assets()

    class Handler(BaseHTTPRequestHandler):
        server_version = "ARTEXShield"
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_bytes(self, code: int, body: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in sec_headers.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, code: int, doc: dict[str, Any]) -> None:
            raw = json.dumps(doc, ensure_ascii=False).encode("utf-8")
            self._send_bytes(code, raw, "application/json; charset=utf-8")

        def _handle_sse(self) -> None:
            sub = state.subscribe_sse()
            try:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.send_header("X-Accel-Buffering", "no")
                for k, v in sec_headers.items():
                    if k.lower() != "cache-control":
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(_format_sse_frame("snapshot", state.snapshot_doc()))
                self.wfile.flush()
                while not state.shutdown_event.is_set():
                    try:
                        ev_name, payload = sub.get(timeout=1.0)
                        self.wfile.write(_format_sse_frame(ev_name, payload))
                        self.wfile.flush()
                    except queue.Empty:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                return
            finally:
                state.unsubscribe_sse(sub)

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path in ("/", "/index.html"):
                self._send_bytes(200, dashboard_html, "text/html; charset=utf-8")
                return
            if path == "/events":
                self._handle_sse()
                return
            if path in ("/api/report", "/api/live"):
                self._send_json(200, state.snapshot_doc())
                return
            if path == "/health":
                self._send_json(200, {"status": "ok", "preset": state.preset, "hitl_required": True, "sse": True})
                return
            if path == "/metrics":
                with state.lock:
                    doc = state._metrics_locked()
                self._send_json(200, doc)
                return
            if path == "/favicon.ico":
                self._send_bytes(204, b"", "image/x-icon")
                return
            self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path != "/ingest":
                self._send_json(404, {"error": "not found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "invalid Content-Length"})
                return
            if length < 0 or length > MAX_BODY_BYTES:
                self._send_json(413, {"error": "payload too large"})
                return
            body = self.rfile.read(length) if length > 0 else b""
            ok, reason = _verify_auth(
                self.headers,
                body,
                bearer_token=state.bearer_token,
                hmac_secret=state.hmac_secret,
            )
            if not ok:
                self._send_json(401, {"error": reason})
                return
            lines, dropped_oversized = _split_ingest_body(body)
            ingested, dropped, alert_cnt = state.process_lines(lines, dropped_oversized)
            self._send_json(
                202,
                {
                    "status": "accepted",
                    "ingested": ingested,
                    "dropped": dropped,
                    "alerts": alert_cnt,
                },
            )

    class LoopbackIngestHTTPServer(ThreadingHTTPServer):
        daemon_threads = True

        def shutdown(self) -> None:
            state.shutdown_event.set()
            super().shutdown()

    return LoopbackIngestHTTPServer((host, port), Handler)
