"""ARTEX-Shield 얇은 실시간 CLI 런너 (watch · serve).

- 운영 서버 외부에서 단방향 수신(stdin 파이프 또는 127.0.0.1 HTTP /ingest).
- 파괴적 조치(자동 차단·보복) 없음, HITL 원칙 유지.
- 외부 웹훅 전송은 기본 OFF(명시적 --webhook-url Opt-in 시에만 마스킹 허용 필드 전송).
- Falco™ is a trademark of the CNCF (독립 비제휴 클린룸 파서).
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import queue
import socket
import ssl
import subprocess
import sys
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterable, TextIO
from urllib.parse import urlparse

from .detector import SigmaDetector
from .parsers import FALCO_TRADEMARK_NOTICE, StreamNormalizer
from .webhook import HITL_NOTICE, format_masked_webhook_payload, mask_ip_24, redact_sensitive, send_masked_webhook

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
            # RT-P3-08: Rust 엔진의 [경고][schema] 및 [anon-salt] 안내는 삼키지 않고 사용자 stderr 로 전달한다.
            assert proc.stderr is not None
            for ln in proc.stderr:
                if "[경고][schema]" in ln or "[anon-salt]" in ln:
                    sys.stderr.write(ln if ln.endswith("\n") else ln + "\n")
                    sys.stderr.flush()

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
                    normalizer.oversized_lines += 1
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
                normalizer.oversized_lines += 1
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

    # RT-P3-08: 미정규화/손상 스키마 입력은 조용히 버리지 않고 [경고][schema] 로 stderr 에 알린다.
    for w in normalizer.schema_warnings():
        print(f"[경고][schema] {w}", file=sys.stderr)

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
    tls_enabled: bool = False,
) -> str:
    """3초 안에 복사·실행 가능한 curl 스모크 테스트 배너 및 HITL 1줄 고지를 생성한다."""
    scheme = "https" if tls_enabled else "http"
    curl_tls = " --insecure" if tls_enabled else ""
    auth_hdr = " -H 'Authorization: Bearer <YOUR_TOKEN>'" if token else ""
    hmac_note = " (HMAC-SHA256 서명 활성)" if hmac_enabled else ""
    curl_cmd = (
        f"curl -sS{curl_tls} -X POST {scheme}://{host}:{port}/ingest"
        f"{auth_hdr} -H 'Content-Type: application/json'"
        ''' -d '{"timestamp":"2026-12-25T00:00:00Z","event_type":"web_access","host":"demo","path":"/api/health","status_code":"200"}' '''.strip()
    )
    lines = [
        f"ARTEX-Shield Realtime Ingest Server listening on {scheme}://{host}:{port} (preset={preset}{hmac_note})",
        f"Live SSE Dashboard: {scheme}://{host}:{port}/  (SSE: /events · loop-back 127.0.0.1 only)",
        f"Mode: dry_run={dry_run} | webhook_opt_in={webhook_enabled} | mask_pii=ON(default)",
        HITL_NOTICE,
        f"3-second smoke test: {curl_cmd}",
    ]
    if preset == "falco":
        lines.append(FALCO_TRADEMARK_NOTICE)
    return "\n".join(lines)


def enrich_alert_contract(
    alert: dict[str, Any],
    *,
    mask_pii: bool = True,
    bundle_id: str | None = None,
    chain_head_hash: str | None = None,
) -> dict[str, Any]:
    """블루↔DFIR 공통 경보 키 계약 v1 필드를 하위 호환을 유지하며 보강한다."""
    doc = dict(alert)
    sev = str(doc.get("severity") or doc.get("level") or "medium").lower()
    doc["severity"] = sev
    doc["level"] = sev
    raw_ip = str(doc.get("src_ip_anon") or doc.get("masked_ip") or doc.get("src_ip") or "unknown")
    src_ip_anon = mask_ip_24(raw_ip, mask_pii=True)
    doc["src_ip_anon"] = src_ip_anon
    ts_utc = str(doc.get("timestamp_utc") or doc.get("timestamp") or doc.get("emitted_at_utc") or "")
    doc["timestamp_utc"] = ts_utc
    if not doc.get("dedup_key"):
        rule_id = str(doc.get("rule_id") or "UNKNOWN")
        host = str(doc.get("host") or doc.get("target_host") or "unknown")
        tkey = _target_key_for_alert(str(doc.get("evidence_summary") or ""))
        doc["dedup_key"] = f"{rule_id}|{host}|{src_ip_anon}|{tkey}"
    hitl = bool(doc.get("requires_hitl", doc.get("hitl_required", True)))
    doc["requires_hitl"] = hitl
    doc["hitl_required"] = True if sev in ("high", "critical") else hitl
    if "bundle_id" not in doc or (doc["bundle_id"] is None and bundle_id is not None):
        doc["bundle_id"] = bundle_id
    if "chain_head_hash" not in doc or (doc["chain_head_hash"] is None and chain_head_hash is not None):
        doc["chain_head_hash"] = chain_head_hash
    doc.setdefault("session_id", None)
    doc.setdefault("event_id", None)
    return doc


class ReplayNonceCache:
    """유한 크기 TTL Nonce/서명 캐시 (HMAC 리플레이 방지, 메모리 상한 보장)."""

    def __init__(self, max_entries: int = 10_000, ttl_secs: int = HMAC_REPLAY_WINDOW_SECS * 2) -> None:
        self.max_entries = max(16, int(max_entries))
        self.ttl_secs = max(60, int(ttl_secs))
        self._entries: OrderedDict[str, float] = OrderedDict()
        self._lock = threading.Lock()

    def check_and_record(self, key: str, now_epoch: float | None = None) -> bool:
        """최초 수신이면 기록 후 True, 이미 본 키(리플레이)면 False 를 반환한다."""
        now = time.time() if now_epoch is None else float(now_epoch)
        cutoff = now - self.ttl_secs
        with self._lock:
            while self._entries:
                first_k, first_ts = next(iter(self._entries.items()))
                if first_ts < cutoff:
                    self._entries.pop(first_k, None)
                else:
                    break
            if key in self._entries:
                return False
            while len(self._entries) >= self.max_entries:
                self._entries.popitem(last=False)
            self._entries[key] = now
            return True


class PerIpRateLimiter:
    """유한 IP 테이블 기반 Per-IP 토큰 버킷 레이트 리미터."""

    def __init__(
        self,
        rate_per_sec: float = 100.0,
        burst: int = 200,
        max_ips: int = 4096,
    ) -> None:
        self.rate_per_sec = max(0.1, float(rate_per_sec))
        self.burst = max(1, int(burst))
        self.max_ips = max(16, int(max_ips))
        self._buckets: OrderedDict[str, tuple[float, float]] = OrderedDict()
        self._lock = threading.Lock()

    def allow(self, client_ip: str, now_mono: float | None = None) -> bool:
        now = time.monotonic() if now_mono is None else float(now_mono)
        ip_key = str(client_ip or "unknown")[:64]
        with self._lock:
            prev = self._buckets.get(ip_key)
            if prev is None:
                while len(self._buckets) >= self.max_ips:
                    self._buckets.popitem(last=False)
                tokens = float(self.burst)
            else:
                prev_tokens, prev_ts = prev
                elapsed = max(0.0, now - prev_ts)
                tokens = min(float(self.burst), prev_tokens + elapsed * self.rate_per_sec)
                self._buckets.move_to_end(ip_key)
            if tokens < 1.0:
                self._buckets[ip_key] = (tokens, now)
                return False
            self._buckets[ip_key] = (tokens - 1.0, now)
            return True


def _verify_auth_detailed(
    headers: Any,
    body: bytes,
    *,
    bearer_token: str | None,
    hmac_secret: str | None,
    now_epoch: int | None = None,
    nonce_cache: ReplayNonceCache | None = None,
) -> tuple[bool, str, int]:
    if bearer_token:
        auth = headers.get("Authorization", "")
        expected = f"Bearer {bearer_token}"
        if not hmac.compare_digest(auth, expected):
            return False, "invalid or missing Bearer token", 401
    if hmac_secret:
        # P2-2: 표준 X-Timestamp / X-Signature-256 / X-Nonce 우선, 하위 호환 X-Artex-* 수용.
        sig = headers.get("X-Signature-256", "") or headers.get("X-Artex-Signature", "")
        ts_raw = headers.get("X-Timestamp", "") or headers.get("X-Artex-Timestamp", "")
        nonce = headers.get("X-Nonce", "") or headers.get("X-Artex-Nonce", "")
        if not sig or not ts_raw:
            return False, "missing HMAC headers", 401
        try:
            ts_val = int(ts_raw)
        except ValueError:
            return False, "invalid X-Artex-Timestamp", 401
        now = int(time.time()) if now_epoch is None else now_epoch
        if abs(now - ts_val) > HMAC_REPLAY_WINDOW_SECS:
            return False, "HMAC timestamp outside replay window", 401
        provided = sig[7:] if sig.startswith("sha256=") else sig
        if nonce:
            if len(nonce) > 128 or not all(0x21 <= ord(c) <= 0x7E for c in nonce):
                return False, "invalid X-Artex-Nonce", 401
            msg = ts_raw.encode("utf-8") + b"." + nonce.encode("utf-8") + b"." + body
            replay_key = f"nonce:{nonce}"
        else:
            msg = ts_raw.encode("utf-8") + b"." + body
            replay_key = f"sig:{ts_raw}:{provided.lower()}"
        expected_hex = hmac.new(hmac_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(provided.lower(), expected_hex.lower()):
            return False, "invalid HMAC signature", 401
        if nonce_cache is not None and not nonce_cache.check_and_record(replay_key, now_epoch=now):
            return False, "HMAC replay detected", 409
    return True, "ok", 200


def _verify_auth(
    headers: Any,
    body: bytes,
    *,
    bearer_token: str | None,
    hmac_secret: str | None,
    now_epoch: int | None = None,
    nonce_cache: ReplayNonceCache | None = None,
) -> tuple[bool, str]:
    ok, reason, _ = _verify_auth_detailed(
        headers,
        body,
        bearer_token=bearer_token,
        hmac_secret=hmac_secret,
        now_epoch=now_epoch,
        nonce_cache=nonce_cache,
    )
    return ok, reason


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
        except (json.JSONDecodeError, RecursionError, ValueError, TypeError):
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
    max_body_bytes: int = MAX_BODY_BYTES
    request_timeout_sec: float = 10.0
    rate_limit_rps: float = 100.0
    rate_limit_burst: int = 200
    mtls_allowed_cn: tuple[str, ...] = ()
    mtls_allowed_san: tuple[str, ...] = ()
    header_deadline_sec: float = 5.0
    request_deadline_sec: float = 10.0
    lock: threading.Lock = field(default_factory=threading.Lock)
    ingested: int = 0
    dropped: int = 0
    alerts_total: int = 0
    webhooks_sent: int = 0
    rate_limited: int = 0
    replay_rejected: int = 0
    last_event_at: str | None = None
    recent_alerts: list[dict[str, Any]] = field(default_factory=list)
    event_timestamps: deque[float] = field(default_factory=lambda: deque(maxlen=10_000))
    _sse_subscribers: list[queue.Queue[tuple[str, dict[str, Any]]]] = field(default_factory=list)
    shutdown_event: threading.Event = field(default_factory=threading.Event)
    nonce_cache: ReplayNonceCache = field(default_factory=ReplayNonceCache)
    rate_limiter: PerIpRateLimiter = field(init=False)
    normalizer: StreamNormalizer = field(init=False)
    evaluator: LocalStreamEvaluator = field(init=False)

    def __post_init__(self) -> None:
        self.normalizer = StreamNormalizer(preset=self.preset, ignore_paths=self.ignore_paths)
        self.evaluator = LocalStreamEvaluator(self.rules_dir, self.thresholds_path)
        self.rate_limiter = PerIpRateLimiter(
            rate_per_sec=self.rate_limit_rps,
            burst=self.rate_limit_burst,
        )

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
            "rate_limited": self.rate_limited,
            "replay_rejected": self.replay_rejected,
            "schema_warnings": self.normalizer.schema_warnings(),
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
        if alert.get("session_id") is not None:
            doc["session_id"] = alert.get("session_id")
        if alert.get("event_id") is not None:
            doc["event_id"] = alert.get("event_id")
        return enrich_alert_contract(doc, mask_pii=self.mask_pii)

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


class _DeadlineRawIO(io.RawIOBase):
    """요청 수신에 절대 기한을 적용하는 소켓 리더 (P2-1 drip Slowloris 방어).

    - 헤더(\r\n\r\n) 완료 전: 연결 시작 후 header_deadline_sec 절대 기한.
    - 헤더 완료 후 본문 수신 중: 연결 시작 후 request_deadline_sec 절대 기한.
    - 각 읽기 타임아웃은 min(유휴 타임아웃, 남은 절대 기한).
    - 요청 수신이 끝나면(본문 완료 또는 본문 없는 GET) 절대 기한을 해제해 SSE 장기 연결을 유지한다.
    """

    def __init__(self, sock: Any, idle_timeout: float, header_deadline: float, request_deadline: float) -> None:
        super().__init__()
        self._sock = sock
        self._idle = max(0.1, float(idle_timeout))
        self._header_deadline = float(header_deadline)
        self._request_deadline = float(request_deadline)
        self._reset()

    def _reset(self) -> None:
        self._start = time.monotonic()
        self._hdr = b""
        self._headers_done = False
        self._body_remaining: int | None = None
        self._complete = False

    def readable(self) -> bool:
        return True

    def _observe(self, data: bytes) -> None:
        if self._complete:
            return
        if not self._headers_done:
            self._hdr += data
            pos = self._hdr.find(b"\r\n\r\n")
            if pos < 0:
                if len(self._hdr) > 131_072:
                    self._hdr = self._hdr[-4:]
                return
            head = self._hdr[:pos].decode("latin-1", errors="replace")
            rest = len(self._hdr) - (pos + 4)
            self._headers_done = True
            length = 0
            for line in head.split("\r\n")[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    if k.strip().lower() == "content-length":
                        try:
                            length = max(0, int(v.strip()))
                        except ValueError:
                            length = 0
            self._body_remaining = max(0, length - rest)
            if self._body_remaining == 0:
                self._complete = True
            return
        if self._body_remaining is not None:
            self._body_remaining -= len(data)
            if self._body_remaining <= 0:
                self._complete = True

    def readinto(self, b: Any) -> int | None:
        if self._complete:
            # 이전 요청 완료 후 새 요청 시작: 절대 기한 재시작
            self._reset()
        now = time.monotonic()
        limit = self._request_deadline if self._headers_done else self._header_deadline
        remain = (self._start + limit) - now
        if remain <= 0:
            raise TimeoutError("absolute request deadline exceeded")
        try:
            self._sock.settimeout(max(0.05, min(self._idle, remain)))
        except OSError:
            pass
        n = self._sock.recv_into(b)
        if n:
            self._observe(bytes(memoryview(b)[:n]))
        return n


def _peer_identity_allowed(cert: dict[str, Any] | None, allowed_cn: tuple[str, ...], allowed_san: tuple[str, ...]) -> bool:
    """mTLS 클라이언트 인증서의 CN/SAN 이 허용목록에 있는지 검사한다(대소문자 무시 정확 일치)."""
    if not allowed_cn and not allowed_san:
        return True
    if not cert:
        return False
    cn_set = {c.strip().lower() for c in allowed_cn if c.strip()}
    san_set = {s.strip().lower() for s in allowed_san if s.strip()}
    if cn_set:
        for rdn in cert.get("subject", ()):
            for k, v in rdn:
                if k == "commonName" and str(v).strip().lower() in cn_set:
                    return True
    if san_set:
        for typ, val in cert.get("subjectAltName", ()):
            if str(val).strip().lower() in san_set:
                return True
    return False


def _build_tls_context(
    tls_cert: Path | str | None,
    tls_key: Path | str | None,
    mtls_ca: Path | str | None,
) -> ssl.SSLContext | None:
    if not tls_cert and not tls_key and not mtls_ca:
        return None
    if not tls_cert or not tls_key:
        raise ValueError("TLS/mTLS 사용 시 --tls-cert 와 --tls-key 를 모두 지정해야 합니다.")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(tls_cert), keyfile=str(tls_key))
    if mtls_ca:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=str(mtls_ca))
    return ctx


def create_ingest_server(
    host: str,
    port: int,
    state: IngestServerState,
    *,
    tls_cert: Path | str | None = None,
    tls_key: Path | str | None = None,
    mtls_ca: Path | str | None = None,
    mtls_allowed_cn: list[str] | tuple[str, ...] | None = None,
    mtls_allowed_san: list[str] | tuple[str, ...] | None = None,
    mtls_allow_any_client_cert: bool = False,
) -> ThreadingHTTPServer:
    """127.0.0.1 루프백 전용 HTTP/HTTPS(mTLS opt-in) 수신 및 실시간 SSE 대시보드 서버를 생성한다."""
    allowed_cn = tuple(mtls_allowed_cn or ()) or tuple(state.mtls_allowed_cn)
    allowed_san = tuple(mtls_allowed_san or ()) or tuple(state.mtls_allowed_san)
    allowed_cn = tuple(v for v in (str(x).strip() for x in allowed_cn) if v)
    allowed_san = tuple(v for v in (str(x).strip() for x in allowed_san) if v)
    if (allowed_cn or allowed_san) and not mtls_ca:
        raise ValueError("--mtls-allowed-cn/--mtls-allowed-san 은 --mtls-ca 와 함께 지정해야 합니다(fail-closed).")
    if mtls_allow_any_client_cert and not mtls_ca:
        raise ValueError("--mtls-allow-any-client-cert 는 --mtls-ca 와 함께 지정해야 합니다(fail-closed).")
    # mTLS fail-closed: --mtls-ca 지정 시 CN/SAN 허용목록(공백·빈 값 제외) 중 하나 이상이 기본 필수.
    if mtls_ca and not (allowed_cn or allowed_san):
        if not mtls_allow_any_client_cert:
            raise ValueError(
                "--mtls-ca 지정 시 --mtls-allowed-cn 또는 --mtls-allowed-san 중 하나 이상이 필요합니다(fail-closed). "
                "신뢰 CA가 발급한 모든 클라이언트 인증서를 허용하려면 --mtls-allow-any-client-cert 를 명시하세요."
            )
        print(
            "[경고][mtls] --mtls-allow-any-client-cert 활성화: 신뢰 CA가 발급한 모든 클라이언트 인증서를 CN/SAN 제한 없이 허용합니다.",
            file=sys.stderr,
            flush=True,
        )
    if host not in LOOPBACK_HOSTS:
        raise ValueError(f"보안 정책 위반: 루프백 주소(127.0.0.1/localhost/::1)만 바인딩할 수 있습니다 (요청: {host!r})")

    ssl_context = _build_tls_context(tls_cert, tls_key, mtls_ca)
    dashboard_html, sec_headers = _load_dashboard_assets()

    class Handler(BaseHTTPRequestHandler):
        server_version = "ARTEXShield"
        sys_version = ""
        timeout = max(0.5, float(state.request_timeout_sec))

        def setup(self) -> None:
            self.connection = self.request
            try:
                self.connection.settimeout(self.timeout)
            except OSError:
                pass
            self.rfile = io.BufferedReader(
                _DeadlineRawIO(
                    self.connection,
                    idle_timeout=float(self.timeout),
                    header_deadline=float(state.header_deadline_sec),
                    request_deadline=float(state.request_deadline_sec),
                )
            )
            self.wfile = self.connection.makefile("wb", self.wbufsize)

        def handle_one_request(self) -> None:
            # P2-1: 헤더 수신 중 절대 기한 초과 시 408 응답 후 연결 종료.
            try:
                self.raw_requestline = self.rfile.readline(65537)
                if len(self.raw_requestline) > 65536:
                    self.requestline = ""
                    self.request_version = ""
                    self.command = ""
                    self.send_error(414)
                    return
                if not self.raw_requestline:
                    self.close_connection = True
                    return
                if not self.parse_request():
                    return
                mname = "do_" + self.command
                if not hasattr(self, mname):
                    self.send_error(501, "Unsupported method (%r)" % self.command)
                    return
                getattr(self, mname)()
                self.wfile.flush()
            except TimeoutError:
                self.close_connection = True
                try:
                    self._send_json(408, {"error": "request timeout"})
                except Exception:
                    pass
                return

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

        def _send_json_with_headers(self, code: int, doc: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
            raw = json.dumps(doc, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in sec_headers.items():
                self.send_header(k, v)
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _read_exact_bounded(self, length: int) -> bytes:
            chunks: list[bytes] = []
            remaining = length
            while remaining > 0:
                chunk = self.rfile.read(min(remaining, 65_536))
                if not chunk:
                    raise TimeoutError("incomplete request body")
                chunks.append(chunk)
                remaining -= len(chunk)
            return b"".join(chunks)

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path != "/ingest":
                self._send_json(404, {"error": "not found"})
                return
            client_ip = self.client_address[0] if self.client_address else "unknown"
            if not state.rate_limiter.allow(client_ip):
                with state.lock:
                    state.rate_limited += 1
                self._send_json_with_headers(
                    429,
                    {"error": "rate limit exceeded"},
                    extra_headers={"Retry-After": "1"},
                )
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "invalid Content-Length"})
                return
            if length < 0 or length > state.max_body_bytes:
                self._send_json(413, {"error": "payload too large"})
                return
            try:
                body = self._read_exact_bounded(length) if length > 0 else b""
            except (TimeoutError, socket.timeout):
                self.close_connection = True
                try:
                    self._send_json(408, {"error": "request timeout"})
                except OSError:
                    pass
                return
            ok, reason, status_code = _verify_auth_detailed(
                self.headers,
                body,
                bearer_token=state.bearer_token,
                hmac_secret=state.hmac_secret,
                nonce_cache=state.nonce_cache,
            )
            if not ok:
                if status_code == 409:
                    with state.lock:
                        state.replay_rejected += 1
                self._send_json(status_code, {"error": reason})
                return
            lines, dropped_oversized = _split_ingest_body(body)
            ingested, dropped, alert_cnt = state.process_lines(lines, dropped_oversized)
            warns = state.normalizer.schema_warnings()
            if warns:
                for w in warns:
                    print(f"[경고][schema] {w}", file=sys.stderr)
            self._send_json(
                202,
                {
                    "status": "accepted",
                    "ingested": ingested,
                    "dropped": dropped,
                    "alerts": alert_cnt,
                    "schema_warnings": warns,
                },
            )

    class LoopbackIngestHTTPServer(ThreadingHTTPServer):
        daemon_threads = True

        def process_request_thread(self, request: Any, client_address: Any) -> None:
            conn = request
            if ssl_context is not None:
                try:
                    conn.settimeout(max(0.5, min(float(state.request_timeout_sec), float(state.header_deadline_sec))))
                    conn = ssl_context.wrap_socket(conn, server_side=True)
                except (ssl.SSLError, TimeoutError, socket.timeout, OSError):
                    try:
                        conn.close()
                    except OSError:
                        pass
                    return
                if mtls_ca and (allowed_cn or allowed_san):
                    try:
                        peer = conn.getpeercert()
                    except (ssl.SSLError, ValueError, OSError):
                        peer = None
                    if not _peer_identity_allowed(peer, allowed_cn, allowed_san):
                        # P1-2: 신뢰 CA 발급이라도 CN/SAN 이 허용목록에 없으면 403 으로 거부(인증서 원문은 기록하지 않음).
                        print("[경고][mtls] 클라이언트 인증서 CN/SAN 이 허용목록에 없어 거부했습니다(403).", file=sys.stderr, flush=True)
                        try:
                            body = b'{"error": "client certificate identity not allowed"}'
                            conn.sendall(
                                b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: "
                                + str(len(body)).encode("ascii")
                                + b"\r\nConnection: close\r\n\r\n"
                                + body
                            )
                        except OSError:
                            pass
                        try:
                            # 클라이언트가 403 응답을 읽을 수 있도록 송신 종료 후 잔여 입력을 짧게 비우고 닫는다(RST 방지).
                            conn.shutdown(socket.SHUT_WR)
                            conn.settimeout(1.0)
                            drain_deadline = time.monotonic() + 1.0
                            while time.monotonic() < drain_deadline:
                                if not conn.recv(4096):
                                    break
                        except OSError:
                            pass
                        try:
                            conn.close()
                        except OSError:
                            pass
                        return
            try:
                super().process_request_thread(conn, client_address)
            except (ssl.SSLError, TimeoutError, socket.timeout, OSError):
                try:
                    conn.close()
                except OSError:
                    pass

        def handle_error(self, request: Any, client_address: Any) -> None:
            exc_type, _, _ = sys.exc_info()
            if exc_type is not None and issubclass(exc_type, (ssl.SSLError, TimeoutError, socket.timeout, BrokenPipeError, ConnectionResetError)):
                return
            super().handle_error(request, client_address)

        def shutdown(self) -> None:
            state.shutdown_event.set()
            super().shutdown()

    return LoopbackIngestHTTPServer((host, port), Handler)
