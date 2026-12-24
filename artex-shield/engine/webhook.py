"""Opt-in 마스킹 웹훅 포매터 및 전송기 (표준 라이브러리 전용, 기본 OFF).

허용 목록(allowlist) 필드만 외부 웹훅으로 전송하며, 원본 로그 라인·cmdline·
토큰/시크릿·비마스킹 PII는 절대 포함하지 않는다.
"""

from __future__ import annotations

import ipaddress
import json
import re
import urllib.error
import urllib.request
from typing import Any

from .detector import escape_control_chars

HITL_NOTICE = (
    "[HITL] 탐지·알림·로컬 증거 기록 전용(자동 차단·보복 금지). "
    "모든 경보는 기본 마스킹되며 외부 전송·신고 판단은 운영자·법무 최종 확인이 필요합니다."
)

ALLOWED_WEBHOOK_FIELDS: tuple[str, ...] = (
    "alert_id",
    "rule_id",
    "severity",
    "timestamp",
    "target_host",
    "masked_ip",
    "event_count",
    "hitl_notice",
)

_SECRET_LIKE_RE = re.compile(
    r"(?i)("
    r"bearer\s+[a-z0-9._\-]{8,}|"
    r'''(?:token|secret|password|passwd|api[_-]?key|auth|cookie|session)\s*[:=]\s*[^\s,;"'&]+|'''
    r"\bAKIA[0-9A-Z]{16}\b|"
    r"\bgh[pousr]_[A-Za-z0-9]{20,}\b|"
    r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b|"
    r"\bsk-[A-Za-z0-9]{16,}\b"
    r")"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"\b01[016789]-?\d{3,4}-?\d{4}\b")


def _escape_slack(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def redact_sensitive(text: str, *, mask_pii: bool = True, max_len: int = 160) -> str:
    s = escape_control_chars(str(text or "")).strip()
    s = _SECRET_LIKE_RE.sub("[REDACTED]", s)
    if mask_pii:
        s = _EMAIL_RE.sub("[REDACTED]", s)
        s = _PHONE_RE.sub("[REDACTED]", s)
    s = _escape_slack(s)
    return s[:max_len]


def mask_ip_24(ip: str, *, mask_pii: bool = True) -> str:
    """IPv4 를 /24 로, IPv6 를 /48 로 마스킹한다. 이미 익명화/분산 표기면 그대로 유지한다."""
    s = escape_control_chars(str(ip or "")).strip()
    if not s or s in ("unknown", "local"):
        return s or "unknown"
    if s.startswith(("anon:", "distributed:", "cross-ip:")):
        if s.startswith("cross-ip:") and mask_pii:
            parts = s[len("cross-ip:"):].split("+")
            return "cross-ip:" + "+".join(mask_ip_24(p, mask_pii=True) for p in parts)
        return s
    if not mask_pii:
        return s
    try:
        addr = ipaddress.ip_address(s)
        if isinstance(addr, ipaddress.IPv4Address):
            octets = s.split(".")
            return f"{octets[0]}.{octets[1]}.{octets[2]}.0/24"
        net = ipaddress.ip_network(f"{addr}/48", strict=False)
        return str(net)
    except ValueError:
        return "[REDACTED]"


def format_masked_webhook_payload(
    alert: dict[str, Any],
    *,
    mask_pii: bool = True,
    seq: int = 1,
) -> dict[str, Any]:
    """허용 목록(allowlist) 필드만으로 마스킹된 웹훅 페이로드를 구성한다.

    원본 로그 라인·cmdline·토큰/시크릿·비마스킹 PII는 절대 포함하지 않는다.
    """
    alert_id = redact_sensitive(alert.get("alert_id") or f"alert-{seq}", mask_pii=mask_pii, max_len=64)
    rule_id = redact_sensitive(alert.get("rule_id") or "UNKNOWN", mask_pii=mask_pii, max_len=64)
    severity = redact_sensitive(
        str(alert.get("severity") or alert.get("level") or "medium").lower(),
        mask_pii=mask_pii,
        max_len=16,
    )
    timestamp = redact_sensitive(
        alert.get("timestamp") or alert.get("emitted_at_utc") or "",
        mask_pii=mask_pii,
        max_len=64,
    )
    target_host = redact_sensitive(
        alert.get("target_host") or alert.get("host") or "unknown",
        mask_pii=mask_pii,
        max_len=128,
    )
    raw_ip = str(alert.get("masked_ip") or alert.get("src_ip") or "unknown")
    masked_ip = mask_ip_24(raw_ip, mask_pii=mask_pii)
    try:
        event_count = int(alert.get("event_count") or alert.get("matched_count") or 1)
    except (TypeError, ValueError):
        event_count = 1

    payload = {
        "alert_id": alert_id,
        "rule_id": rule_id,
        "severity": severity,
        "timestamp": timestamp,
        "target_host": target_host,
        "masked_ip": masked_ip,
        "event_count": event_count,
        "hitl_notice": HITL_NOTICE,
    }
    return {k: payload[k] for k in ALLOWED_WEBHOOK_FIELDS}


def send_masked_webhook(
    webhook_url: str | None,
    alert: dict[str, Any],
    *,
    mask_pii: bool = True,
    dry_run: bool = False,
    timeout_secs: float = 5.0,
    seq: int = 1,
) -> tuple[bool, dict[str, Any], str]:
    """명시적 Opt-in(webhook_url 지정 + dry_run=False) 시에만 마스킹 웹훅을 전송한다."""
    payload = format_masked_webhook_payload(alert, mask_pii=mask_pii, seq=seq)
    if not webhook_url or dry_run:
        return False, payload, "dry-run or webhook disabled (opt-in required)"
    url = webhook_url.strip()
    if not url.startswith(("http://", "https://")):
        return False, payload, f"unsupported webhook scheme: {url!r}"
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": "artex-shield-webhook/0.3.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_secs) as resp:
            status = getattr(resp, "status", 200)
            return 200 <= status < 300, payload, f"http {status}"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return False, payload, f"delivery failed: {exc}"
