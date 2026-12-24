"""ARTEX-Shield 1계층 방어형 디셉션(허니팟 미끼) HTTP 모듈.

안전·법무 경계 (1계층 한정):
- 외부 설정 파일(config/deception.yaml)에서 가짜 경로를 로드한다(공개 저장소 하드코딩 금지).
- 단건 적중 시 즉시 404를 반환한다(응답 상태 404 고정, 응답 바디 512바이트 상한).
- 로그의 path에서는 쿼리스트링을 분리하고 민감 파라미터 값은 마스킹한다.
- 로그의 접속 출발지 IP(src_ip)는 기본적으로 프로세스별 임시 솔트 기반 SHA-256 단축 해시(`anon:<16hex>`)로
  익명화해 기록한다. 원문 IP 기록은 명시적 opt-in(`record_raw_src_ip=True`, CLI `--record-raw-src-ip`)일 때만 허용한다.
  (IP의 개인정보 해당 여부·보관·파기·제공 근거는 SECURITY.md 참고).
- 역공격(Hack-back), 느린 응답 타르핏(Tarpit), 명령 실행형 미끼는 절대 포함하지 않는다.
- 요청 바디는 최대 4KB(4096 bytes)로 절단하고 제어문자 제거 + 구조화 메타데이터만 JSONL에 기록해
  후속 LLM 트리아지 시 프롬프트 인젝션 경로를 차단한다.
"""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import secrets
from urllib.parse import unquote
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any

from engine.yaml_loader import load_yaml_file

KST = timezone(timedelta(hours=9))
DEFAULT_MAX_BODY_BYTES = 4096
MAX_RESPONSE_BODY_BYTES = 512
FIXED_RESPONSE_STATUS = 404
SENSITIVE_PARAM_RE = re.compile(
    r"(?i)(^|[?&;\s])([^=&;\s]*(?:token|password|passwd|pwd|secret|auth|session|cookie|key|sig|credential)[^=&;\s]*)=([^&;\s]*)"
)
CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# 프로세스별 임시 솔트: 프로세스 시작 시 1회 생성되고 어디에도 저장하지 않는다.
# 같은 프로세스 안에서는 같은 IP → 같은 익명 ID가 되어 R16 상관 분석이 유지되고,
# 프로세스가 끝나면 솔트가 사라져 익명 ID에서 원문 IP를 역산·대조하기 어렵다.
_PROCESS_SALT: bytes = secrets.token_bytes(32)
ANON_PREFIX = "anon:"
RAW_SRC_IP_ENV = "ARTEX_DECEPTION_RECORD_RAW_SRC_IP"


def anonymize_src_ip(src_ip: str, salt: bytes | None = None) -> str:
    """출발지 IP를 솔트 기반 SHA-256 단축 해시(`anon:<16hex>`)로 익명화한다."""
    raw = sanitize_untrusted_text(str(src_ip), 64)
    digest = hashlib.sha256((salt if salt is not None else _PROCESS_SALT) + b"|" + raw.encode("utf-8")).hexdigest()
    return f"{ANON_PREFIX}{digest[:16]}"


def raw_src_ip_opt_in_from_env() -> bool:
    """환경변수 ARTEX_DECEPTION_RECORD_RAW_SRC_IP=1 일 때만 원문 IP 기록을 허용한다(명시적 opt-in)."""
    return os.environ.get(RAW_SRC_IP_ENV) == "1"


def sanitize_untrusted_text(text: str, max_len: int = 256) -> str:
    """프롬프트 인젝션·로그 변조 방지를 위해 제어문자를 제거하고 길이를 제한한다."""
    cleaned = CONTROL_CHARS_RE.sub(" ", text).replace("\r", " ").replace("\n", " ")
    return cleaned[:max_len]


def mask_sensitive_params(text: str) -> str:
    """쿼리스트링·폼 형태 문자열에서 민감 파라미터 값을 [REDACTED]로 치환한다."""
    return SENSITIVE_PARAM_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}=[REDACTED]", text)


def split_path_and_query(path: str) -> tuple[str, str]:
    """요청 대상에서 경로와 쿼리스트링을 분리한다('?' 및 ';' 기준)."""
    base = path
    query = ""
    for sep in ("?", ";"):
        if sep in base:
            head, _, tail = base.partition(sep)
            base = head
            query = (query + "&" + tail) if query else tail
    return base or "/", query


def normalize_decoy_path(path: str) -> str:
    """미끼 경로 비교용 정규화: 최대 5회 URL 디코딩, 중복 슬래시·상대 세그먼트 정리, 끝 슬래시 제거, 소문자화."""
    cur = path
    for _ in range(5):
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    cur = cur.replace("\\", "/")
    if not cur.startswith("/"):
        cur = "/" + cur
    norm = posixpath.normpath(cur)
    if norm.startswith("//"):
        norm = "/" + norm.lstrip("/")
    if len(norm) > 1 and norm.endswith("/"):
        norm = norm.rstrip("/")
    return norm.lower()


def _cap_utf8(text: str, max_bytes: int) -> str:
    return text.encode("utf-8")[:max_bytes].decode("utf-8", errors="ignore")


class Layer1DeceptionSensor:
    """1계층 방어형 디셉션 센서 (탐지·경보·JSONL 로깅 전용)."""

    def __init__(
        self,
        config_path: str | Path,
        log_path: str | Path,
        host_name: str = "deception-sensor-01",
        record_raw_src_ip: bool | None = None,
    ) -> None:
        cfg = load_yaml_file(config_path)
        self.decoy_paths: set[str] = {str(p) for p in cfg.get("decoy_paths", [])}
        self._normalized_decoy_paths: set[str] = {normalize_decoy_path(p) for p in self.decoy_paths}
        self.max_body_bytes: int = min(int(cfg.get("max_body_bytes", DEFAULT_MAX_BODY_BYTES)), DEFAULT_MAX_BODY_BYTES)
        # 법무 권고: 응답 상태는 404로 고정하고(설정값 무시), 응답 바디는 512바이트로 상한을 둔다.
        self.response_status: int = FIXED_RESPONSE_STATUS
        self.response_body: str = _cap_utf8(
            sanitize_untrusted_text(str(cfg.get("response_body", "Not Found")), MAX_RESPONSE_BODY_BYTES),
            MAX_RESPONSE_BODY_BYTES,
        )
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.host_name = host_name
        # 기본값: 익명화. None이면 환경변수 opt-in 여부만 확인하고, 기본은 False.
        self.record_raw_src_ip: bool = (
            raw_src_ip_opt_in_from_env() if record_raw_src_ip is None else bool(record_raw_src_ip)
        )

    def format_src_ip(self, src_ip: str) -> str:
        """로그에 기록할 출발지 식별자. 기본은 익명화, opt-in 시에만 원문."""
        if self.record_raw_src_ip:
            return sanitize_untrusted_text(str(src_ip), 64)
        return anonymize_src_ip(src_ip)

    def handle_request(
        self,
        *,
        src_ip: str,
        method: str,
        path: str,
        user_agent: str = "",
        raw_body: bytes = b"",
    ) -> dict[str, Any]:
        """요청을 검사하고 미끼 경로 적중 시 구조화 메타데이터를 JSONL에 기록한다."""
        path_only, query = split_path_and_query(path)
        is_hit = (
            path_only in self.decoy_paths
            or path in self.decoy_paths
            or normalize_decoy_path(path_only) in self._normalized_decoy_paths
        )
        truncated_body = raw_body[: self.max_body_bytes]
        was_truncated = len(raw_body) > self.max_body_bytes
        body_sha256 = hashlib.sha256(truncated_body).hexdigest() if truncated_body else ""

        record: dict[str, Any] = {
            "timestamp": datetime.now(KST).isoformat(timespec="seconds"),
            "event_type": "deception_hit" if is_hit else "deception_miss",
            "rule_slot": "R16",
            "host": self.host_name,
            "src_ip": self.format_src_ip(src_ip),
            "src_ip_anonymized": not self.record_raw_src_ip,
            "method": sanitize_untrusted_text(method.upper(), 16),
            # 쿼리스트링은 path에서 분리하고, 분리된 쿼리는 민감 파라미터 값을 마스킹해 기록
            "path": sanitize_untrusted_text(path_only, 256),
            "query_masked": sanitize_untrusted_text(mask_sensitive_params(query), 256),
            "user_agent": sanitize_untrusted_text(user_agent, 256),
            "body_bytes_received": len(raw_body),
            "body_bytes_stored": len(truncated_body),
            "body_truncated": was_truncated,
            "body_sha256": body_sha256,
            # 원문 바디는 LLM 트리아지에 직접 넘기지 않고 해시·길이 메타데이터만 보관
            "prompt_injection_safe_metadata_only": True,
            "response_status": self.response_status,
            "tarpit_delay_ms": 0,  # 1계층 안전선: 지연/타르핏 없음
        }

        if is_hit:
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")

        return record
