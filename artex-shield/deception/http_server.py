"""ARTEX-Shield 1계층 방어형 디셉션 HTTP 서버 (로컬 샌드박스·랩 전용).

- Layer1DeceptionSensor를 실제 HTTP 요청에 연결하는 얇은 서버 래퍼다.
- 127.0.0.1 루프백 바인딩만 허용한다.
- 모든 요청을 웹 접근 로그(JSONL, event_type=web_access)로 기록하고,
  미끼 경로 적중은 기존 센서 로직(4KB 절단·제어문자 제거·메타데이터 전용)으로 기록한다.
- 1계층 안전선 유지: 타르핏 지연 0ms, 역공격 없음, 명령 실행형 미끼 없음.
"""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from deception.honeypot_layer1 import Layer1DeceptionSensor, mask_sensitive_params, sanitize_untrusted_text

KST = timezone(timedelta(hours=9))
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
NORMAL_PATHS = {"/", "/index.html", "/health", "/favicon.ico"}


def _container_bind_allowed() -> bool:
    """컨테이너 내부 바인딩 예외: 환경변수 ARTEX_ALLOW_CONTAINER_BIND=1 일 때만 허용.
    이 경우에도 호스트 공개는 compose의 127.0.0.1 포트 게시로 루프백에 제한한다."""
    return os.environ.get("ARTEX_ALLOW_CONTAINER_BIND") == "1"


class DeceptionHTTPServer:
    """루프백 전용 디셉션 HTTP 서버."""

    def __init__(
        self,
        sensor: Layer1DeceptionSensor,
        access_log_path: str | Path,
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        if host not in LOOPBACK_HOSTS and not _container_bind_allowed():
            raise ValueError(f"디셉션 서버는 루프백(127.0.0.1)에만 바인딩할 수 있습니다: {host!r}")
        self.sensor = sensor
        self.access_log_path = Path(access_log_path)
        self.access_log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "nginx"
            sys_version = ""

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or 0)
                # 수신 자체도 상한을 두어 메모리 고갈을 막는다(저장은 센서가 4KB로 절단).
                raw_body = self.rfile.read(min(length, 1_048_576)) if length > 0 else b""
                split = urlsplit(self.path)
                path_only = split.path or "/"
                record = outer.sensor.handle_request(
                    src_ip=self.client_address[0],
                    method=self.command,
                    path=path_only,
                    user_agent=self.headers.get("User-Agent", ""),
                    raw_body=raw_body,
                )
                hit = record["event_type"] == "deception_hit"
                if hit:
                    status = outer.sensor.response_status
                    body = outer.sensor.response_body.encode("utf-8")
                elif path_only in NORMAL_PATHS:
                    status, body = 200, b"ok"
                else:
                    status, body = 404, b"Not Found"
                access = {
                    "timestamp": datetime.now(KST).isoformat(timespec="milliseconds"),
                    "event_type": "web_access",
                    "host": outer.sensor.host_name,
                    # 접근 로그도 디셉션 로그와 같은 기준(기본 익명화)으로 기록해 R16 상관을 유지한다.
                    "src_ip": outer.sensor.format_src_ip(self.client_address[0]),
                    "method": self.command,
                    "path": sanitize_untrusted_text(path_only, 256),
                    "query": sanitize_untrusted_text(mask_sensitive_params(split.query), 256),
                    "status_code": str(status),
                    "user_agent": sanitize_untrusted_text(self.headers.get("User-Agent", ""), 256),
                    "bytes_sent": len(body),
                    "deception_hit": hit,
                }
                with outer._lock:
                    with outer.access_log_path.open("a", encoding="utf-8") as fh:
                        fh.write(json.dumps(access, ensure_ascii=False) + "\n")
                self.send_response(status)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            do_GET = _handle  # noqa: N815
            do_POST = _handle  # noqa: N815
            do_HEAD = _handle  # noqa: N815
            do_PUT = _handle  # noqa: N815

        self.httpd = ThreadingHTTPServer((host, port), Handler)
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        return int(self.httpd.server_address[1])

    def start(self) -> "DeceptionHTTPServer":
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        if self._thread:
            self._thread.join(timeout=5)
