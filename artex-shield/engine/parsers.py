"""독립 클린룸 방어 로그 파서 (Falco JSONL · Linux auditd JSONL/KV · Railway 스트리밍 프리셋).

법무·상표 고지:
  Falco™ is a trademark of the Cloud Native Computing Foundation (CNCF).
  This module is an independent, non-affiliated clean-room parser implementation
  for local defensive log normalization. No external source code is copied.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

from .detector import escape_control_chars, normalize_event_for_ingest, normalize_posix_path

FALCO_TRADEMARK_NOTICE = (
    "Falco™ is a trademark of the Cloud Native Computing Foundation (CNCF). "
    "This is an independent, non-affiliated parser implementation."
)

DEFAULT_RAILWAY_IGNORE_PATHS: tuple[str, ...] = (
    "/api/health",
    "/health",
    "/healthz",
    "/ready",
    "/readyz",
    "/_health",
)

_SENSITIVE_PARAM_RE = re.compile(
    r"(?i)(^|[?&;\s])([^=&;\s]*(?:token|password|passwd|pwd|secret|auth|session|cookie|key|sig|credential)[^=&;\s]*)=([^&;\s]*)"
)
_EMBEDDED_LEVEL_RE = re.compile(
    r"(?i)(?:\b(DEBUG|INFO|WARN|WARNING|ERROR|CRITICAL|FATAL)\b|\[(DEBUG|INFO|WARN|WARNING|ERROR|CRITICAL|FATAL)\])"
)
_AUDIT_MSG_RE = re.compile(r"msg=audit\((\d+(?:\.\d+)?):(\d+)\):")
_AUDIT_KV_RE = re.compile(r'([A-Za-z0-9_.-]+)=("([^"]*)"|(\S+))')
_HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")

_WEB_PARENTS = frozenset({
    "php-fpm", "apache2", "httpd", "nginx", "node", "java",
    "python", "python3", "gunicorn", "uvicorn", "caddy", "ruby",
})
_SHELL_OR_DL = frozenset({
    "sh", "/bin/sh", "bash", "/bin/bash", "dash", "/bin/dash",
    "curl", "wget", "python3", "nc", "ncat", "socat",
})
_CRED_DUMP_KEYWORDS = ("minidump", "sekurlsa", "lsass", "procdump", "comsvcs.dll", "/etc/shadow", "/etc/gshadow")
_PERSIST_WEBROOT_MARKERS = (
    "authorized_keys",
    "/etc/cron",
    "/var/spool/cron",
    "/etc/systemd/system",
    "/var/www/",
    "/srv/www/",
    "inetpub/wwwroot",
    ".aspx",
    "crontabs",
    "/etc/ssh/ssh_config",
    "/etc/ssh/sshd_config",
)
_SECRET_FILE_MARKERS = (
    "/.env",
    "config.php",
    "settings.py",
    "/etc/shadow",
    "/environ",
    "id_rsa",
    "credentials",
    "secrets.json",
    "secrets.yaml",
    "secrets.yml",
    "web.config",
)
_PROXY_TOOLS = ("socat", "chisel", "frpc", "gost", "ngrok")
_PRIV_PATTERNS = (
    "usermod -ag sudo",
    "usermod -ag wheel",
    "usermod -ag root",
    "usermod -ag admin",
    "visudo",
    "/etc/sudoers",
    "chmod +s",
    "chmod u+s",
    "chmod 4755",
    "useradd ",
    "adduser ",
)


def _mask_sensitive(text: str) -> str:
    return _SENSITIVE_PARAM_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}=[REDACTED]", text)


def _clean_str(val: Any, max_len: int = 512) -> str:
    if val is None:
        return ""
    s = escape_control_chars(str(val)).strip()
    s = _mask_sensitive(s)
    return s[:max_len]


def _epoch_to_utc_iso(epoch_float: float) -> str:
    dt = datetime.fromtimestamp(epoch_float, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_timestamp(raw: Any) -> str:
    if raw is None or raw == "":
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(raw, (int, float)):
        val = float(raw)
        if val > 1e15:
            val /= 1e9
        elif val > 1e12:
            val /= 1e3
        return _epoch_to_utc_iso(val)
    s = _clean_str(raw, 64)
    if s.isdigit():
        return _normalize_timestamp(int(s))
    return s


def _canonical_image(exe_or_name: str) -> str:
    norm = normalize_posix_path(exe_or_name)
    base = norm.rsplit("/", 1)[-1].lower()
    if base == "sh":
        return "/bin/sh"
    if base == "bash":
        return "/bin/bash"
    if base in ("curl", "wget", "python3", "nc", "ncat", "socat"):
        return base
    return norm or exe_or_name


def _canonical_parent(pname: str) -> str:
    norm = normalize_posix_path(pname)
    base = norm.rsplit("/", 1)[-1].lower()
    for wp in _WEB_PARENTS:
        if base == wp or base.startswith(wp):
            return wp
    return base or norm


def _classify_host_event(
    *,
    timestamp: str,
    host: str,
    src_ip: str,
    actor: str,
    source_format: str,
    parent_name: str = "",
    proc_name: str = "",
    exe_path: str = "",
    cmdline: str = "",
    target_path: str = "",
    cwd: str = "",
    is_write: bool = False,
    rule_hint: str = "",
    dst_ip: str = "",
    dst_port: str = "",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """호스트 런타임 이벤트를 ARTEX Sigma 룰(R07/R13/R17/R18a/R19a/R19b/R20) 스키마로 매핑한다."""
    clean_cmd = _clean_str(cmdline, 512)
    cmd_low = clean_cmd.lower()
    rule_low = rule_hint.lower()
    norm_path = normalize_posix_path(target_path.replace("\\", "/"), cwd=cwd.replace("\\", "/") or None) if target_path else ""
    path_low = norm_path.lower()
    p_parent = _canonical_parent(parent_name) if parent_name else ""
    p_image = _canonical_image(exe_path or proc_name) if (exe_path or proc_name) else ""
    p_base = p_image.rsplit("/", 1)[-1].lower()

    event_type = "process_creation" if (clean_cmd or p_image) else "host_event"
    privilege_tier = ""

    # 1) R07: 자격증명 메모리/스토어 덤프 명령
    if any(kw in cmd_low for kw in _CRED_DUMP_KEYWORDS):
        event_type = "process_creation"
    # 1b) R23: 컨테이너 내부 비인가 셸 실행(Falco 등, 웹앱 부모는 R17 우선)
    elif (
        extra
        and extra.get("container_id")
        and p_parent not in _WEB_PARENTS
        and (
            ("shell" in rule_low and "container" in rule_low)
            or (p_parent in ("runc", "containerd-shim", "docker-shim") and p_base in ("sh", "bash", "dash", "ash"))
        )
    ):
        event_type = "kubelet_unauth_exec"
    # 2) R13: 관리자 권한/특권 변경(로컬 계정 생성 포함)
    elif (
        any(pat in cmd_low for pat in _PRIV_PATTERNS)
        or p_base in ("useradd", "adduser")
        or "sudoers" in path_low
        or "privilege" in rule_low
    ):
        event_type = "privilege_change"
        privilege_tier = "admin"
    # 3) R19a / R19b: 리눅스 지속성 파일 변조 또는 웹루트 스크립트 쓰기
    elif norm_path and any(m in path_low for m in _PERSIST_WEBROOT_MARKERS) and (
        is_write or "write" in rule_low or "webshell" in rule_low or "persist" in rule_low or "cron" in rule_low or "authorized_keys" in path_low
    ):
        event_type = "file_write"
    # 4) R18a: 런타임 시크릿 파일 열람
    elif norm_path and (
        any(m in path_low for m in _SECRET_FILE_MARKERS) or path_low.endswith("/.env") or path_low == ".env"
    ):
        event_type = "secret_file_read"
    # 5) R20: 내부 프록시 릴레이 / 비인가 리스너 / 리버스 셸
    elif (
        p_base in _PROXY_TOOLS
        or any(tok in cmd_low for tok in (" -l ", " -r ", " -d ", "/dev/tcp/", "nc -e", "ncat -e", "socat tcp"))
        or "proxy" in rule_low
        or "relay" in rule_low
        or "reverse shell" in rule_low
        or "listener" in rule_low
    ):
        event_type = "peer_egress_relay" if ("relay" in rule_low or "egress" in rule_low or "pivot" in rule_low) else "proxy_listener"
    # 6) R17: 웹앱 런타임 자식 셸/다운로더 실행
    elif p_parent in _WEB_PARENTS and (p_image in _SHELL_OR_DL or p_base in _SHELL_OR_DL):
        event_type = "process_creation"
    elif norm_path and not clean_cmd and not p_image:
        event_type = "file_write" if is_write else "file_event"

    ev: dict[str, Any] = {
        "timestamp": timestamp,
        "event_type": event_type,
        "host": host or "unknown",
        "target_host": host or "unknown",
        "src_ip": src_ip or "local",
        "actor": actor or "unknown",
        "source_format": source_format,
    }
    if p_parent:
        ev["parent_image"] = p_parent
    if p_image:
        ev["image"] = p_image
    if clean_cmd:
        ev["command"] = clean_cmd
    elif p_image:
        ev["command"] = p_image
    if event_type == "kubelet_unauth_exec":
        ev["approved"] = "false"
    if norm_path:
        ev["target_path"] = norm_path
    if cwd:
        ev["cwd"] = normalize_posix_path(cwd)
    if privilege_tier:
        ev["privilege_tier"] = privilege_tier
    if dst_ip:
        ev["dst_ip"] = _clean_str(dst_ip, 64)
    if dst_port:
        ev["dst_port"] = _clean_str(dst_port, 16)
    if extra:
        for k, v in extra.items():
            if v not in (None, ""):
                ev[k] = v
    return normalize_event_for_ingest(ev)


def normalize_falco_record(rec: dict[str, Any], host_override: str | None = None) -> dict[str, Any] | None:
    """Falco™ JSONL 레코드 1건을 ARTEX 정규화 이벤트로 변환한다.

    Falco™ is a trademark of the CNCF; independent non-affiliated parser.
    """
    if not isinstance(rec, dict):
        return None
    fields = rec.get("output_fields")
    if not isinstance(fields, dict):
        fields = {}
    rule = _clean_str(rec.get("rule") or "", 160)
    priority = _clean_str(rec.get("priority") or "", 32)
    ts = _normalize_timestamp(rec.get("time") or fields.get("evt.time") or rec.get("timestamp"))

    container_id = _clean_str(fields.get("container.id") or "", 64)
    k8s_pod = _clean_str(fields.get("k8s.pod.name") or "", 128)
    k8s_ns = _clean_str(fields.get("k8s.ns.name") or "", 64)
    host = _clean_str(
        host_override or rec.get("hostname") or k8s_pod or (container_id[:12] if container_id else "") or "falco-host",
        128,
    )

    proc_name = _clean_str(fields.get("proc.name") or "", 128)
    proc_pname = _clean_str(fields.get("proc.pname") or "", 128)
    proc_exe = _clean_str(fields.get("proc.exepath") or "", 256)
    proc_cmdline = _clean_str(fields.get("proc.cmdline") or "", 512)
    proc_cwd = _clean_str(fields.get("proc.cwd") or "", 256)
    fd_name = _clean_str(fields.get("fd.name") or "", 512)
    fd_rip = _clean_str(fields.get("fd.rip") or "", 64)
    fd_rport = _clean_str(fields.get("fd.rport") or fields.get("fd.lport") or "", 16)
    evt_type = _clean_str(fields.get("evt.type") or "", 32).lower()
    open_flags = _clean_str(fields.get("evt.arg.flags") or "", 64).upper()
    actor = _clean_str(fields.get("user.name") or (f"uid:{fields.get('user.uid')}" if fields.get("user.uid") is not None else ""), 64)

    is_write = (
        evt_type in ("openat", "open", "creat", "write", "rename", "renameat", "renameat2")
        and ("O_WRONLY" in open_flags or "O_RDWR" in open_flags or "O_CREAT" in open_flags or evt_type in ("creat", "write", "rename", "renameat", "renameat2") or not open_flags)
    )
    if "O_RDONLY" in open_flags and "O_CREAT" not in open_flags and "O_WRONLY" not in open_flags:
        is_write = False

    return _classify_host_event(
        timestamp=ts,
        host=host,
        src_ip=fd_rip or "local",
        actor=actor or "unknown",
        source_format="falco",
        parent_name=proc_pname,
        proc_name=proc_name,
        exe_path=proc_exe,
        cmdline=proc_cmdline,
        target_path=fd_name,
        cwd=proc_cwd,
        is_write=is_write,
        rule_hint=rule,
        dst_ip=fd_rip,
        dst_port=fd_rport,
        extra={
            "falco_rule": rule,
            "falco_priority": priority,
            "container_id": container_id,
            "k8s_pod": k8s_pod,
            "k8s_namespace": k8s_ns,
        },
    )


_FALCO_TEXT_RE = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}[T\s])?\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?):\s+"
    r"(?P<prio>Emergency|Alert|Critical|Error|Warning|Notice|Informational|Debug)\s+"
    r"(?P<msg>.*?)\s*\((?P<kv>.*)\)\s*$"
)
_FALCO_KV_SPLIT_RE = re.compile(r"\s+(?=[A-Za-z_][A-Za-z0-9_.-]*=)")


def _parse_falco_text_line(line: str) -> dict[str, Any] | None:
    """Falco 표준 텍스트 출력 1줄을 Falco JSON 레코드 호환 dict로 변환한다."""
    m = _FALCO_TEXT_RE.match(line)
    if not m:
        return None
    raw_ts = m.group("ts").strip()
    if len(raw_ts) >= 8 and raw_ts[2] == ":" and "T" not in raw_ts and "-" not in raw_ts[:10]:
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        ts = f"{today}T{raw_ts.split('.', 1)[0]}Z"
    else:
        ts = raw_ts.replace(" ", "T")
        if "." in ts:
            head, _, tail = ts.partition(".")
            tz = "Z" if ("Z" in tail or "+" not in tail) else tail[tail.find("+"):]
            ts = f"{head}{tz}"
        elif not ts.endswith("Z") and "+" not in ts[10:]:
            ts += "Z"
    kv_raw = m.group("kv").strip()
    kv: dict[str, str] = {}
    if kv_raw:
        for tok in _FALCO_KV_SPLIT_RE.split(kv_raw):
            if "=" in tok:
                k, _, v = tok.partition("=")
                kv[k.strip()] = v.strip()
    key_map = {
        "evt_type": "evt.type",
        "user": "user.name",
        "user_uid": "user.uid",
        "process": "proc.name",
        "proc_exepath": "proc.exepath",
        "parent": "proc.pname",
        "command": "proc.cmdline",
        "container_id": "container.id",
        "container_name": "container.name",
        "k8s_ns": "k8s.ns.name",
        "k8s_pod_name": "k8s.pod.name",
        "fd_name": "fd.name",
    }
    output_fields: dict[str, Any] = {}
    for k, v in kv.items():
        output_fields[key_map.get(k, k)] = v
    return {
        "time": ts,
        "priority": m.group("prio"),
        "rule": m.group("msg").strip(),
        "output_fields": output_fields,
    }


def normalize_falco(text: str, host_override: str | None = None) -> tuple[list[dict[str, Any]], int, int]:
    """Falco JSONL 및 텍스트 출력 전체를 정규화한다. (events, total, skipped) 반환."""
    events: list[dict[str, Any]] = []
    total = 0
    skipped = 0
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        total += 1
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            rec = _parse_falco_text_line(line)
            if rec is None:
                skipped += 1
                continue
        ev = normalize_falco_record(rec, host_override=host_override)
        if ev is None:
            skipped += 1
        else:
            events.append(ev)
    return events, total, skipped


def _decode_audit_hex(val: str) -> str:
    if len(val) >= 4 and len(val) % 2 == 0 and _HEX_RE.match(val):
        try:
            raw = bytes.fromhex(val)
            decoded = raw.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
            if decoded and all(ord(c) >= 0x20 or c in "\t " for c in decoded):
                return decoded
        except ValueError:
            pass
    return val


def _parse_auditd_kv_line(line: str) -> tuple[str | None, str, dict[str, str]] | None:
    """Linux auditd 원시 key=value 라인을 (msg_id, record_type, kv_map)으로 파싱한다."""
    if "type=" not in line:
        return None
    msg_id: str | None = None
    ts_iso = ""
    m_msg = _AUDIT_MSG_RE.search(line)
    if m_msg:
        try:
            ts_iso = _epoch_to_utc_iso(float(m_msg.group(1)))
        except ValueError:
            ts_iso = ""
        msg_id = f"{m_msg.group(1)}:{m_msg.group(2)}"
    kv: dict[str, str] = {}
    if ts_iso:
        kv["_timestamp"] = ts_iso
    for m in _AUDIT_KV_RE.finditer(line):
        k = m.group(1)
        if m.group(3) is not None:
            kv[k] = m.group(3)
        else:
            raw_v = m.group(4) or ""
            if k.startswith("a") and k[1:].isdigit():
                kv[k] = _decode_audit_hex(raw_v)
            elif k in ("proctitle", "cmd"):
                kv[k] = _decode_audit_hex(raw_v)
            else:
                kv[k] = raw_v
    rec_type = kv.get("type", "").upper()
    if not rec_type:
        return None
    return msg_id, rec_type, kv


def _audit_group_to_event(group: dict[str, Any], host_override: str | None = None) -> dict[str, Any]:
    ts = _normalize_timestamp(group.get("timestamp"))
    host = _clean_str(host_override or group.get("host") or "auditd-host", 128)
    exe = _clean_str(group.get("exe") or "", 256)
    comm = _clean_str(group.get("comm") or "", 128)
    parent_comm = _clean_str(group.get("parent_comm") or group.get("pcomm") or "", 128)
    cwd = _clean_str(group.get("cwd") or "", 256)
    path = _clean_str(group.get("path") or "", 512)
    uid = _clean_str(group.get("uid") or "", 32)
    auid = _clean_str(group.get("auid") or "", 32)
    syscall = _clean_str(group.get("syscall") or "", 32).lower()
    cmdline = _clean_str(group.get("cmdline") or "", 512)
    if not cmdline and group.get("args"):
        cmdline = _clean_str(" ".join(group["args"]), 512)
    src_ip = _clean_str(group.get("src_ip") or "local", 64)
    actor = f"auid:{auid}/uid:{uid}" if (auid or uid) else "unknown"
    is_write = bool(group.get("is_write")) or syscall in ("openat", "open", "creat", "rename", "renameat", "257", "2", "85", "82")
    if group.get("nametype") in ("CREATE", "NORMAL", "DELETE") and path:
        is_write = is_write or group.get("nametype") in ("CREATE", "DELETE")
    return _classify_host_event(
        timestamp=ts,
        host=host,
        src_ip=src_ip,
        actor=actor,
        source_format="auditd",
        parent_name=parent_comm,
        proc_name=comm,
        exe_path=exe,
        cmdline=cmdline,
        target_path=path,
        cwd=cwd,
        is_write=is_write,
        rule_hint=group.get("key") or "",
        extra={
            "audit_type": group.get("audit_type") or "",
            "uid": uid,
            "auid": auid,
            "syscall": syscall,
        },
    )


class AuditdStreamParser:
    """Linux auditd JSONL 및 key-value 라인 스트리밍 파서 (독립 클린룸 구현)."""

    def __init__(self, host_override: str | None = None, max_pending: int = 2048) -> None:
        self.host_override = host_override
        self.max_pending = max(16, max_pending)
        self._pending: dict[str, dict[str, Any]] = {}
        self._order: list[str] = []

    def _evict_oldest(self) -> list[dict[str, Any]]:
        emitted: list[dict[str, Any]] = []
        while len(self._order) > self.max_pending:
            oldest = self._order.pop(0)
            grp = self._pending.pop(oldest, None)
            if grp:
                emitted.append(_audit_group_to_event(grp, self.host_override))
        return emitted

    def feed_line(self, raw_line: str) -> tuple[list[dict[str, Any]], bool]:
        """라인 1건을 처리해 (완성 이벤트 목록, 파싱 성공 여부)를 반환한다."""
        line = raw_line.strip()
        if not line:
            return [], True

        # JSONL auditd 레코드 처리
        if line.startswith("{"):
            try:
                rec = json.loads(line)
            except (json.JSONDecodeError, RecursionError, ValueError, TypeError):
                return [], False
            if not isinstance(rec, dict):
                return [], False
            rec_type = str(rec.get("type") or rec.get("record_type") or "").upper()
            if rec_type not in ("EXECVE", "SYSCALL", "CWD", "PATH", "PROCTITLE", "SOCKADDR", "USER_CMD"):
                if not any(k in rec for k in ("exe", "comm", "auid", "syscall")):
                    return [], False
            args: list[str] = []
            for idx in range(64):
                ak = f"a{idx}"
                if ak in rec and rec[ak] is not None:
                    args.append(_decode_audit_hex(str(rec[ak])))
                else:
                    break
            grp = {
                "audit_type": rec_type or "SYSCALL",
                "timestamp": rec.get("timestamp") or rec.get("time"),
                "host": rec.get("host") or rec.get("node"),
                "exe": rec.get("exe") or "",
                "comm": rec.get("comm") or "",
                "parent_comm": rec.get("parent_comm") or rec.get("pcomm") or "",
                "cwd": rec.get("cwd") or "",
                "path": rec.get("path") or rec.get("name") or rec.get("target_path") or "",
                "uid": str(rec.get("uid")) if rec.get("uid") is not None else "",
                "auid": str(rec.get("auid")) if rec.get("auid") is not None else "",
                "syscall": str(rec.get("syscall") or ""),
                "cmdline": rec.get("cmdline") or rec.get("command") or "",
                "args": args,
                "src_ip": rec.get("src_ip") or "local",
                "key": str(rec.get("key") or ""),
                "is_write": bool(rec.get("is_write", False)),
                "nametype": str(rec.get("nametype") or ""),
            }
            return [_audit_group_to_event(grp, self.host_override)], True

        # 원시 key=value auditd 라인 처리
        parsed = _parse_auditd_kv_line(line)
        if parsed is None:
            return [], False
        msg_id, rec_type, kv = parsed
        emitted: list[dict[str, Any]] = []

        if msg_id is None:
            args = [kv[f"a{i}"] for i in range(64) if f"a{i}" in kv]
            grp = {
                "audit_type": rec_type,
                "timestamp": kv.get("_timestamp"),
                "host": kv.get("node"),
                "exe": kv.get("exe", ""),
                "comm": kv.get("comm", ""),
                "parent_comm": kv.get("parent_comm", ""),
                "cwd": kv.get("cwd", ""),
                "path": kv.get("name") or kv.get("path") or "",
                "uid": kv.get("uid", ""),
                "auid": kv.get("auid", ""),
                "syscall": kv.get("syscall", ""),
                "cmdline": kv.get("proctitle", ""),
                "args": args,
                "key": kv.get("key", ""),
                "nametype": kv.get("nametype", ""),
            }
            return [_audit_group_to_event(grp, self.host_override)], True

        # 새 msg_id 가 들어오면 이전 완료된 그룹을 방출(단일 스레드 순차 스트림 기준)
        if msg_id not in self._pending and self._order:
            prev_id = self._order.pop(0)
            prev_grp = self._pending.pop(prev_id, None)
            if prev_grp:
                emitted.append(_audit_group_to_event(prev_grp, self.host_override))

        grp = self._pending.get(msg_id)
        if grp is None:
            grp = {"audit_type": rec_type, "timestamp": kv.get("_timestamp"), "args": []}
            self._pending[msg_id] = grp
            self._order.append(msg_id)

        if kv.get("_timestamp") and not grp.get("timestamp"):
            grp["timestamp"] = kv["_timestamp"]
        if kv.get("node"):
            grp["host"] = kv["node"]
        if rec_type == "SYSCALL":
            grp["audit_type"] = "SYSCALL"
            for f in ("exe", "comm", "uid", "auid", "syscall", "key", "parent_comm"):
                if kv.get(f):
                    grp[f] = kv[f]
        elif rec_type == "EXECVE":
            if not grp.get("audit_type"):
                grp["audit_type"] = "EXECVE"
            args = [kv[f"a{i}"] for i in range(64) if f"a{i}" in kv]
            if args:
                grp["args"] = args
        elif rec_type == "CWD":
            if kv.get("cwd"):
                grp["cwd"] = kv["cwd"]
        elif rec_type == "PATH":
            if kv.get("name"):
                grp["path"] = kv["name"]
            if kv.get("nametype"):
                grp["nametype"] = kv["nametype"]
        elif rec_type == "PROCTITLE":
            if kv.get("proctitle") and not grp.get("cmdline"):
                grp["cmdline"] = kv["proctitle"]

        emitted.extend(self._evict_oldest())
        return emitted, True

    def flush(self) -> list[dict[str, Any]]:
        emitted: list[dict[str, Any]] = []
        while self._order:
            mid = self._order.pop(0)
            grp = self._pending.pop(mid, None)
            if grp:
                emitted.append(_audit_group_to_event(grp, self.host_override))
        return emitted


def normalize_auditd(text: str, host_override: str | None = None) -> tuple[list[dict[str, Any]], int, int]:
    """auditd JSONL 또는 key-value 텍스트 전체를 정규화한다. (events, total, skipped) 반환."""
    parser = AuditdStreamParser(host_override=host_override)
    events: list[dict[str, Any]] = []
    total = 0
    skipped = 0
    for raw_line in text.splitlines():
        if not raw_line.strip():
            continue
        total += 1
        out, ok = parser.feed_line(raw_line)
        if not ok:
            skipped += 1
        events.extend(out)
    events.extend(parser.flush())
    return events, total, skipped


def _is_ignored_path(ev: dict[str, Any], ignore_paths: tuple[str, ...]) -> bool:
    if not ignore_paths:
        return False
    for key in ("path", "uri", "target_path"):
        val = ev.get(key)
        if not val:
            continue
        norm = normalize_posix_path(str(val).split("?", 1)[0])
        for ig in ignore_paths:
            if norm == ig or norm.startswith(ig.rstrip("/") + "/"):
                return True
    return False


def normalize_railway_record(rec: dict[str, Any], host_override: str | None = None) -> dict[str, Any] | None:
    """Railway JSONL 1건(HTTP 액세스 또는 앱 런타임 로그)을 스트리밍 정규화한다.

    stderr로 출력된 정상 INFO/DEBUG 로그가 level='error'로 오분류되는 현상을 본문 레벨로 보정한다.
    """
    if not isinstance(rec, dict):
        return None
    # 1) Railway HTTP 액세스 레코드
    if "http_status" in rec or ("method" in rec and "path" in rec):
        ts = _normalize_timestamp(rec.get("timestamp"))
        host = _clean_str(host_override or rec.get("host") or "railway-edge", 128)
        method = _clean_str(rec.get("method") or "GET", 16).upper()
        raw_path = str(rec.get("path") or "/")
        clean_path = normalize_posix_path(_clean_str(raw_path.split("?", 1)[0], 512)) or "/"
        status_code = str(rec.get("http_status") or rec.get("status_code") or "200")
        ua = _clean_str(rec.get("client_ua") or rec.get("user_agent") or "", 256)
        src_ip = _clean_str(rec.get("src_ip") or "unknown", 64)
        ev: dict[str, Any] = {
            "timestamp": ts,
            "event_type": "web_access",
            "host": host,
            "target_host": host,
            "src_ip": src_ip,
            "method": method,
            "path": clean_path,
            "uri": clean_path,
            "status_code": status_code,
            "user_agent": ua,
            "source_format": "railway-http",
        }
        if rec.get("tx_bytes") is not None:
            ev["tx_bytes"] = rec["tx_bytes"]
        if rec.get("rx_bytes") is not None:
            ev["rx_bytes"] = rec["rx_bytes"]
        return normalize_event_for_ingest(ev)

    # 2) Railway 앱 런타임 로그(stdout/stderr)
    if "message" in rec:
        ts = _normalize_timestamp(rec.get("timestamp"))
        service = _clean_str(host_override or rec.get("service") or "railway-service", 128)
        stream_level = _clean_str(rec.get("level") or rec.get("severity") or "info", 32).lower()
        raw_msg = str(rec.get("message") or "")
        effective_level = stream_level
        m_lvl = _EMBEDDED_LEVEL_RE.search(raw_msg)
        if m_lvl:
            found = (m_lvl.group(1) or m_lvl.group(2) or "").lower()
            if found == "warn":
                found = "warning"
            elif found == "fatal":
                found = "critical"
            if found:
                effective_level = found
        ev = {
            "timestamp": ts,
            "event_type": "app_log",
            "host": service,
            "target_host": service,
            "src_ip": "local",
            "level": effective_level,
            "stream_level": stream_level,
            "message": _clean_str(raw_msg, 512),
            "source_format": "railway-logs",
        }
        return normalize_event_for_ingest(ev)

    return None



_AGENT_MCP_EVENT_KINDS = frozenset({
    "tool_call",
    "tool_result",
    "mcp_connect",
    "mcp_tool_list_change",
    "memory_write",
    "approval_request",
    "approval_decision",
    "agent_message",
})
_AGENT_MCP_CAPABILITIES = frozenset({
    "READ_ONLY",
    "MUTATION",
    "DESTRUCTIVE",
    "NETWORK",
    "CREDENTIAL_ACCESS",
})
_AGENT_MCP_APPROVAL_STATES = frozenset({"none", "requested", "approved", "denied"})
_AGENT_MCP_INPUT_ORIGINS = frozenset({"user", "external_content", "tool_output", "agent"})


def normalize_agent_mcp_record(
    rec: dict[str, Any],
    *,
    host_override: str | None = None,
) -> dict[str, Any] | None:
    """AI 에이전트·MCP JSONL 단일 레코드를 정규화 스키마로 변환한다(오프라인·합성/운영 로그 공용)."""
    if not isinstance(rec, dict):
        return None
    raw_kind = str(rec.get("event_kind") or "").strip().lower()
    raw_et = str(rec.get("event_type") or "").strip().lower()
    if raw_kind in _AGENT_MCP_EVENT_KINDS:
        event_type = f"agent_{raw_kind}"
        event_kind = raw_kind
    elif raw_et.startswith("agent_") and raw_et[6:] in _AGENT_MCP_EVENT_KINDS:
        event_type = raw_et
        event_kind = raw_et[6:]
    else:
        return None

    agent_id = str(rec.get("agent_id") or rec.get("actor") or "unknown-agent").strip()[:128] or "unknown-agent"
    session_id = str(rec.get("session_id") or "default-session").strip()[:128] or "default-session"
    tool_name = str(rec.get("tool_name") or "").strip()[:128]
    mcp_server = str(rec.get("mcp_server") or "").strip()[:256]
    cap_raw = str(rec.get("capability") or "READ_ONLY").strip().upper()
    capability = cap_raw if cap_raw in _AGENT_MCP_CAPABILITIES else "READ_ONLY"
    app_raw = str(rec.get("approval_state") or "none").strip().lower()
    approval_state = app_raw if app_raw in _AGENT_MCP_APPROVAL_STATES else "none"
    orig_raw = str(rec.get("input_origin") or "user").strip().lower()
    input_origin = orig_raw if orig_raw in _AGENT_MCP_INPUT_ORIGINS else "user"
    outcome = str(rec.get("outcome") or "success").strip().lower()[:64] or "success"
    host = host_override or str(rec.get("host") or "agent-runtime").strip()[:256] or "agent-runtime"
    src_ip = str(rec.get("src_ip") or f"agent:{agent_id}").strip()[:128] or f"agent:{agent_id}"
    timestamp = str(rec.get("timestamp") or rec.get("time") or "").strip()[:64]
    target = mcp_server or tool_name or "unknown"

    ev: dict[str, Any] = {
        "event_type": event_type,
        "event_kind": event_kind,
        "timestamp": timestamp,
        "agent_id": agent_id,
        "session_id": session_id,
        "actor": agent_id,
        "target": target,
        "tool_name": tool_name,
        "mcp_server": mcp_server,
        "capability": capability,
        "approval_state": approval_state,
        "input_origin": input_origin,
        "outcome": outcome,
        "host": host,
        "src_ip": src_ip,
        "approved": "true" if approval_state == "approved" else "false",
        "source_format": "agent-mcp",
    }
    return normalize_event_for_ingest(ev)


def normalize_agent_mcp(
    text: str,
    *,
    host_override: str | None = None,
) -> tuple[list[dict[str, Any]], int, int]:
    """AI 에이전트·MCP JSONL 텍스트를 배치 정규화한다."""
    events: list[dict[str, Any]] = []
    total = 0
    skipped = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        total += 1
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            skipped += 1
            continue
        recs = obj if isinstance(obj, list) else [obj]
        for rec in recs:
            ev = normalize_agent_mcp_record(rec, host_override=host_override) if isinstance(rec, dict) else None
            if ev is None:
                skipped += 1
            else:
                events.append(ev)
    return events, total, skipped


class StreamNormalizer:
    """실시간 watch/serve용 프리셋별 라인 단위 정규화기 (railway | falco | auditd | jsonl)."""

    def __init__(
        self,
        preset: str = "jsonl",
        *,
        ignore_paths: list[str] | tuple[str, ...] | None = None,
        host_override: str | None = None,
    ) -> None:
        raw_preset = preset.lower().strip()
        self.preset = "agent-mcp" if raw_preset == "agent_mcp" else raw_preset
        if self.preset not in ("jsonl", "railway", "falco", "auditd", "agent-mcp"):
            raise ValueError(f"지원하지 않는 프리셋: {preset!r} (jsonl|railway|falco|auditd|agent-mcp)")
        self.host_override = host_override
        merged_ignores: list[str] = []
        if self.preset == "railway":
            merged_ignores.extend(DEFAULT_RAILWAY_IGNORE_PATHS)
        if ignore_paths:
            for p in ignore_paths:
                norm = normalize_posix_path(p)
                if norm and norm not in merged_ignores:
                    merged_ignores.append(norm)
        self.ignore_paths: tuple[str, ...] = tuple(merged_ignores)
        self._auditd = AuditdStreamParser(host_override=host_override)
        self.ignored_count = 0
        self.parse_errors = 0
        self.stderr_reclassified = 0
        self.oversized_lines = 0
        self.unrecognized_falco = 0
        self.unrecognized_auditd = 0
        self.unrecognized_railway = 0
        self.unrecognized_other = 0
        self.max_line_bytes = 65_536

    def schema_warnings(self) -> list[str]:
        out: list[str] = []
        if self.unrecognized_falco > 0:
            out.append(
                f"미정규화 Falco 원본 이벤트 {self.unrecognized_falco}건 감지: --preset falco 사용을 권장합니다."
            )
        if self.unrecognized_auditd > 0:
            out.append(
                f"미정규화 Linux auditd 원본 라인 {self.unrecognized_auditd}건 감지: --preset auditd 사용을 권장합니다."
            )
        if self.unrecognized_railway > 0:
            out.append(
                f"미정규화 Railway 원본 이벤트 {self.unrecognized_railway}건 감지: --preset railway 사용을 권장합니다."
            )
        non_auditd_err = max(0, self.parse_errors - self.unrecognized_auditd)
        if self.unrecognized_other > 0 or non_auditd_err > 0 or self.oversized_lines > 0:
            out.append(
                f"비정규/손상 스키마 입력 감지(미분류 event_type 누락 {self.unrecognized_other}건, "
                f"파싱 오류 {non_auditd_err}건, 크기 초과 {self.oversized_lines}건): 안전 건너뜀."
            )
        return out

    def feed_line(self, raw_line: str) -> list[dict[str, Any]]:
        if not isinstance(raw_line, str):
            self.parse_errors += 1
            return []
        line = raw_line.strip()
        if not line:
            return []
        if len(line.encode("utf-8", errors="replace")) > self.max_line_bytes:
            self.oversized_lines += 1
            return []
        if self.preset == "auditd":
            try:
                out, ok = self._auditd.feed_line(line)
            except (RecursionError, ValueError, TypeError):
                self.parse_errors += 1
                return []
            if not ok:
                self.parse_errors += 1
            return self._filter(out)

        try:
            parsed = json.loads(line)
        except (json.JSONDecodeError, RecursionError, ValueError, TypeError):
            if "type=" in line and "msg=audit(" in line:
                self.unrecognized_auditd += 1
            self.parse_errors += 1
            return []

        records = parsed if isinstance(parsed, list) else [parsed]
        results: list[dict[str, Any]] = []
        for rec in records:
            if not isinstance(rec, dict):
                self.parse_errors += 1
                continue
            try:
                if self.preset == "falco":
                    ev = normalize_falco_record(rec, host_override=self.host_override)
                elif self.preset == "railway":
                    ev = normalize_railway_record(rec, host_override=self.host_override)
                    if ev and ev.get("stream_level") == "error" and ev.get("level") in ("info", "debug"):
                        self.stderr_reclassified += 1
                elif self.preset == "agent-mcp":
                    ev = normalize_agent_mcp_record(rec, host_override=self.host_override)
                else:
                    if "event_type" not in rec:
                        if "output_fields" in rec and ("rule" in rec or "priority" in rec):
                            self.unrecognized_falco += 1
                        elif (
                            "httpStatus" in rec
                            or "http_status" in rec
                            or (("requestId" in rec or "request_id" in rec) and "path" in rec)
                            or (("deploymentId" in rec or "deployment_id" in rec) and "message" in rec)
                        ):
                            self.unrecognized_railway += 1
                        else:
                            self.unrecognized_other += 1
                    ev = normalize_event_for_ingest(rec)
                    if self.host_override and not ev.get("host"):
                        ev["host"] = self.host_override
            except (RecursionError, ValueError, TypeError, AttributeError):
                self.parse_errors += 1
                continue
            if ev is None:
                self.parse_errors += 1
                continue
            results.append(ev)
        return self._filter(results)

    def flush(self) -> list[dict[str, Any]]:
        if self.preset == "auditd":
            return self._filter(self._auditd.flush())
        return []

    def _filter(self, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        kept: list[dict[str, Any]] = []
        for ev in events:
            if _is_ignored_path(ev, self.ignore_paths):
                self.ignored_count += 1
                continue
            kept.append(ev)
        return kept
