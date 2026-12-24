"""원본 로그 정규화 어댑터 (Python 3.11+ 표준 라이브러리 전용, 외부 의존성 0개).

지원 입력 형식 → ARTEX-Shield 정규화 JSONL(`detector.py`·Rust `artex-log-matcher`가 그대로 읽는 스키마):
  - cloudtrail : AWS CloudTrail JSON (`{"Records": [...]}` · 배열 · JSONL) + Azure Activity Log / GCP Audit Log 레코드
  - k8s-audit  : Kubernetes Audit JSON (`EventList` · `Event` · JSONL) + 프라이빗 레지스트리 감사 레코드(JSONL)
  - web-access : Nginx/Apache Combined Log Format (Common Log Format 포함)
  - railway-http : Railway 엣지 HTTP 액세스 로그 JSONL (railway_http 별칭 지원)
  - railway-logs : Railway 앱 런타임 로그 JSONL (railway_logs 별칭 지원, Gunicorn/Flask stderr level 보정)

출력 공통 필드: `event_type`, `approved`, `timestamp`, `actor`, `target`, `source_format`, `src_ip`, `host`.

보안·프라이버시 기본값:
  - 경로·쿼리스트링·명령 파라미터의 민감 값(`token`, `password`, `api_key`, `secret`, `auth` 등)은 `[REDACTED]`로 마스킹한다.
  - `approved`는 기본 `"false"`이며, 사용자가 CLI/API로 직접 넘긴 승인 Allowlist(actor·src_ip)에 일치할 때만 `"true"`.
    원본 로그 안에 들어 있는 `approved` 필드는 신뢰하지 않는다.
  - 집계 판정(팬아웃·대량 pull·응답 급증·URI 열거)에 쓰는 기준값은 "예시 출발값([가정])"이며 CLI 옵션으로 바꿀 수 있다.
    조직별 실제 임계치는 각 조직의 비공개 설정에서 관리한다.
  - 네트워크 통신을 하지 않고 로컬 파일만 읽는다.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import unquote_plus

FORMATS = ("cloudtrail", "k8s-audit", "web-access", "railway-http", "railway-logs", "falco", "auditd")
FORMAT_ALIASES = {"railway_http": "railway-http", "railway_logs": "railway-logs"}
REDACTED = "[REDACTED]"

SENSITIVE_PARAM_RE = re.compile(
    r"(?i)(^|[?&;\s])([^=&;\s]*(?:token|password|passwd|pwd|secret|auth|session|cookie|key|sig|credential)[^=&;\s]*)=([^&;\s]*)"
)
SENSITIVE_KEY_RE = re.compile(r"(?i)(token|password|passwd|pwd|secret|auth|session|cookie|key|sig|credential)")
CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def mask_sensitive_params(text: str) -> str:
    """쿼리스트링·폼 형태 문자열에서 민감 파라미터 값을 [REDACTED]로 치환한다."""
    return SENSITIVE_PARAM_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}={REDACTED}", text)


def mask_sensitive_object(obj: Any) -> Any:
    """중첩 dict/list에서 민감 키의 값과 문자열 안의 민감 파라미터를 마스킹한다."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if SENSITIVE_KEY_RE.search(str(k)) and not isinstance(v, (dict, list)):
                out[k] = REDACTED
            else:
                out[k] = mask_sensitive_object(v)
        return out
    if isinstance(obj, list):
        return [mask_sensitive_object(v) for v in obj]
    if isinstance(obj, str):
        return mask_sensitive_params(obj)
    return obj


def _clean(text: Any, max_len: int = 512) -> str:
    s = "" if text is None else str(text)
    return CONTROL_CHARS_RE.sub(" ", s).replace("\r", " ").replace("\n", " ")[:max_len]


def normalize_ip(value: Any) -> str:
    """'1.2.3.4:5678', '[::1]:80' 같은 표기에서 IP만 추출한다(파싱 실패 시 원문 정리본)."""
    s = _clean(value, 128).strip()
    if not s:
        return ""
    candidates = [s]
    if s.startswith("[") and "]" in s:
        candidates.append(s[1 : s.index("]")])
    if s.count(":") == 1:
        candidates.append(s.split(":", 1)[0])
    for c in candidates:
        try:
            return str(ipaddress.ip_address(c))
        except ValueError:
            continue
    return s


# ---------------------------------------------------------------------------
# 옵션
# ---------------------------------------------------------------------------


@dataclass
class NormalizeOptions:
    """정규화 옵션. 집계 기준값은 공개 예시 출발값([가정])이다."""

    approved_actors: set[str] = field(default_factory=set)
    approved_src_ips: set[str] = field(default_factory=set)
    host: str | None = None
    fanout_min_targets: int = 3          # [가정] 동일 주체 원격 명령 대상 VM 수
    registry_bulk_pull_min: int = 20     # [가정] 동일 주체·출발지 레지스트리 pull 수
    sqli_spike_ratio: float = 10.0       # [가정] 기준 응답 크기 대비 배수
    sqli_spike_min_bytes: int = 50_000   # [가정] 급증으로 볼 최소 응답 크기
    uri_enum_min_unique: int = 30        # [가정] 동일 출발지 고유 URI 수
    uri_enum_window_seconds: int = 600   # [가정] URI 열거 관찰 창(초)
    keep_unmatched: bool = True          # 룰 비대상 이벤트도 일반 event_type으로 보존


@dataclass
class NormalizeResult:
    events: list[dict[str, Any]]
    source_format: str
    input_records: int
    skipped_records: int
    warnings: list[str] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for ev in self.events:
            counts[ev["event_type"]] = counts.get(ev["event_type"], 0) + 1
        skipped_rate = round((self.skipped_records / self.input_records) * 100.0, 2) if self.input_records > 0 else 0.0
        warnings = list(self.warnings[:20])
        if self.skipped_records > 0:
            warnings.append(
                f"{self.source_format}: 비표준·파싱 불가 레코드 {self.skipped_records}건({skipped_rate}%) 제외됨"
            )
        return {
            "source_format": self.source_format,
            "input_records": self.input_records,
            "skipped_records": self.skipped_records,
            "skipped_rate_pct": skipped_rate,
            "normalized_events": len(self.events),
            "approved_true": sum(1 for e in self.events if e.get("approved") == "true"),
            "event_type_counts": dict(sorted(counts.items())),
            "warnings": warnings,
            "parse_warnings": warnings,
        }


def _approved(opts: NormalizeOptions, actor: str, src_ip: str) -> str:
    if actor and actor in opts.approved_actors:
        return "true"
    if src_ip and src_ip in opts.approved_src_ips:
        return "true"
    return "false"


def _base_event(
    opts: NormalizeOptions,
    *,
    event_type: str,
    timestamp: str,
    actor: str,
    target: str,
    src_ip: str,
    host: str,
    source_format: str,
) -> dict[str, Any]:
    return {
        "timestamp": timestamp,
        "event_type": event_type,
        "approved": _approved(opts, actor, src_ip),
        "actor": _clean(actor, 256),
        "target": _clean(target, 256),
        "src_ip": src_ip,
        "host": _clean(opts.host or host or "unknown", 256),
        "source_format": source_format,
    }


# ---------------------------------------------------------------------------
# 입력 읽기
# ---------------------------------------------------------------------------


def _load_json_records(text: str, list_keys: tuple[str, ...]) -> tuple[list[Any], int]:
    """JSON 문서(객체/배열) 또는 JSONL을 레코드 목록으로 읽는다."""
    stripped = text.strip()
    if not stripped:
        return [], 0
    try:
        doc = json.loads(stripped)
    except json.JSONDecodeError:
        records: list[Any] = []
        skipped = 0
        for line in stripped.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                skipped += 1
                continue
            records.extend(_unwrap(item, list_keys))
        return records, skipped
    return _unwrap(doc, list_keys), 0


def _unwrap(doc: Any, list_keys: tuple[str, ...]) -> list[Any]:
    if isinstance(doc, list):
        return list(doc)
    if isinstance(doc, dict):
        for k in list_keys:
            if isinstance(doc.get(k), list):
                return list(doc[k])
        return [doc]
    return []


def detect_format(path: str | Path) -> str:
    """파일 내용으로 입력 형식을 추정한다."""
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    head = text.lstrip()[:4000]
    if head.startswith("{") or head.startswith("["):
        if '"Records"' in text or '"eventSource"' in text or '"protoPayload"' in text or '"operationName"' in text:
            return "cloudtrail"
        if "audit.k8s.io" in text or '"requestURI"' in text or '"objectRef"' in text or '"registry"' in text:
            return "k8s-audit"
        try:
            first = json.loads(text.strip().splitlines()[0])
            if isinstance(first, list) and first and isinstance(first[0], dict):
                first = first[0]
            if isinstance(first, dict):
                keys = set(first)
                if ({"action", "operation"} & keys) and ({"repository", "repo", "resource"} & keys):
                    return "k8s-audit"
                if ({"http_status", "client_ua", "total_duration_ms"} & keys) and ({"path", "method"} & keys):
                    return "railway-http"
                if {"service", "level", "message"}.issubset(keys):
                    return "railway-logs"
        except (json.JSONDecodeError, IndexError):
            pass
        return "cloudtrail"
    if COMBINED_LOG_RE.match(head.splitlines()[0] if head else ""):
        return "web-access"
    raise ValueError("입력 형식을 자동 판별하지 못했습니다. --format 으로 cloudtrail|k8s-audit|web-access|railway-http|railway-logs 를 지정하십시오.")


# ---------------------------------------------------------------------------
# 1) 클라우드 감사 로그 (AWS CloudTrail · Azure Activity · GCP Audit)
# ---------------------------------------------------------------------------

REMOTE_COMMAND_ACTIONS = {
    # AWS Systems Manager
    "SendCommand",
    "StartAutomationExecution",
    # Azure Run Command / VM extensions
    "runCommand",
    "Microsoft.Compute/virtualMachines/runCommand/action",
    "Microsoft.Compute/virtualMachines/runCommands/write",
    # GCP OS Config / VM Manager
    "ExecutePatchJob",
    "google.cloud.osconfig.v1.OsConfigService.ExecutePatchJob",
}
IDENTITY_CREATE_ACTIONS = {"CreateUser", "CreateAccessKey", "CreateLoginProfile", "CreateOpenIDConnectProvider"}


def _short_action(name: str) -> str:
    """'Microsoft.Compute/virtualMachines/runCommand/action' → 'runCommand', GCP 전체 메서드명 → 마지막 조각."""
    n = name
    if "/" in n:
        parts = [p for p in n.split("/") if p and p != "action"]
        n = parts[-1] if parts else n
    if "." in n and not n.endswith(".amazonaws.com"):
        n = n.split(".")[-1]
    return n


def _is_remote_command(raw_action: str) -> bool:
    if raw_action in REMOTE_COMMAND_ACTIONS:
        return True
    short = _short_action(raw_action)
    return short in {"SendCommand", "StartAutomationExecution", "runCommand", "ExecutePatchJob"} or (
        "virtualMachines/runCommand" in raw_action or "virtualMachineScaleSets/runCommand" in raw_action
    )


def _cloud_targets(rec: dict[str, Any]) -> list[str]:
    params = rec.get("requestParameters")
    targets: list[str] = []
    if isinstance(params, dict):
        for key in ("instanceIds", "instances", "InstanceIds"):
            v = params.get(key)
            if isinstance(v, list):
                targets.extend(str(x) for x in v)
        tgt = params.get("targets")
        if isinstance(tgt, list):
            for t in tgt:
                if isinstance(t, dict) and isinstance(t.get("values"), list):
                    targets.extend(str(x) for x in t["values"])
                elif isinstance(t, str):
                    targets.append(t)
    for key in ("resourceId", "resourceName"):
        if not targets and isinstance(rec.get(key), str):
            targets.append(rec[key])
    proto = rec.get("protoPayload")
    if not targets and isinstance(proto, dict) and isinstance(proto.get("resourceName"), str):
        targets.append(proto["resourceName"])
    return targets


def _cloud_fields(rec: dict[str, Any]) -> dict[str, str]:
    """공급자별 레코드에서 공통 필드를 뽑는다."""
    proto = rec.get("protoPayload") if isinstance(rec.get("protoPayload"), dict) else None
    if proto is not None:  # GCP Audit Log
        auth = proto.get("authenticationInfo") if isinstance(proto.get("authenticationInfo"), dict) else {}
        meta = proto.get("requestMetadata") if isinstance(proto.get("requestMetadata"), dict) else {}
        return {
            "provider": "gcp",
            "action": str(proto.get("methodName", "")),
            "service": str(proto.get("serviceName", "")),
            "timestamp": str(rec.get("timestamp", rec.get("receiveTimestamp", ""))),
            "actor": str(auth.get("principalEmail", "")),
            "src_ip": normalize_ip(meta.get("callerIp", "")),
            "host": str(rec.get("resource", {}).get("type", "gcp-audit")) if isinstance(rec.get("resource"), dict) else "gcp-audit",
        }
    if "operationName" in rec and "eventSource" not in rec:  # Azure Activity Log
        op = rec.get("operationName")
        if isinstance(op, dict):
            op = op.get("value", "")
        ident = rec.get("identity") if isinstance(rec.get("identity"), dict) else {}
        claims = ident.get("claims") if isinstance(ident.get("claims"), dict) else {}
        actor = claims.get("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name") or ident.get("principalId") or rec.get("caller", "")
        return {
            "provider": "azure",
            "action": str(op or ""),
            "service": "azure",
            "timestamp": str(rec.get("eventTimestamp", rec.get("time", ""))),
            "actor": str(actor or ""),
            "src_ip": normalize_ip(rec.get("callerIpAddress", rec.get("caller", ""))),
            "host": "azure-activity",
        }
    ui = rec.get("userIdentity") if isinstance(rec.get("userIdentity"), dict) else {}
    actor = ui.get("arn") or ui.get("userName") or ui.get("principalId") or ""
    src = str(rec.get("sourceIPAddress", ""))
    return {
        "provider": "aws",
        "action": str(rec.get("eventName", "")),
        "service": str(rec.get("eventSource", "")),
        "timestamp": str(rec.get("eventTime", "")),
        "actor": str(actor),
        # AWS 서비스 주체 호출은 sourceIPAddress에 서비스 도메인이 들어오므로 그대로 보존
        "src_ip": normalize_ip(src) if src and not src.endswith(".amazonaws.com") else src,
        "host": "cloudtrail",
    }


def normalize_cloudtrail(text: str, opts: NormalizeOptions | None = None) -> NormalizeResult:
    opts = opts or NormalizeOptions()
    records, skipped = _load_json_records(text, ("Records", "records", "value", "entries"))
    events: list[dict[str, Any]] = []
    remote_by_actor: dict[str, list[dict[str, Any]]] = {}
    remote_targets: dict[str, set[str]] = {}
    for rec in records:
        if not isinstance(rec, dict):
            skipped += 1
            continue
        f = _cloud_fields(rec)
        action = f["action"]
        short = _short_action(action)
        targets = _cloud_targets(rec)
        if _is_remote_command(action):
            etype = "cloud_remote_command_fanout" if len(set(targets)) >= opts.fanout_min_targets else "cloud_remote_command"
        elif short in IDENTITY_CREATE_ACTIONS or short.startswith(("List", "Describe", "Get")):
            etype = "cloud_api"
        else:
            if not opts.keep_unmatched:
                continue
            etype = "cloud_api_other"
        ev = _base_event(
            opts,
            event_type=etype,
            timestamp=f["timestamp"],
            actor=f["actor"],
            target=",".join(targets),
            src_ip=f["src_ip"],
            host=f["host"],
            source_format="cloudtrail",
        )
        ev["action_name"] = short
        ev["action"] = short  # R09는 `action_prefix` 조건으로 `action` 필드를 본다
        ev["cloud_provider"] = f["provider"]
        ev["event_source"] = f["service"]
        if etype.startswith("cloud_remote_command"):
            ev["target_vm_count"] = len(set(targets))
            params = rec.get("requestParameters")
            if isinstance(params, dict):
                masked = json.dumps(mask_sensitive_object(params), ensure_ascii=False, sort_keys=True)
                ev["request_parameters_masked"] = _clean(masked, 1024)
            key = ev["actor"] or ev["src_ip"]
            remote_by_actor.setdefault(key, []).append(ev)
            remote_targets.setdefault(key, set()).update(targets)
        if rec.get("errorCode"):
            ev["error_code"] = _clean(rec.get("errorCode"), 64)
        events.append(ev)

    # 여러 번의 단일 VM 호출로 다수 VM에 원격 명령을 보낸 주체 → 팬아웃 요약 이벤트 1건 추가
    for key, evs in remote_by_actor.items():
        distinct = remote_targets.get(key, set())
        if len(distinct) >= opts.fanout_min_targets and not any(e["event_type"] == "cloud_remote_command_fanout" for e in evs):
            base = dict(evs[-1])
            base["event_type"] = "cloud_remote_command_fanout"
            base["target"] = _clean(",".join(sorted(distinct)), 256)
            base["target_vm_count"] = len(distinct)
            base["aggregated_from_events"] = len(evs)
            base.pop("request_parameters_masked", None)
            events.append(base)
    return NormalizeResult(events, "cloudtrail", len(records) + skipped, skipped)


# ---------------------------------------------------------------------------
# 2) Kubernetes Audit + 프라이빗 레지스트리 감사 로그
# ---------------------------------------------------------------------------

KUBELET_EXEC_SUBRESOURCES = {"exec", "run", "attach"}
PRODUCTION_TAGS = {"prod", "production", "release", "stable", "latest"}


def _k8s_is_registry_record(rec: dict[str, Any]) -> bool:
    if rec.get("kind") == "Event" or "audit.k8s.io" in str(rec.get("apiVersion", "")):
        return False
    return bool(({"action", "operation"} & set(rec)) and ({"repository", "repo", "resource", "image"} & set(rec)))


def _registry_fields(rec: dict[str, Any]) -> dict[str, str]:
    action = str(rec.get("action", rec.get("operation", ""))).lower()
    repo = str(rec.get("repository", rec.get("repo", rec.get("image", rec.get("resource", "")))))
    tag = str(rec.get("tag", ""))
    if not tag and ":" in repo.rsplit("/", 1)[-1]:
        repo, _, tag = repo.rpartition(":")
    actor_v = rec.get("actor", rec.get("username", rec.get("user", "")))
    if isinstance(actor_v, dict):
        actor_v = actor_v.get("name", actor_v.get("username", ""))
    src = rec.get("src_ip", rec.get("client_ip", rec.get("remote_addr", rec.get("ip", ""))))
    return {
        "action": action,
        "repository": repo,
        "tag": tag,
        "actor": str(actor_v or ""),
        "src_ip": normalize_ip(src),
        "timestamp": str(rec.get("timestamp", rec.get("time", rec.get("op_time", "")))),
    }


def normalize_k8s_audit(text: str, opts: NormalizeOptions | None = None) -> NormalizeResult:
    opts = opts or NormalizeOptions()
    records, skipped = _load_json_records(text, ("items",))
    events: list[dict[str, Any]] = []
    pulls: dict[tuple[str, str], list[dict[str, str]]] = {}
    for rec in records:
        if not isinstance(rec, dict):
            skipped += 1
            continue
        if _k8s_is_registry_record(rec):
            rf = _registry_fields(rec)
            action = rf["action"]
            if action in ("pull", "download"):
                pulls.setdefault((rf["actor"], rf["src_ip"]), []).append(rf)
                if not opts.keep_unmatched:
                    continue
                etype = "registry_pull"
            elif action in ("push", "upload", "put"):
                overwrite = bool(rec.get("overwrite") or rec.get("tag_overwritten") or rec.get("previous_digest"))
                if overwrite or rf["tag"].lower() in PRODUCTION_TAGS:
                    etype = "registry_tag_overwrite"
                elif not opts.keep_unmatched:
                    continue
                else:
                    etype = "registry_push"
            else:
                if not opts.keep_unmatched:
                    continue
                etype = "registry_other"
            ev = _base_event(
                opts, event_type=etype, timestamp=rf["timestamp"], actor=rf["actor"],
                target=f"{rf['repository']}:{rf['tag']}" if rf["tag"] else rf["repository"],
                src_ip=rf["src_ip"], host="registry", source_format="k8s-audit",
            )
            ev["registry_action"] = action
            if rf["tag"]:
                ev["image_tag"] = _clean(rf["tag"], 128)
            events.append(ev)
            continue

        user = rec.get("user") if isinstance(rec.get("user"), dict) else {}
        username = str(user.get("username", ""))
        groups = [str(g) for g in user.get("groups", [])] if isinstance(user.get("groups"), list) else []
        srcs = rec.get("sourceIPs") if isinstance(rec.get("sourceIPs"), list) else []
        src_ip = normalize_ip(srcs[0]) if srcs else ""
        uri = str(rec.get("requestURI", ""))
        oref = rec.get("objectRef") if isinstance(rec.get("objectRef"), dict) else {}
        sub = str(oref.get("subresource", ""))
        uri_path = uri.split("?", 1)[0]
        parts = [p for p in uri_path.split("/") if p]
        # Kubelet 직접 호출 경로 예: /exec/<ns>/<pod>/<container>, /run/..., /attach/...
        kubelet_style = bool(parts) and parts[0] in KUBELET_EXEC_SUBRESOURCES
        is_exec = (
            (str(oref.get("resource", "")) == "pods" and sub in KUBELET_EXEC_SUBRESOURCES)
            or (len(parts) >= 2 and parts[-1] in KUBELET_EXEC_SUBRESOURCES and "pods" in parts)
            or kubelet_style
        )
        anonymous = username in ("", "system:anonymous") or "system:unauthenticated" in groups
        status = rec.get("responseStatus") if isinstance(rec.get("responseStatus"), dict) else {}
        code = status.get("code")
        denied = code in (401, 403)
        stage = str(rec.get("stage", "ResponseComplete"))
        ts = str(rec.get("requestReceivedTimestamp", rec.get("stageTimestamp", "")))
        target = "/".join(x for x in (str(oref.get("namespace", "")), str(oref.get("name", ""))) if x) or uri_path
        if is_exec and (anonymous or denied) and stage in ("ResponseComplete", ""):
            etype = "kubelet_unauth_exec"
        elif is_exec:
            etype = "k8s_pod_exec"
        else:
            if not opts.keep_unmatched:
                continue
            etype = "k8s_audit"
        ev = _base_event(
            opts, event_type=etype, timestamp=ts, actor=username or "system:anonymous",
            target=target, src_ip=src_ip, host=str(rec.get("host", "kubernetes-audit")), source_format="k8s-audit",
        )
        ev["request_path"] = _clean(mask_sensitive_params(uri), 512)
        ev["verb"] = _clean(rec.get("verb", ""), 32)
        if code is not None:
            ev["status_code"] = str(code)
        if anonymous:
            ev["anonymous"] = True
        events.append(ev)

    for (actor, src_ip), items in pulls.items():
        if len(items) >= opts.registry_bulk_pull_min:
            last = items[-1]
            ev = _base_event(
                opts, event_type="registry_bulk_pull", timestamp=last["timestamp"], actor=actor,
                target=",".join(sorted({i["repository"] for i in items}))[:256], src_ip=src_ip,
                host="registry", source_format="k8s-audit",
            )
            ev["pull_count"] = len(items)
            events.append(ev)
    return NormalizeResult(events, "k8s-audit", len(records) + skipped, skipped)


# ---------------------------------------------------------------------------
# 3) 웹 액세스 로그 (Combined / Common Log Format)
# ---------------------------------------------------------------------------

COMBINED_LOG_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] "(?P<request>(?:\\.|[^"\\])*)" '
    r'(?P<status>\d{3}|-) (?P<bytes>\d+|-)'
    r'(?: "(?P<referer>(?:\\.|[^"\\])*)" "(?P<ua>(?:\\.|[^"\\])*)")?'
)
SQLI_RE = re.compile(
    r"(?i)(\bunion\b(\s|/\*.*?\*/)+(\ball\b(\s|/\*.*?\*/)+)?\bselect\b|\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|"
    r"\band\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|\bsleep\s*\(|\bbenchmark\s*\(|\bpg_sleep\s*\(|"
    r"information_schema|\bwaitfor\b\s+\bdelay\b|\bextractvalue\s*\(|\bupdatexml\s*\(|'\s*or\s*'|\"\s*or\s*\")"
)


def _unquote_iterative(text: str, max_passes: int = 5) -> str:
    """다중 URL 인코딩 우회를 막기 위해 안정화될 때까지 최대 max_passes회 반복 디코딩한다."""
    cur = text
    for _ in range(max_passes):
        nxt = unquote_plus(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _parse_clf_time(value: str) -> tuple[str, float | None]:
    try:
        dt = datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z")
        return dt.isoformat(timespec="seconds"), dt.timestamp()
    except ValueError:
        return value, None


def _median(values: list[int]) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    mid = len(s) // 2
    return float(s[mid]) if len(s) % 2 else (s[mid - 1] + s[mid]) / 2.0


def normalize_web_access(text: str, opts: NormalizeOptions | None = None) -> NormalizeResult:
    opts = opts or NormalizeOptions()
    events: list[dict[str, Any]] = []
    rows: list[dict[str, Any]] = []
    skipped = 0
    total = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        total += 1
        m = COMBINED_LOG_RE.match(line.rstrip("\r\n"))
        if not m:
            skipped += 1
            continue
        req = m.group("request")
        parts = req.split(" ")
        method = parts[0] if parts else ""
        target = parts[1] if len(parts) >= 2 else ""
        iso, epoch = _parse_clf_time(m.group("time"))
        status = m.group("status")
        nbytes = int(m.group("bytes")) if m.group("bytes").isdigit() else 0
        path, _, query = target.partition("?")
        src_ip = normalize_ip(m.group("ip"))
        user = m.group("user")
        actor = "" if user == "-" else user
        ev = _base_event(
            opts, event_type="web_access", timestamp=iso, actor=actor, target=_clean(mask_sensitive_params(path), 512),
            src_ip=src_ip, host="web-server", source_format="web-access",
        )
        ev["method"] = _clean(method, 16)
        ev["path"] = ev["target"]
        ev["query"] = _clean(mask_sensitive_params(query), 512)
        ev["status_code"] = status
        ev["response_bytes"] = nbytes
        ev["bytes_sent"] = nbytes
        ev["user_agent"] = _clean(mask_sensitive_params(m.group("ua") or ""), 256)
        decoded = _unquote_iterative(target, max_passes=5)
        sqli = bool(SQLI_RE.search(decoded))
        rows.append({"ev": ev, "epoch": epoch, "sqli": sqli, "path": path, "status": status, "bytes": nbytes})
        if opts.keep_unmatched:
            events.append(ev)

    # 기준 응답 크기: SQLi 징후가 없는 HTTP 200 응답의 중앙값
    baseline = _median([r["bytes"] for r in rows if r["status"] == "200" and not r["sqli"]])
    for r in rows:
        if not r["sqli"] or r["status"] != "200":
            continue
        spike = r["bytes"] >= opts.sqli_spike_min_bytes and (baseline <= 0 or r["bytes"] >= baseline * opts.sqli_spike_ratio)
        if spike:
            ev = dict(r["ev"])
            ev["event_type"] = "sqli_response_spike"
            ev["baseline_bytes"] = int(baseline)
            ev["sqli_indicator"] = True
            events.append(ev)

    # 동일 출발지 고속 URI 열거: 관찰 창 안의 고유 경로 수
    by_src: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        by_src.setdefault(r["ev"]["src_ip"], []).append(r)
    for src, items in by_src.items():
        items = sorted(items, key=lambda r: (r["epoch"] is None, r["epoch"] or 0))
        best: tuple[int, dict[str, Any]] | None = None
        for i, start in enumerate(items):
            uniq: set[str] = set()
            for r in items[i:]:
                if start["epoch"] is not None and r["epoch"] is not None and r["epoch"] - start["epoch"] > opts.uri_enum_window_seconds:
                    break
                uniq.add(r["path"])
            if best is None or len(uniq) > best[0]:
                best = (len(uniq), items[min(len(items) - 1, i)])
        if best and best[0] >= opts.uri_enum_min_unique:
            ev = dict(items[-1]["ev"])
            ev["event_type"] = "uri_enumeration_burst"
            ev["unique_uri_count"] = best[0]
            ev["window_seconds"] = opts.uri_enum_window_seconds
            events.append(ev)
    return NormalizeResult(events, "web-access", total, skipped)



# ---------------------------------------------------------------------------
# 4) Railway 엣지 HTTP 액세스 로그 & 앱 런타임 로그 (JSONL)
# ---------------------------------------------------------------------------

QUERY_VALUE_RE = re.compile(r"(=)([^&]*)")
EMBEDDED_LEVEL_RE = re.compile(
    r"(?i)(?:^|[\s\[])(DEBUG|INFO|WARNING|WARN|ERROR|CRITICAL|FATAL)(?:\]|\s+in\s|\s*:)"
)
FLASK_REQ_RE = re.compile(r"Request:\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+([^\s]+)")
FLASK_RESP_RE = re.compile(r"Response:\s+(\d{3})\b")


def _redact_query_string(query: str) -> str:
    if not query:
        return ""
    masked = QUERY_VALUE_RE.sub(lambda m: f"{m.group(1)}{REDACTED}", query)
    return mask_sensitive_params(masked)


def _parse_iso_epoch(ts: str) -> float | None:
    s = ts.strip()
    if len(s) < 19:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def _safe_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool) or value is None:
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def normalize_railway_http(text: str, opts: NormalizeOptions | None = None) -> NormalizeResult:
    """Railway RailQL/Edge HTTP 액세스 로그 JSONL을 정규화한다."""
    opts = opts or NormalizeOptions()
    records, skipped = _load_json_records(text, ("records", "rows", "logs"))
    events: list[dict[str, Any]] = []
    rows: list[dict[str, Any]] = []
    total = len(records) + skipped

    for rec in records:
        if not isinstance(rec, dict) or not ({"method", "path", "http_status"} & set(rec)):
            skipped += 1
            continue
        ts = _clean(rec.get("timestamp") or "", 64)
        epoch = _parse_iso_epoch(ts)
        method = _clean(rec.get("method") or "", 16).upper()
        host = _clean(rec.get("host") or "railway-edge", 256) or "railway-edge"
        raw_target = str(rec.get("path") or "")
        raw_path, _, raw_query = raw_target.partition("?")
        clean_path = _clean(mask_sensitive_params(raw_path), 512)
        clean_query = _clean(_redact_query_string(raw_query), 512)
        status_val = rec.get("http_status")
        status = "" if status_val is None else _clean(str(status_val), 16)
        tx_bytes = _safe_int(rec.get("tx_bytes"), 0)
        rx_bytes = _safe_int(rec.get("rx_bytes"), 0)
        duration_ms = _safe_int(rec.get("total_duration_ms"), 0)
        src_ip = normalize_ip(rec.get("src_ip") or "")
        ua = _clean(mask_sensitive_params(str(rec.get("client_ua") or "")), 256)
        request_id = _clean(rec.get("request_id") or "", 128)
        upstream_err = _clean(mask_sensitive_params(str(rec.get("upstream_errors") or "")), 512)

        ev = _base_event(
            opts,
            event_type="web_access",
            timestamp=ts,
            actor="",
            target=clean_path,
            src_ip=src_ip,
            host=host,
            source_format="railway-http",
        )
        ev["method"] = method
        ev["path"] = clean_path
        ev["query"] = clean_query
        ev["status_code"] = status
        ev["response_bytes"] = tx_bytes
        ev["bytes_sent"] = tx_bytes
        ev["bytes_received"] = rx_bytes
        ev["user_agent"] = ua
        if request_id:
            ev["request_id"] = request_id
        ev["total_duration_ms"] = duration_ms
        if upstream_err:
            ev["upstream_errors"] = upstream_err

        decoded = _unquote_iterative(raw_target, max_passes=5)
        sqli = bool(SQLI_RE.search(decoded))
        rows.append({"ev": ev, "epoch": epoch, "sqli": sqli, "path": clean_path, "status": status, "bytes": tx_bytes})
        if opts.keep_unmatched:
            events.append(ev)

    # 기준 응답 크기: SQLi 징후가 없는 HTTP 200 응답의 중앙값
    baseline = _median([r["bytes"] for r in rows if r["status"] == "200" and not r["sqli"]])
    for r in rows:
        if not r["sqli"] or r["status"] != "200":
            continue
        spike = r["bytes"] >= opts.sqli_spike_min_bytes and (baseline <= 0 or r["bytes"] >= baseline * opts.sqli_spike_ratio)
        if spike:
            ev = dict(r["ev"])
            ev["event_type"] = "sqli_response_spike"
            ev["baseline_bytes"] = int(baseline)
            ev["sqli_indicator"] = True
            events.append(ev)

    # 동일 출발지 고속 URI 열거
    by_src: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        by_src.setdefault(r["ev"]["src_ip"], []).append(r)
    for src, items in by_src.items():
        if not src:
            continue
        items = sorted(items, key=lambda r: (r["epoch"] is None, r["epoch"] or 0))
        best: tuple[int, dict[str, Any]] | None = None
        for i, start in enumerate(items):
            uniq: set[str] = set()
            for r in items[i:]:
                if start["epoch"] is not None and r["epoch"] is not None and r["epoch"] - start["epoch"] > opts.uri_enum_window_seconds:
                    break
                uniq.add(r["path"])
            if best is None or len(uniq) > best[0]:
                best = (len(uniq), items[min(len(items) - 1, i)])
        if best and best[0] >= opts.uri_enum_min_unique:
            ev = dict(items[-1]["ev"])
            ev["event_type"] = "uri_enumeration_burst"
            ev["unique_uri_count"] = best[0]
            ev["window_seconds"] = opts.uri_enum_window_seconds
            events.append(ev)

    return NormalizeResult(events, "railway-http", total, skipped)


def normalize_railway_logs(text: str, opts: NormalizeOptions | None = None) -> NormalizeResult:
    """Railway 앱 런타임 로그(stdout/stderr) JSONL을 정규화한다.

    Gunicorn/Flask가 stderr로 INFO 로그를 출력해 Railway가 level="error"로 태깅하는
    스트림 특성을 메시지 본문 내 실제 로그 레벨로 보정한다.
    """
    opts = opts or NormalizeOptions()
    records, skipped = _load_json_records(text, ("records", "rows", "logs"))
    events: list[dict[str, Any]] = []
    warnings: list[str] = []
    stderr_reclassified = 0
    total = len(records) + skipped

    for rec in records:
        if not isinstance(rec, dict) or "message" not in rec:
            skipped += 1
            continue
        ts = _clean(rec.get("timestamp") or "", 64)
        service = _clean(rec.get("service") or "railway-service", 128) or "railway-service"
        stream_level = _clean(rec.get("level") or "info", 32).lower()
        raw_msg = str(rec.get("message") or "")
        clean_msg = _clean(mask_sensitive_params(raw_msg), 512)

        # 메시지 본문에 명시된 실제 레벨이 있으면 우선 적용 (Gunicorn/Flask stderr quirk 보정)
        effective_level = stream_level
        m_lvl = EMBEDDED_LEVEL_RE.search(raw_msg)
        if m_lvl:
            lvl = m_lvl.group(1).lower()
            if lvl == "warn":
                lvl = "warning"
            elif lvl == "fatal":
                lvl = "critical"
            effective_level = lvl
            if stream_level == "error" and effective_level in ("debug", "info"):
                stderr_reclassified += 1

        method = ""
        path = ""
        query = ""
        status_code = ""
        m_req = FLASK_REQ_RE.search(raw_msg)
        if m_req:
            method = m_req.group(1).upper()
            raw_target = m_req.group(2)
            raw_path, _, raw_query = raw_target.partition("?")
            path = _clean(mask_sensitive_params(raw_path), 512)
            query = _clean(_redact_query_string(raw_query), 512)
        m_resp = FLASK_RESP_RE.search(raw_msg)
        if m_resp:
            status_code = m_resp.group(1)

        ev = _base_event(
            opts,
            event_type="app_log",
            timestamp=ts,
            actor="",
            target=path or service,
            src_ip="",
            host=service,
            source_format="railway-logs",
        )
        ev["service"] = service
        ev["level"] = effective_level
        ev["stream_level"] = stream_level
        ev["message"] = clean_msg
        if method:
            ev["method"] = method
        if path:
            ev["path"] = path
        if query:
            ev["query"] = query
        if status_code:
            ev["status_code"] = status_code

        if opts.keep_unmatched:
            events.append(ev)

    if stderr_reclassified > 0:
        warnings.append(
            f"railway-logs: Railway stderr 스트림 level='error' 중 메시지 본문 기준 INFO/DEBUG {stderr_reclassified}건 자동 보정됨"
        )
    return NormalizeResult(events, "railway-logs", total, skipped, warnings=warnings)


# ---------------------------------------------------------------------------
# 공통 진입점
# ---------------------------------------------------------------------------


def normalize_file(
    path: str | Path,
    source_format: str = "auto",
    opts: NormalizeOptions | None = None,
) -> NormalizeResult:
    fmt = detect_format(path) if source_format in ("auto", "", None) else FORMAT_ALIASES.get(source_format, source_format)
    if fmt not in FORMATS:
        raise ValueError(f"지원하지 않는 형식: {fmt!r} (cloudtrail|k8s-audit|web-access|railway-http|railway-logs|falco|auditd|auto)")
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    if fmt == "cloudtrail":
        return normalize_cloudtrail(text, opts)
    if fmt == "k8s-audit":
        return normalize_k8s_audit(text, opts)
    if fmt == "railway-http":
        return normalize_railway_http(text, opts)
    if fmt == "railway-logs":
        return normalize_railway_logs(text, opts)
    if fmt == "falco":
        from .parsers import normalize_falco
        evs, total, skipped = normalize_falco(text, host_override=opts.host_name if opts else None)
        return NormalizeResult(evs, "falco", total, skipped)
    if fmt == "auditd":
        from .parsers import normalize_auditd
        evs, total, skipped = normalize_auditd(text, host_override=opts.host_name if opts else None)
        return NormalizeResult(evs, "auditd", total, skipped)
    return normalize_web_access(text, opts)


def write_jsonl(events: Iterable[dict[str, Any]], out: str | Path | None) -> None:
    import sys

    lines = "".join(json.dumps(e, ensure_ascii=False) + "\n" for e in events)
    if out is None or str(out) == "-":
        sys.stdout.write(lines)
    else:
        p = Path(out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(lines, encoding="utf-8")
