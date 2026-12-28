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

FORMATS = ("cloudtrail", "k8s-audit", "web-access", "railway-http", "railway-logs", "falco", "auditd", "syslog-auth")
FORMAT_ALIASES = {
    "railway_http": "railway-http",
    "railway_logs": "railway-logs",
    "auth-log": "syslog-auth",
    "auth_log": "syslog-auth",
    "syslog": "syslog-auth",
    "openssh": "syslog-auth",
}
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
    first_line = head.splitlines()[0].strip() if head else ""
    if APACHE_ERROR_RE.match(first_line):
        return "web-access"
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
                if "output_fields" in keys and ("rule" in keys or "priority" in keys):
                    return "falco"
        except (json.JSONDecodeError, IndexError):
            pass
        return "cloudtrail"
    first_line = head.splitlines()[0].strip() if head else ""
    if COMBINED_LOG_RE.match(first_line) or _is_nginx_kv_line(first_line) or APACHE_ERROR_RE.match(first_line):
        return "web-access"
    if AUDITD_LINE_RE.match(first_line):
        return "auditd"
    if FALCO_TEXT_DETECT_RE.match(first_line):
        return "falco"
    if SYSLOG_LINE_RE.match(first_line):
        return "syslog-auth"
    raise ValueError("입력 형식을 자동 판별하지 못했습니다. --format 으로 cloudtrail|k8s-audit|web-access|railway-http|railway-logs|falco|auditd|syslog-auth 를 지정하십시오.")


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
IDENTITY_CREATE_ACTIONS = {
    "CreateUser",
    "CreateAccessKey",
    "CreateLoginProfile",
    "CreateOpenIDConnectProvider",
    "SendSSHPublicKey",
    "CreateKeyPair",
    "ImportKeyPair",
}
_IAM_POLICY_WRITE_ACTIONS = {
    "CreatePolicyVersion",
    "PutUserPolicy",
    "PutRolePolicy",
    "PutGroupPolicy",
    "AttachUserPolicy",
    "AttachRolePolicy",
    "AttachGroupPolicy",
}
_PUBLIC_EXPOSURE_ACTIONS = {
    "AuthorizeSecurityGroupIngress",
    "PutBucketPolicy",
    "PutBucketAcl",
    "ModifySnapshotAttribute",
    "ModifyImageAttribute",
}
_AWS_ACCT_ARN_RE = re.compile(r"arn:aws[a-z-]*:iam::(\d{12}):")


def _walk_values(obj: Any, key: str) -> list[Any]:
    """중첩 dict/list에서 특정 키의 값들을 모은다."""
    out: list[Any] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == key:
                out.append(v)
            out.extend(_walk_values(v, key))
    elif isinstance(obj, list):
        for v in obj:
            out.extend(_walk_values(v, key))
    return out


def _is_cloudtrail_public_exposure(rec: dict[str, Any], short: str) -> bool:
    """퍼블릭 노출 변경인지 요청 파라미터 구조까지 확인한다.

    문자열 부분일치로 판단하면 설명(description) 필드나 Deny 정책 같은
    정상 변경까지 탐지하므로, 필드 단위로만 본다.
    """
    if short not in _PUBLIC_EXPOSURE_ACTIONS:
        return False
    params = rec.get("requestParameters")
    if not isinstance(params, dict):
        return False
    if short == "AuthorizeSecurityGroupIngress":
        cidrs = [str(v) for v in _walk_values(params, "cidrIp")]
        cidrs += [str(v) for v in _walk_values(params, "cidrIpv6")]
        return "0.0.0.0/0" in cidrs or "::/0" in cidrs
    if short == "PutBucketPolicy":
        policy = params.get("bucketPolicy")
        if isinstance(policy, str):
            try:
                policy = json.loads(policy)
            except json.JSONDecodeError:
                return False
        if not isinstance(policy, dict):
            return False
        stmts = policy.get("Statement")
        if isinstance(stmts, dict):
            stmts = [stmts]
        if not isinstance(stmts, list):
            return False
        for st in stmts:
            if not isinstance(st, dict):
                continue
            # Deny 정책이나 조건부 허용(SourceOrg/VPCE 등)은 퍼블릭 노출이 아니다
            if str(st.get("Effect", "")).lower() != "allow" or st.get("Condition"):
                continue
            principal = st.get("Principal")
            if principal == "*":
                return True
            if isinstance(principal, dict):
                aws_p = principal.get("AWS")
                vals = aws_p if isinstance(aws_p, list) else ([aws_p] if aws_p else [])
                if "*" in [str(v) for v in vals]:
                    return True
        return False
    if short == "PutBucketAcl":
        uris = [str(v) for v in _walk_values(params, "uri")]
        return any(
            u.endswith("groups/global/AllUsers")
            or u.endswith("groups/global/AuthenticatedUsers")
            for u in uris
        )
    # ModifySnapshotAttribute / ModifyImageAttribute: 'add' 쪽 공개 그룹만 본다
    # ('remove' 쪽 'all'은 공개 공유 해제로 정상 하드닝이다)
    for perm_key in ("createVolumePermission", "launchPermission"):
        perm = params.get(perm_key)
        if isinstance(perm, dict):
            add = perm.get("add")
            if add is not None and "all" in [str(v) for v in _walk_values(add, "group")]:
                return True
    return False


def _is_cloudtrail_console_login_failure(rec: dict[str, Any], short: str) -> bool:
    if short != "ConsoleLogin":
        return False
    if rec.get("errorMessage") or rec.get("errorCode"):
        return True
    resp = rec.get("responseElements")
    if isinstance(resp, dict) and str(resp.get("ConsoleLogin", "")).lower() == "failure":
        return True
    return False


def _is_cloudtrail_admin_policy_escalation(rec: dict[str, Any], short: str) -> bool:
    if short not in _IAM_POLICY_WRITE_ACTIONS:
        return False
    params = rec.get("requestParameters")
    if not isinstance(params, dict):
        return False
    policy_arn = str(params.get("policyArn", ""))
    if "AdministratorAccess" in policy_arn or "IAMFullAccess" in policy_arn:
        return True
    raw_doc = params.get("policyDocument")
    if isinstance(raw_doc, str):
        try:
            doc = json.loads(raw_doc)
        except json.JSONDecodeError:
            doc = None
    elif isinstance(raw_doc, dict):
        doc = raw_doc
    else:
        doc = None
    if isinstance(doc, dict):
        stmts = doc.get("Statement")
        if isinstance(stmts, dict):
            stmts = [stmts]
        if isinstance(stmts, list):
            for st in stmts:
                if not isinstance(st, dict):
                    continue
                if str(st.get("Effect", "")).lower() != "allow":
                    continue
                act = st.get("Action")
                res = st.get("Resource")
                act_wild = act == "*" or (isinstance(act, list) and "*" in act)
                res_wild = res == "*" or (isinstance(res, list) and "*" in res)
                if act_wild and res_wild:
                    return True
    return False


def _is_cloudtrail_external_trust_role(rec: dict[str, Any], short: str) -> bool:
    if short not in ("CreateRole", "UpdateAssumeRolePolicy"):
        return False
    params = rec.get("requestParameters")
    if not isinstance(params, dict):
        return False
    raw_doc = params.get("assumeRolePolicyDocument") or params.get("policyDocument")
    if isinstance(raw_doc, str):
        try:
            doc = json.loads(raw_doc)
        except json.JSONDecodeError:
            doc = None
    elif isinstance(raw_doc, dict):
        doc = raw_doc
    else:
        doc = None
    if not isinstance(doc, dict):
        return False
    own_acct = str(rec.get("recipientAccountId") or (rec.get("userIdentity") or {}).get("accountId") or "")
    stmts = doc.get("Statement")
    if isinstance(stmts, dict):
        stmts = [stmts]
    if not isinstance(stmts, list):
        return False
    for st in stmts:
        if not isinstance(st, dict) or str(st.get("Effect", "")).lower() != "allow":
            continue
        principal = st.get("Principal")
        if principal == "*":
            return True
        if isinstance(principal, dict):
            aws_p = principal.get("AWS")
            vals = aws_p if isinstance(aws_p, list) else ([aws_p] if aws_p else [])
            for v in vals:
                sv = str(v).strip()
                if sv == "*":
                    return True
                m = _AWS_ACCT_ARN_RE.search(sv)
                if m and own_acct and m.group(1) != own_acct:
                    return True
                if sv.isdigit() and len(sv) == 12 and own_acct and sv != own_acct:
                    return True
    return False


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
        priv_tier = ""
        if _is_remote_command(action):
            etype = "cloud_remote_command_fanout" if len(set(targets)) >= opts.fanout_min_targets else "cloud_remote_command"
        elif _is_cloudtrail_console_login_failure(rec, short):
            etype = "auth_failed"
        elif _is_cloudtrail_admin_policy_escalation(rec, short) or _is_cloudtrail_external_trust_role(rec, short):
            etype = "privilege_change"
            priv_tier = "admin"
        elif not rec.get("errorCode") and _is_cloudtrail_public_exposure(rec, short):
            etype = "cloud_public_exposure"
        elif short in IDENTITY_CREATE_ACTIONS or short.startswith(("List", "Describe", "Get", "BatchGet")):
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
        if priv_tier:
            ev["privilege_tier"] = priv_tier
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


def _k8s_has_privileged_spec(req_obj: dict[str, Any]) -> bool:
    """Pod/Workload requestObject에서 privileged/hostPID/hostIPC/hostPath 설정을 탐지한다."""
    if not isinstance(req_obj, dict):
        return False
    spec = req_obj.get("spec")
    if not isinstance(spec, dict):
        return False
    # Deployment/DaemonSet/CronJob 템플릿 내부 spec도 검사
    candidates: list[dict[str, Any]] = [spec]
    tpl = spec.get("template")
    if isinstance(tpl, dict) and isinstance(tpl.get("spec"), dict):
        candidates.append(tpl["spec"])
    jtpl = spec.get("jobTemplate")
    if isinstance(jtpl, dict) and isinstance(jtpl.get("spec"), dict):
        j_tpl = jtpl["spec"].get("template")
        if isinstance(j_tpl, dict) and isinstance(j_tpl.get("spec"), dict):
            candidates.append(j_tpl["spec"])
    for sp in candidates:
        if sp.get("hostPID") is True or sp.get("hostIPC") is True or sp.get("hostNetwork") is True:
            return True
        vols = sp.get("volumes")
        if isinstance(vols, list):
            for v in vols:
                if isinstance(v, dict) and "hostPath" in v and v["hostPath"]:
                    return True
        for ckey in ("containers", "initContainers", "ephemeralContainers"):
            containers = sp.get(ckey)
            if isinstance(containers, list):
                for c in containers:
                    if not isinstance(c, dict):
                        continue
                    sc = c.get("securityContext")
                    if isinstance(sc, dict) and sc.get("privileged") is True:
                        return True
    return False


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
        verb_low = str(rec.get("verb", "")).lower()
        resource = str(oref.get("resource", "")).lower()
        req_obj = rec.get("requestObject") if isinstance(rec.get("requestObject"), dict) else {}
        is_privileged = verb_low in ("create", "update", "patch") and _k8s_has_privileged_spec(req_obj)
        is_persistence = verb_low == "create" and resource in ("cronjobs", "daemonsets")
        if is_exec and (anonymous or denied) and stage in ("ResponseComplete", ""):
            etype = "kubelet_unauth_exec"
        elif is_exec:
            etype = "k8s_pod_exec"
        elif is_privileged:
            etype = "k8s_privileged_workload"
        elif is_persistence:
            etype = "k8s_persistence_workload"
        elif anonymous and denied:
            etype = "web_access"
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
NGINX_KV_PAIR_RE = re.compile(r'([A-Za-z0-9_.-]+)="((?:\\.|[^"\\])*)"')
APACHE_ERROR_RE = re.compile(
    r"^\[(?P<time>(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+\d{4})\]\s+"
    r"\[(?P<level>[^\]]+)\]\s+(?:\[client\s+(?P<client>[^\]]+)\]\s+)?(?P<msg>.*)$"
)
AUDITD_LINE_RE = re.compile(r"^type=[A-Z0-9_]+\s+msg=audit\(")
FALCO_TEXT_DETECT_RE = re.compile(
    r"^(?:\d{4}-\d{2}-\d{2}[T\s])?\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?:\s+"
    r"(?:Emergency|Alert|Critical|Error|Warning|Notice|Informational|Debug)\s+"
)
SYSLOG_LINE_RE = re.compile(
    r"^(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(?P<day>\d{1,2})\s+"
    r"(?P<hms>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<proc>[^:]{1,64}):\s+(?P<msg>.*)$"
)
SQLI_RE = re.compile(
    r"(?i)(\bunion\b(\s|/\*.*?\*/)+(\ball\b(\s|/\*.*?\*/)+)?\bselect\b|\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|"
    r"\band\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|\bsleep\s*\(|\bbenchmark\s*\(|\bpg_sleep\s*\(|"
    r"information_schema|\bwaitfor\b\s+\bdelay\b|\bextractvalue\s*\(|\bupdatexml\s*\(|'\s*or\s*'|\"\s*or\s*\")"
)
LFI_RE = re.compile(
    r"(?i)(?:(?:\.\.[/\\]){2,}(?:etc/passwd|etc/shadow|etc/hosts|proc/self|windows/win\.ini|win\.ini|boot\.ini|[a-z0-9_.-]+/[a-z0-9_.-]+))"
)
LOG4SHELL_RE = re.compile(r"(?i)\$\{\s*(?:jndi|\$\{[^}]*\}ndi)\s*:")


def _is_nginx_kv_line(line: str) -> bool:
    return ('src_ip="' in line or 'uri_path="' in line) and ('status="' in line or 'http_method="' in line)


def _parse_apache_err_time(value: str) -> str:
    clean = re.sub(r"\.\d+", "", value.strip())
    try:
        dt = datetime.strptime(clean, "%a %b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return value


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
        stripped = line.rstrip("\r\n")
        if not stripped.strip():
            continue
        total += 1
        m = COMBINED_LOG_RE.match(stripped)
        host_val = "web-server"
        referer = ""
        if m:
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
            ua_raw = m.group("ua") or ""
            referer = m.group("referer") or ""
        elif _is_nginx_kv_line(stripped):
            kv = {k: v for k, v in NGINX_KV_PAIR_RE.findall(stripped)}
            method = kv.get("http_method", "")
            path = kv.get("uri_path", "")
            q_raw = kv.get("uri_query", "")
            query = "" if q_raw in ("", "-") else q_raw
            target = f"{path}?{query}" if query else path
            iso, epoch = _parse_clf_time(kv.get("time_local", ""))
            status = kv.get("status", "-")
            b_raw = kv.get("bytes_out", "0")
            nbytes = int(b_raw) if b_raw.isdigit() else 0
            src_ip = normalize_ip(kv.get("src_ip") or kv.get("src") or "")
            u_raw = kv.get("user", "-")
            actor = "" if u_raw in ("", "-") else u_raw
            ua_raw = kv.get("http_user_agent", "")
            if ua_raw == "-":
                ua_raw = ""
            referer = kv.get("http_referer", "")
            host_val = kv.get("site") or kv.get("server") or "web-server"
        else:
            m_err = APACHE_ERROR_RE.match(stripped)
            if m_err:
                iso_err = _parse_apache_err_time(m_err.group("time"))
                client_raw = (m_err.group("client") or "").split(":", 1)[0]
                ev_err = _base_event(
                    opts,
                    event_type="web_error",
                    timestamp=iso_err,
                    actor="",
                    target="apache-error",
                    src_ip=normalize_ip(client_raw) if client_raw else "",
                    host="web-server",
                    source_format="web-access",
                )
                ev_err["level"] = _clean(m_err.group("level").lower(), 32)
                ev_err["message"] = _clean(mask_sensitive_params(m_err.group("msg")), 512)
                if opts.keep_unmatched:
                    events.append(ev_err)
                continue
            skipped += 1
            continue
        ev = _base_event(
            opts, event_type="web_access", timestamp=iso, actor=actor, target=_clean(mask_sensitive_params(path), 512),
            src_ip=src_ip, host=host_val, source_format="web-access",
        )
        ev["method"] = _clean(method, 16)
        ev["path"] = ev["target"]
        ev["query"] = _clean(mask_sensitive_params(query), 512)
        ev["status_code"] = status
        ev["response_bytes"] = nbytes
        ev["bytes_sent"] = nbytes
        ev["user_agent"] = _clean(mask_sensitive_params(ua_raw), 256)
        decoded = _unquote_iterative(target, max_passes=5)
        decoded_ua = _unquote_iterative(ua_raw, max_passes=3) if ua_raw else ""
        decoded_ref = _unquote_iterative(referer, max_passes=3) if referer and referer != "-" else ""
        sqli = bool(SQLI_RE.search(decoded))
        lfi = bool(LFI_RE.search(decoded))
        exploit = bool(LOG4SHELL_RE.search(decoded) or LOG4SHELL_RE.search(decoded_ua) or LOG4SHELL_RE.search(decoded_ref))
        rows.append({"ev": ev, "epoch": epoch, "sqli": sqli, "path": path, "status": status, "bytes": nbytes})
        if opts.keep_unmatched:
            events.append(ev)
        if lfi:
            ev_lfi = dict(ev)
            ev_lfi["event_type"] = "web_lfi_attempt"
            ev_lfi["lfi_indicator"] = True
            events.append(ev_lfi)
        if exploit:
            ev_exp = dict(ev)
            ev_exp["event_type"] = "web_exploit_attempt"
            ev_exp["exploit_indicator"] = "log4shell_jndi"
            events.append(ev_exp)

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
# 5) OpenSSH / Linux auth.log (Syslog)
# ---------------------------------------------------------------------------

_MONTH_NUM = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}
_SSH_FAILED_PW_RE = re.compile(r"Failed\s+(?:password|publickey|none)\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)")
_SSH_INVALID_USER_RE = re.compile(r"Invalid user\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)")
_SSH_ACCEPTED_RE = re.compile(r"Accepted\s+(?:password|publickey|keyboard-interactive/pam)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)")
_PAM_AUTH_FAIL_RE = re.compile(r"authentication failure;.*\brhost=(?P<ip>\S+)(?:.*\buser=(?P<user>\S+))?")


def normalize_syslog_auth(text: str, opts: NormalizeOptions | None = None) -> NormalizeResult:
    """OpenSSH / Linux auth.log(syslog) 인증 이벤트를 정규화 JSONL로 변환한다."""
    opts = opts or NormalizeOptions()
    events: list[dict[str, Any]] = []
    total = 0
    skipped = 0
    year = datetime.now(timezone.utc).year
    prev_mon: int | None = None
    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r\n")
        if not line.strip():
            continue
        total += 1
        m = SYSLOG_LINE_RE.match(line)
        if not m:
            skipped += 1
            continue
        mon = _MONTH_NUM.get(m.group("mon"), 1)
        if prev_mon is not None and prev_mon == 12 and mon == 1:
            year += 1
        prev_mon = mon
        day = int(m.group("day"))
        ts = f"{year:04d}-{mon:02d}-{day:02d}T{m.group('hms')}Z"
        host = m.group("host")
        proc = m.group("proc")
        msg = m.group("msg")

        etype = ""
        user = ""
        src_ip = ""
        m_fp = _SSH_FAILED_PW_RE.search(msg)
        if m_fp:
            etype = "auth_failed"
            user = m_fp.group("user")
            src_ip = normalize_ip(m_fp.group("ip"))
        else:
            m_pam = _PAM_AUTH_FAIL_RE.search(msg)
            if m_pam:
                etype = "auth_failed"
                src_ip = normalize_ip(m_pam.group("ip"))
                user = m_pam.group("user") or "unknown"
            else:
                m_inv = _SSH_INVALID_USER_RE.search(msg)
                if m_inv:
                    etype = "auth_failed"
                    user = m_inv.group("user")
                    src_ip = normalize_ip(m_inv.group("ip"))
                else:
                    m_acc = _SSH_ACCEPTED_RE.search(msg)
                    if m_acc:
                        etype = "auth_success"
                        user = m_acc.group("user")
                        src_ip = normalize_ip(m_acc.group("ip"))

        if not etype:
            skipped += 1
            continue
        ev = _base_event(
            opts,
            event_type=etype,
            timestamp=ts,
            actor=user or "unknown",
            target=proc.split("[", 1)[0],
            src_ip=src_ip or "unknown",
            host=host,
            source_format="syslog-auth",
        )
        ev["user"] = _clean(user or "unknown", 128)
        ev["process"] = _clean(proc.split("[", 1)[0], 64)
        events.append(ev)
    return NormalizeResult(events, "syslog-auth", total, skipped)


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
        raise ValueError(f"지원하지 않는 형식: {fmt!r} (cloudtrail|k8s-audit|web-access|railway-http|railway-logs|falco|auditd|syslog-auth|auto)")
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    if fmt == "cloudtrail":
        return normalize_cloudtrail(text, opts)
    if fmt == "k8s-audit":
        return normalize_k8s_audit(text, opts)
    if fmt == "railway-http":
        return normalize_railway_http(text, opts)
    if fmt == "railway-logs":
        return normalize_railway_logs(text, opts)
    if fmt == "syslog-auth":
        return normalize_syslog_auth(text, opts)
    if fmt == "falco":
        from .parsers import normalize_falco
        evs, total, skipped = normalize_falco(text, host_override=(opts.host or None) if opts else None)
        return NormalizeResult(evs, "falco", total, skipped)
    if fmt == "auditd":
        from .parsers import normalize_auditd
        evs, total, skipped = normalize_auditd(text, host_override=(opts.host or None) if opts else None)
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
