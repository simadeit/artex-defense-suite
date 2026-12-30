"""ARTEX-Shield Sigma YAML 룰 로더 및 JSONL 로그 스트림 탐지·상관 엔진.

설계 원칙:
- 공개 일반 행위 룰(rules/sigma/*.yml)과 조직별 비공개 임계치(config/thresholds.yaml)를 분리한다.
- 기본 동작은 비파괴(탐지·경보 생성 전용)이며, 격리·차단 등 파괴적 대응 권고에는
  반드시 requires_hitl=True 플래그를 강제한다.
- R16(1계층 디셉션 적중)과 R03/R06/R21의 동일 출발지 상관을 지원한다.
- 임계치 집계는 슬라이딩 시간 창(기본 3600초, threshold_window_seconds=0 시 비활성)을 적용해
  장기 정상 로그 누적 오탐을 방지한다.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .yaml_loader import load_yaml_file

DEFAULT_THRESHOLDS: dict[str, int] = {
    "r01_shell_burst_count": 5,
    "r02_failed_logon_count": 5,
    "r03_web_error_burst_count": 6,
    "r04_discovery_chain_count": 3,
    "r08_admin_fanout_targets": 3,
    "r09_cloud_enum_count": 5,
    "r11_outbound_bytes_min": 10_485_760,
    "r12_cloud_identity_create_count": 3,
    "r18_db_bulk_rows_min": 1000,
    "r21_parallel_subnets_min": 3,
    "r21_parallel_ports_min": 4,
    "agent01_followup_window_seconds": 120,
    "agent02_tool_burst_count": 8,
    "agent03_egress_window_seconds": 300,
    "threshold_window_seconds": 3600,
}

_WS_RE = re.compile(r"[ \t\r\n]+")


@dataclass
class Alert:
    rule_id: str
    title: str
    level: str
    src_ip: str
    host: str
    timestamp: str
    matched_count: int
    evidence_summary: str
    recommended_action: str
    requires_hitl: bool = True
    correlated_rules: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "level": self.level,
            "src_ip": self.src_ip,
            "host": self.host,
            "timestamp": self.timestamp,
            "matched_count": self.matched_count,
            "evidence_summary": self.evidence_summary,
            "recommended_action": self.recommended_action,
            "requires_hitl": self.requires_hitl,
            "correlated_rules": self.correlated_rules,
        }


def load_sigma_rules(rules_dir: str | Path) -> list[dict[str, Any]]:
    """지정 디렉터리의 모든 *.yml Sigma 룰을 로드한다."""
    rules: list[dict[str, Any]] = []
    for path in sorted(Path(rules_dir).glob("*.yml")):
        rule = load_yaml_file(path)
        if rule.get("id") and rule.get("detection"):
            rule["_source_file"] = path.name
            rules.append(rule)
    return rules


def load_thresholds(config_path: str | Path | None = None) -> dict[str, int]:
    merged = dict(DEFAULT_THRESHOLDS)
    if config_path and Path(config_path).exists():
        raw = load_yaml_file(config_path)
        for k, v in raw.items():
            if isinstance(v, (int, float)):
                merged[k] = int(v)
    return merged


def _normalize_command(text: str) -> str:
    """명령어 문자열 정규화: 소문자화, 셸 따옴표(" / ') 제거, $IFS/${IFS} 공백 치환, 연속 ASCII 공백 단일화."""
    s = text.lower().replace('"', "").replace("'", "").replace("${ifs}", " ").replace("$ifs", " ")
    return _WS_RE.sub(" ", s)


def _safe_int(value: Any, default: int = 0) -> int:
    if value is None or isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _parse_iso_epoch_seconds(ts: Any) -> int | None:
    """ISO-8601 타임스탬프를 UTC 정수 초(epoch seconds)로 파싱한다. 실패 시 None."""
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


def _count_window_clusters(
    events: list[dict[str, Any]],
    window_seconds: int,
    min_count: int,
) -> list[list[dict[str, Any]]]:
    """시간 간격이 window_seconds를 초과하는 구간별로 분리해 임계치 이상 버스트 창 목록을 반환한다."""
    if window_seconds <= 0 or len(events) <= 1:
        w = _best_count_window(events, window_seconds)
        return [w] if len(w) >= min_count else []
    parsed: list[tuple[int, int, dict[str, Any]]] = []
    for idx, ev in enumerate(events):
        ep = _parse_iso_epoch_seconds(ev.get("timestamp"))
        if ep is None:
            w = _best_count_window(events, window_seconds)
            return [w] if len(w) >= min_count else []
        parsed.append((ep, idx, ev))
    parsed.sort(key=lambda x: (x[0], x[1]))
    out: list[list[dict[str, Any]]] = []
    min_u = max(1, int(min_count))
    start = 0
    n = len(parsed)
    while start + min_u <= n:
        left = start
        found: tuple[int, int] | None = None
        for right in range(start, n):
            while parsed[right][0] - parsed[left][0] > window_seconds:
                left += 1
            if right - left + 1 >= min_u:
                r_end = right
                while (
                    r_end + 1 < n
                    and parsed[r_end + 1][0] - parsed[left][0] <= window_seconds
                    and parsed[r_end + 1][0] - parsed[r_end][0] <= 900
                ):
                    r_end += 1
                found = (left, r_end)
                break
        if found is None:
            break
        l_idx, r_idx = found
        out.append([item[2] for item in parsed[l_idx : r_idx + 1]])
        start = r_idx + 1
    return out


def _best_count_window(events: list[dict[str, Any]], window_seconds: int) -> list[dict[str, Any]]:
    """슬라이딩 시간 창(window_seconds) 내 최대 건수 구간을 반환한다. 타임스탬프 누락 시 전체 반환."""
    if window_seconds <= 0 or len(events) <= 1:
        return events
    parsed: list[tuple[int, int, dict[str, Any]]] = []
    for idx, ev in enumerate(events):
        ep = _parse_iso_epoch_seconds(ev.get("timestamp"))
        if ep is None:
            return events
        parsed.append((ep, idx, ev))
    parsed.sort(key=lambda x: (x[0], x[1]))
    best_l, best_r = 0, 0
    left = 0
    for right in range(len(parsed)):
        while parsed[right][0] - parsed[left][0] > window_seconds:
            left += 1
        if (right - left) > (best_r - best_l):
            best_l, best_r = left, right
    return [item[2] for item in parsed[best_l : best_r + 1]]


def _best_r08_window(events: list[dict[str, Any]], window_seconds: int) -> list[dict[str, Any]]:
    """R08 원격 관리 팬아웃용 슬라이딩 시간 창: 고유 대상 호스트 수가 최대인 구간 반환."""
    if window_seconds <= 0 or len(events) <= 1:
        return events
    parsed: list[tuple[int, int, dict[str, Any]]] = []
    for idx, ev in enumerate(events):
        ep = _parse_iso_epoch_seconds(ev.get("timestamp"))
        if ep is None:
            return events
        parsed.append((ep, idx, ev))
    parsed.sort(key=lambda x: (x[0], x[1]))
    best_slice = [parsed[0][2]]
    best_score = (len({str(parsed[0][2].get("dst_host", parsed[0][2].get("dst_ip", "")))}), 1)
    left = 0
    for right in range(len(parsed)):
        while parsed[right][0] - parsed[left][0] > window_seconds:
            left += 1
        win = [item[2] for item in parsed[left : right + 1]]
        targets = {str(e.get("dst_host", e.get("dst_ip", ""))) for e in win}
        score = (len(targets), len(win))
        if score > best_score:
            best_score = score
            best_slice = win
    return best_slice


def _best_r21_window(
    events: list[dict[str, Any]], window_seconds: int, min_subnets: int, min_ports: int
) -> list[dict[str, Any]]:
    """R21 병렬 스캔용 슬라이딩 시간 창: 임계치를 충족하는 최대 구간 반환."""
    if window_seconds <= 0 or len(events) <= 1:
        return events
    parsed: list[tuple[int, int, dict[str, Any]]] = []
    for idx, ev in enumerate(events):
        ep = _parse_iso_epoch_seconds(ev.get("timestamp"))
        if ep is None:
            return events
        parsed.append((ep, idx, ev))
    parsed.sort(key=lambda x: (x[0], x[1]))
    best_slice: list[dict[str, Any]] = []
    best_score = (0, 0, 0)
    left = 0
    for right in range(len(parsed)):
        while parsed[right][0] - parsed[left][0] > window_seconds:
            left += 1
        win = [item[2] for item in parsed[left : right + 1]]
        subnets = {str(e.get("dst_subnet", "")) for e in win if e.get("dst_subnet")}
        ports = {str(e.get("dst_port", "")) for e in win if e.get("dst_port")}
        if len(subnets) >= min_subnets and len(ports) >= min_ports:
            score = (len(win), len(subnets), len(ports))
            if score > best_score:
                best_score = score
                best_slice = win
    return best_slice


def _filter_r18_window(
    secret_reads: list[dict[str, Any]],
    bulk_dbs: list[dict[str, Any]],
    window_seconds: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """R18 시크릿 열람과 DB 대량 조회가 window_seconds 이내에 발생했는지 확인한다."""
    if window_seconds <= 0:
        return secret_reads, bulk_dbs
    sec_ts = [_parse_iso_epoch_seconds(e.get("timestamp")) for e in secret_reads]
    db_ts = [_parse_iso_epoch_seconds(e.get("timestamp")) for e in bulk_dbs]
    if any(t is None for t in sec_ts) or any(t is None for t in db_ts):
        return secret_reads, bulk_dbs
    matched_dbs = [
        db for db, td in zip(bulk_dbs, db_ts)
        if any(abs(td - ts) <= window_seconds for ts in sec_ts if ts is not None and td is not None)
    ]
    matched_secs = [
        sec for sec, ts in zip(secret_reads, sec_ts)
        if any(abs(td - ts) <= window_seconds for td in db_ts if ts is not None and td is not None)
    ]
    return matched_secs, matched_dbs



_PATH_FIELDS = frozenset({"target_path", "path", "uri", "image", "parent_image"})
_ANSI_ESC_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))")
_HEX_PAIR_RE = re.compile(r"%([0-9A-Fa-f]{2})")


def _percent_decode_once(text: str) -> str:
    def _repl(m: re.Match[str]) -> str:
        val = int(m.group(1), 16)
        if val == 0:
            return ""
        return chr(val)
    return _HEX_PAIR_RE.sub(_repl, text).replace("\x00", "")


def normalize_posix_path(raw: str, cwd: str | None = None) -> str:
    """POSIX 경로 정규화: 최대 2회 안전 퍼센트 디코딩, //·/./·/../ 축약, 후행 / 정리."""
    decoded = raw.strip()
    for _ in range(2):
        nxt = _percent_decode_once(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    if not decoded:
        return ""
    if not decoded.startswith("/") and cwd and cwd.strip():
        decoded = f"{cwd.strip().rstrip('/')}/{decoded}"
    is_abs = decoded.startswith("/")
    stack: list[str] = []
    for seg in decoded.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if stack and stack[-1] != "..":
                stack.pop()
            elif not is_abs:
                stack.append("..")
        else:
            stack.append(seg)
    if is_abs:
        return "/" if not stack else "/" + "/".join(stack)
    return "." if not stack else "/".join(stack)


def escape_control_chars(text: str) -> str:
    """ANSI 이스케이프 및 제어문자·개행을 제거/치환해 로그 인젝션을 차단한다."""
    cleaned = _ANSI_ESC_RE.sub("", text)
    out: list[str] = []
    for ch in cleaned:
        code = ord(ch)
        if ch in ("\r", "\n", "\t"):
            out.append(" ")
        elif code < 0x20 or code == 0x7F:
            continue
        else:
            out.append(ch)
    return "".join(out)


def _sanitize_value(val: Any) -> Any:
    if isinstance(val, str):
        return escape_control_chars(val)
    if isinstance(val, list):
        return [_sanitize_value(v) for v in val]
    if isinstance(val, dict):
        return {escape_control_chars(str(k)): _sanitize_value(v) for k, v in val.items()}
    return val


def normalize_event_for_ingest(ev: dict[str, Any]) -> dict[str, Any]:
    """헤더·키 대소문자 정규화 및 제어문자·개행 이스케이프를 적용한다."""
    out: dict[str, Any] = {}
    header_ua: str | None = None
    header_host: str | None = None
    for k, v in ev.items():
        clean_k = escape_control_chars(str(k))
        lower_k = clean_k.lower()
        if lower_k in ("user-agent", "user_agent"):
            norm_k = "user_agent"
        elif lower_k in ("target-host", "target_host"):
            norm_k = "target_host"
        elif lower_k == "host":
            norm_k = "host"
        else:
            norm_k = clean_k
        if lower_k == "headers" and isinstance(v, dict):
            nh: dict[str, Any] = {}
            for hk, hv in v.items():
                lhk = escape_control_chars(str(hk)).lower()
                sv = _sanitize_value(hv)
                if lhk == "user-agent" and header_ua is None:
                    header_ua = str(sv)
                elif lhk == "host" and header_host is None:
                    header_host = str(sv)
                nh[lhk] = sv
            out[norm_k] = nh
        else:
            out[norm_k] = _sanitize_value(v)
    if "user_agent" not in out and header_ua is not None:
        out["user_agent"] = header_ua
    if "host" not in out and header_host is not None:
        out["host"] = header_host
    return out


def _target_host_of(ev: dict[str, Any]) -> str:
    th = str(ev.get("target_host") or "").strip()
    if th:
        return th
    return str(ev.get("host") or "unknown")


def _best_sum_window(
    events: list[dict[str, Any]],
    window_seconds: int,
    field_key: str,
) -> tuple[list[dict[str, Any]], int]:
    if not events:
        return [], 0
    if window_seconds <= 0 or len(events) <= 1:
        return events, sum(_safe_int(e.get(field_key), 0) for e in events)
    parsed: list[tuple[int, int, dict[str, Any], int]] = []
    for idx, ev in enumerate(events):
        ep = _parse_iso_epoch_seconds(ev.get("timestamp"))
        val = _safe_int(ev.get(field_key), 0)
        if ep is None:
            return events, sum(int(e.get(field_key, 0)) for e in events)
        parsed.append((ep, idx, ev, val))
    parsed.sort(key=lambda x: (x[0], x[1]))
    best_l = best_r = 0
    best_sum = -1
    cur_sum = 0
    left = 0
    for right in range(len(parsed)):
        cur_sum += parsed[right][3]
        while parsed[right][0] - parsed[left][0] > window_seconds:
            cur_sum -= parsed[left][3]
            left += 1
        if cur_sum > best_sum:
            best_sum = cur_sum
            best_l, best_r = left, right
    return [item[2] for item in parsed[best_l : best_r + 1]], max(best_sum, 0)


def _path_field_str(event: dict[str, Any], key: str) -> str:
    raw = str(event.get(key, ""))
    if key in _PATH_FIELDS:
        cwd = str(event.get("cwd", "")) if key in ("target_path", "path") and event.get("cwd") else None
        # Windows 경로 구분자(\)를 POSIX(/)로 통일해 IIS 등 Windows 경로도 동일 룰로 매칭한다.
        return normalize_posix_path(raw.replace("\\", "/"), cwd=cwd.replace("\\", "/") if cwd else cwd)
    return raw


def _match_field(event: dict[str, Any], key: str, expected: Any) -> bool:
    if key.endswith("_contains"):
        base_field = key[: -len("_contains")]
        raw_actual = _path_field_str(event, base_field)
        needles = expected if isinstance(expected, list) else [expected]
        if base_field == "command":
            actual = _normalize_command(raw_actual)
            return any(_normalize_command(str(n)) in actual for n in needles)
        actual = raw_actual.lower()
        return any(str(n).lower() in actual for n in needles)

    if key.endswith("_prefix"):
        base_field = key[: -len("_prefix")]
        actual = _path_field_str(event, base_field).lower()
        last_seg = actual.rsplit("/", 1)[-1]
        prefixes = expected if isinstance(expected, list) else [expected]
        return any(actual.startswith(str(p).lower()) or last_seg.startswith(str(p).lower()) for p in prefixes)

    actual_val = _path_field_str(event, key)
    if isinstance(expected, list):
        actual_low = actual_val.lower()
        return any(
            actual_low == str(item).lower() or actual_low.endswith("/" + str(item).lower())
            for item in expected
        )
    return actual_val == str(expected) or actual_val.lower() == str(expected).lower()


def event_matches_rule(event: dict[str, Any], rule: dict[str, Any]) -> bool:
    selection = rule.get("detection", {}).get("selection", {})
    if not isinstance(selection, dict) or not selection:
        return False
    return all(_match_field(event, k, v) for k, v in selection.items())


_SECRET_READ_SOURCE_TYPES = frozenset({"file_read", "file_event", "file_access", "secret_file_read"})


def _promote_web_config_secret_read(ev: dict[str, Any]) -> dict[str, Any]:
    """R18 확장(AntiFox G-03): IIS `web.config` 자격증명 파일 열람을 secret_file_read 로 승격한다.

    쓰기(file_write)는 승격하지 않는다(R19 웹셸 쓰기 경로와 분리).
    """
    et = str(ev.get("event_type", ""))
    if et not in _SECRET_READ_SOURCE_TYPES or et == "secret_file_read":
        return ev
    for key in ("target_path", "path"):
        if key in ev and _path_field_str(ev, key).lower().rsplit("/", 1)[-1] == "web.config":
            return {**ev, "event_type": "secret_file_read"}
    return ev


class SigmaDetector:
    """Sigma 룰 기반 JSONL 스트림 탐지기 + R16 상관 분석기."""

    def __init__(
        self,
        rules_dir: str | Path,
        thresholds_path: str | Path | None = None,
        *,
        trust_approved: bool = False,
    ) -> None:
        self.rules = load_sigma_rules(rules_dir)
        self.thresholds = load_thresholds(thresholds_path)
        self.trust_approved = trust_approved
        self.last_parse_errors: int = 0
        self.last_parse_warnings: list[str] = []

    def _window_seconds(self, rule: dict[str, Any]) -> int:
        if "window_seconds" in rule and isinstance(rule["window_seconds"], (int, float)):
            return int(rule["window_seconds"])
        if "window_minutes" in rule and isinstance(rule["window_minutes"], (int, float)):
            return int(rule["window_minutes"]) * 60
        return int(self.thresholds.get("threshold_window_seconds", 3600))

    def evaluate_events(self, events: Iterable[dict[str, Any]]) -> list[Alert]:
        if self.trust_approved:
            event_list = list(events)
        else:
            event_list = [
                ({**ev, "approved": "false"} if "approved" in ev else ev)
                for ev in events
            ]
        event_list = [_promote_web_config_secret_read(ev) for ev in event_list]
        alerts: list[Alert] = []
        fired_by_src: dict[str, set[str]] = defaultdict(set)
        host_hits: list[tuple[str, str, str, int | None, dict[str, Any]]] = []
        deception_hits: dict[str, list[dict[str, Any]]] = defaultdict(list)

        # 1) R16 1계층 디셉션 이벤트 선집계
        for ev in event_list:
            if ev.get("event_type") == "deception_hit":
                src = str(ev.get("src_ip", "unknown"))
                deception_hits[src].append(ev)
                fired_by_src[src].add("R16")
                host_hits.append((_target_host_of(ev), "R16", src, _parse_iso_epoch_seconds(ev.get("timestamp")), ev))
                alerts.append(
                    Alert(
                        rule_id="R16",
                        title="ARTEX-R16 Layer-1 Deception Decoy Path Hit",
                        level="high",
                        src_ip=src,
                        host=str(ev.get("host", "deception-sensor")),
                        timestamp=str(ev.get("timestamp", "")),
                        matched_count=1,
                        evidence_summary=f"미끼 경로 접근 탐지: {ev.get('path', '')}",
                        recommended_action="출발지 IP 활동 상관 검토 및 격리 여부 결정(파괴적 조치 HITL 승인 필수)",
                        requires_hitl=True,
                    )
                )

        # 2) 각 Sigma 룰별 매칭 및 임계치 평가
        for rule in self.rules:
            rule_id = str(rule["id"])
            title = str(rule.get("title", rule_id))
            level = str(rule.get("level", "medium"))
            requires_hitl = bool(rule.get("requires_hitl", True))
            threshold_key = rule.get("threshold_key")
            win_secs = self._window_seconds(rule)

            matched = [ev for ev in event_list if event_matches_rule(ev, rule)]
            if not matched:
                continue

            # 특수 집계 룰 처리
            if rule_id == "AGENT-01":
                followup_win = int(self.thresholds.get("agent01_followup_window_seconds", 120))
                sensitive_caps = {"MUTATION", "DESTRUCTIVE", "NETWORK", "CREDENTIAL_ACCESS"}
                by_sess: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
                for ev in matched:
                    sess_key = str(ev.get("session_id") or ev.get("agent_id") or ev.get("src_ip") or "unknown")
                    by_sess[(sess_key, str(ev.get("host", "unknown")))].append(ev)
                for (sess_key, host), grp in by_sess.items():
                    direct_hits = [
                        e for e in grp
                        if str(e.get("event_type", "")).lower() == "agent_tool_call"
                        and str(e.get("input_origin", "")).lower() == "external_content"
                        and str(e.get("capability", "")).upper() in sensitive_caps
                        and str(e.get("approval_state", "")).lower() != "approved"
                    ]
                    seq_hits: list[dict[str, Any]] = []
                    ext_epochs: list[tuple[int | None, int]] = []
                    for idx_e, e in enumerate(grp):
                        if str(e.get("input_origin", "")).lower() == "external_content":
                            ext_epochs.append((_parse_iso_epoch_seconds(e.get("timestamp")), idx_e))
                    if ext_epochs:
                        for idx_e, e in enumerate(grp):
                            if (
                                str(e.get("event_type", "")).lower() == "agent_tool_call"
                                and str(e.get("capability", "")).upper() in sensitive_caps
                                and str(e.get("approval_state", "")).lower() != "approved"
                            ):
                                ep = _parse_iso_epoch_seconds(e.get("timestamp"))
                                for ext_ep, ext_idx in ext_epochs:
                                    if ext_idx >= idx_e:
                                        continue
                                    if ext_ep is None or ep is None or (0 <= ep - ext_ep <= followup_win):
                                        seq_hits.append(e)
                                        break
                    triggered = direct_hits or seq_hits
                    if triggered:
                        last_ev = triggered[-1]
                        src = str(last_ev.get("src_ip", "unknown"))
                        fired_by_src[src].add(rule_id)
                        host_hits.append((_target_host_of(last_ev), rule_id, src, _parse_iso_epoch_seconds(last_ev.get("timestamp")), last_ev))
                        tool = str(last_ev.get("tool_name") or last_ev.get("target") or "unknown")
                        cap = str(last_ev.get("capability") or "").upper()
                        alerts.append(
                            Alert(
                                rule_id=rule_id,
                                title=title,
                                level=level,
                                src_ip=src,
                                host=host,
                                timestamp=str(last_ev.get("timestamp", "")),
                                matched_count=len(triggered),
                                evidence_summary=f"외부 콘텐츠 입력 후 미승인 민감 도구 호출: {tool} ({cap}, session={sess_key})",
                                recommended_action="에이전트 세션 입력 출처와 도구 실행 이력을 검토하고 승인 정책을 점검하십시오(HITL 필수)",
                                requires_hitl=True,
                            )
                        )
                continue

            if rule_id == "AGENT-03":
                egress_win = int(self.thresholds.get("agent03_egress_window_seconds", 300))
                by_sess3: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
                for ev in matched:
                    sess_key = str(ev.get("session_id") or ev.get("agent_id") or ev.get("src_ip") or "unknown")
                    by_sess3[(sess_key, str(ev.get("host", "unknown")))].append(ev)
                for (sess_key, host), grp in by_sess3.items():
                    cred_events = [
                        (idx_e, _parse_iso_epoch_seconds(e.get("timestamp")), e)
                        for idx_e, e in enumerate(grp)
                        if str(e.get("capability", "")).upper() == "CREDENTIAL_ACCESS"
                    ]
                    net_events = [
                        (idx_e, _parse_iso_epoch_seconds(e.get("timestamp")), e)
                        for idx_e, e in enumerate(grp)
                        if str(e.get("capability", "")).upper() == "NETWORK"
                    ]
                    chain_pair: tuple[dict[str, Any], dict[str, Any]] | None = None
                    for c_idx, c_ep, c_ev in cred_events:
                        for n_idx, n_ep, n_ev in net_events:
                            if n_idx <= c_idx:
                                continue
                            if c_ep is None or n_ep is None or (0 <= n_ep - c_ep <= egress_win):
                                chain_pair = (c_ev, n_ev)
                                break
                        if chain_pair is not None:
                            break
                    if chain_pair is not None:
                        c_ev, n_ev = chain_pair
                        src = str(n_ev.get("src_ip", "unknown"))
                        fired_by_src[src].add(rule_id)
                        host_hits.append((_target_host_of(n_ev), rule_id, src, _parse_iso_epoch_seconds(n_ev.get("timestamp")), n_ev))
                        c_tool = str(c_ev.get("tool_name") or c_ev.get("target") or "secret")
                        n_tool = str(n_ev.get("tool_name") or n_ev.get("target") or "network")
                        alerts.append(
                            Alert(
                                rule_id=rule_id,
                                title=title,
                                level=level,
                                src_ip=src,
                                host=host,
                                timestamp=str(n_ev.get("timestamp", "")),
                                matched_count=len(cred_events) + len(net_events),
                                evidence_summary=f"자격증명 접근({c_tool}) 직후 외부 네트워크 호출({n_tool}) 연쇄 탐지(session={sess_key})",
                                recommended_action="유출 가능 시크릿의 즉시 회전 여부와 외부 전송 대상을 사람이 검토하십시오(HITL 필수)",
                                requires_hitl=True,
                            )
                        )
                continue

            if rule_id == "R11":
                min_bytes = self.thresholds["r11_outbound_bytes_min"]
                single_ids: set[int] = set()
                for idx_m, ev in enumerate(matched):
                    bytes_out = _safe_int(ev.get("bytes_out"), 0)
                    if bytes_out >= min_bytes:
                        single_ids.add(idx_m)
                        src = str(ev.get("src_ip", "unknown"))
                        fired_by_src[src].add(rule_id)
                        alerts.append(
                            Alert(
                                rule_id=rule_id,
                                title=title,
                                level=level,
                                src_ip=src,
                                host=str(ev.get("host", "unknown")),
                                timestamp=str(ev.get("timestamp", "")),
                                matched_count=1,
                                evidence_summary=f"서버 대역 대용량 외부 송신: {bytes_out:,} bytes",
                                recommended_action="외부 송신 세션 확인 및 아웃바운드 차단 검토(HITL 필수)",
                                requires_hitl=True,
                            )
                        )
                by_flow: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
                for idx_m, ev in enumerate(matched):
                    if idx_m in single_ids:
                        continue
                    dst = str(ev.get("dst_ip") or ev.get("src_ip") or "unknown")
                    by_flow[(str(ev.get("host", "unknown")), dst)].append(ev)
                for (host, _dst), grp in by_flow.items():
                    if len(grp) < 2:
                        continue
                    win, total = _best_sum_window(grp, win_secs, "bytes_out")
                    if len(win) >= 2 and total >= min_bytes:
                        last_ev = win[-1]
                        src = str(last_ev.get("src_ip", "unknown"))
                        fired_by_src[src].add(rule_id)
                        alerts.append(
                            Alert(
                                rule_id=rule_id,
                                title=title,
                                level=level,
                                src_ip=src,
                                host=host,
                                timestamp=str(last_ev.get("timestamp", "")),
                                matched_count=len(win),
                                evidence_summary=f"서버 대역 분할 누적 대용량 외부 송신({len(win)}건): {total:,} bytes",
                                recommended_action="외부 송신 세션 확인 및 아웃바운드 차단 검토(HITL 필수)",
                                requires_hitl=True,
                            )
                        )
                continue

            if rule_id == "R18":
                min_rows = self.thresholds["r18_db_bulk_rows_min"]
                by_host: dict[str, list[dict[str, Any]]] = defaultdict(list)
                for ev in matched:
                    by_host[str(ev.get("host", "unknown"))].append(ev)
                for host, host_events in by_host.items():
                    secret_reads = [e for e in host_events if e.get("event_type") == "secret_file_read"]
                    all_dbs = [e for e in host_events if e.get("event_type") == "db_audit"]
                    bulk_dbs = [e for e in all_dbs if _safe_int(e.get("rows_returned"), 0) >= min_rows]
                    w_secs: list[dict[str, Any]] = []
                    w_dbs: list[dict[str, Any]] = []
                    if secret_reads and bulk_dbs:
                        w_secs, w_dbs = _filter_r18_window(secret_reads, bulk_dbs, win_secs)
                    elif secret_reads and len(all_dbs) >= 2:
                        ws, wd = _filter_r18_window(secret_reads, all_dbs, win_secs)
                        if sum(_safe_int(e.get("rows_returned"), 0) for e in wd) >= min_rows:
                            w_secs, w_dbs = ws, wd
                    if w_secs and w_dbs:
                        if True:
                            src = str(w_dbs[0].get("src_ip", w_secs[0].get("src_ip", "unknown")))
                            fired_by_src[src].add(rule_id)
                            total_rows = sum(_safe_int(e.get("rows_returned"), 0) for e in w_dbs)
                            alerts.append(
                                Alert(
                                    rule_id=rule_id,
                                    title=title,
                                    level="high",
                                    src_ip=src,
                                    host=host,
                                    timestamp=str(w_dbs[0].get("timestamp", "")),
                                    matched_count=len(w_secs) + len(w_dbs),
                                    evidence_summary=f"런타임 시크릿 열람({len(w_secs)}건) 직후 DB 대량 조회({total_rows:,}행)",
                                    recommended_action="DB 계정 자격증명 교체·세션 차단 검토(HITL 필수)",
                                    requires_hitl=True,
                                )
                            )
                continue

            if rule_id == "R21":
                min_subnets = self.thresholds["r21_parallel_subnets_min"]
                min_ports = self.thresholds["r21_parallel_ports_min"]
                by_src: dict[str, list[dict[str, Any]]] = defaultdict(list)
                for ev in matched:
                    by_src[str(ev.get("src_ip", "unknown"))].append(ev)
                for src, src_events in by_src.items():
                    win = _best_r21_window(src_events, win_secs, min_subnets, min_ports)
                    subnets = {str(e.get("dst_subnet", "")) for e in win if e.get("dst_subnet")}
                    ports = {str(e.get("dst_port", "")) for e in win if e.get("dst_port")}
                    if len(subnets) >= min_subnets and len(ports) >= min_ports:
                        fired_by_src[src].add(rule_id)
                        host_hits.append((_target_host_of(win[-1]), rule_id, src, _parse_iso_epoch_seconds(win[-1].get("timestamp")), win[-1]))
                        alerts.append(
                            Alert(
                                rule_id=rule_id,
                                title=title,
                                level="medium",
                                src_ip=src,
                                host=str(win[0].get("host", "network-sensor")),
                                timestamp=str(win[-1].get("timestamp", "")),
                                matched_count=len(win),
                                evidence_summary=f"병렬 팬아웃 탐지: 서브넷 {len(subnets)}개 · 포트 {len(ports)}개 접촉",
                                recommended_action="출발지 세그먼트 격리 검토(HITL 필수)",
                                requires_hitl=True,
                            )
                        )
                continue

            if rule_id == "R08":
                min_targets = self.thresholds["r08_admin_fanout_targets"]
                by_src_r08: dict[str, list[dict[str, Any]]] = defaultdict(list)
                for ev in matched:
                    by_src_r08[str(ev.get("src_ip", "unknown"))].append(ev)
                for src, src_events in by_src_r08.items():
                    win = _best_r08_window(src_events, win_secs)
                    targets = {str(e.get("dst_host", e.get("dst_ip", ""))) for e in win}
                    if len(targets) >= min_targets:
                        fired_by_src[src].add(rule_id)
                        alerts.append(
                            Alert(
                                rule_id=rule_id,
                                title=title,
                                level=level,
                                src_ip=src,
                                host=str(win[0].get("host", "unknown")),
                                timestamp=str(win[-1].get("timestamp", "")),
                                matched_count=len(win),
                                evidence_summary=f"원격 관리 포트 다중 서버 확산: 대상 {len(targets)}대",
                                recommended_action="내부 확산 출발지 호스트 격리 검토(HITL 필수)",
                                requires_hitl=True,
                            )
                        )
                continue

            if threshold_key and threshold_key in self.thresholds:
                min_count = self.thresholds[threshold_key]
                grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
                for ev in matched:
                    grouped[(str(ev.get("src_ip", "unknown")), str(ev.get("host", "unknown")))].append(ev)
                single_src_fired: set[tuple[str, str]] = set()
                for (src, host), grp in grouped.items():
                    for win in _count_window_clusters(grp, win_secs, min_count):
                        fired_by_src[src].add(rule_id)
                        thost = _target_host_of(win[-1])
                        single_src_fired.add((src, thost))
                        host_hits.append((thost, rule_id, src, _parse_iso_epoch_seconds(win[-1].get("timestamp")), win[-1]))
                        alerts.append(
                            Alert(
                                rule_id=rule_id,
                                title=title,
                                level=level,
                                src_ip=src,
                                host=host,
                                timestamp=str(win[-1].get("timestamp", "")),
                                matched_count=len(win),
                                evidence_summary=f"임계치({min_count}건) 초과: {len(win)}건 탐지",
                                recommended_action=(
                                    "비파괴 증거 수집 후 격리·차단 승인 요청(HITL 필수)"
                                    if requires_hitl
                                    else "보강 신호로 기록(단독 차단 금지)"
                                ),
                                requires_hitl=requires_hitl,
                            )
                        )
                if rule_id == "R03":
                    by_thost: dict[str, list[dict[str, Any]]] = defaultdict(list)
                    for ev in matched:
                        by_thost[_target_host_of(ev)].append(ev)
                    for thost, grp in by_thost.items():
                        win = _best_count_window(grp, win_secs)
                        if len(win) >= min_count:
                            distinct_srcs = list(dict.fromkeys(str(e.get("src_ip", "unknown")) for e in win))
                            if len(distinct_srcs) >= 4 and any((s, thost) not in single_src_fired for s in distinct_srcs):
                                dist_src = f"distributed:{len(distinct_srcs)}ips"
                                host_hits.append((thost, rule_id, dist_src, _parse_iso_epoch_seconds(win[-1].get("timestamp")), win[-1]))
                                alerts.append(
                                    Alert(
                                        rule_id=rule_id,
                                        title=title,
                                        level=level,
                                        src_ip=dist_src,
                                        host=thost,
                                        timestamp=str(win[-1].get("timestamp", "")),
                                        matched_count=len(win),
                                        evidence_summary=f"대상 호스트({thost}) 분산 요청({len(distinct_srcs)}개 IP): 임계치({min_count}건) 초과 {len(win)}건 탐지",
                                        recommended_action=(
                                            "비파괴 증거 수집 후 격리·차단 승인 요청(HITL 필수)"
                                            if requires_hitl
                                            else "분산 정찰 보강 신호로 기록(단독 차단 금지)"
                                        ),
                                        requires_hitl=requires_hitl,
                                    )
                                )
            else:
                # 단건 고위험 또는 보강 신호
                for ev in matched:
                    src = str(ev.get("src_ip", "unknown"))
                    fired_by_src[src].add(rule_id)
                    host_hits.append((_target_host_of(ev), rule_id, src, _parse_iso_epoch_seconds(ev.get("timestamp")), ev))
                    alerts.append(
                        Alert(
                            rule_id=rule_id,
                            title=title,
                            level=level,
                            src_ip=src,
                            host=str(ev.get("host", "unknown")),
                            timestamp=str(ev.get("timestamp", "")),
                            matched_count=1,
                            evidence_summary=f"단건 매칭({ev.get('event_type', '')}): {ev.get('command', ev.get('target_path', ev.get('user_agent', '')))}",
                            recommended_action=(
                                "초동 포렌식 수집 및 격리 승인 요청(HITL 필수)"
                                if requires_hitl
                                else "상관 분석용 보강 신호 기록"
                            ),
                            requires_hitl=requires_hitl,
                        )
                    )

        # 3) R16 ↔ R03 / R06 / R21 상관 승격
        for src, rules_hit in fired_by_src.items():
            if "R16" in rules_hit:
                correlated = sorted(r for r in ("R03", "R06", "R21") if r in rules_hit)
                if correlated:
                    first_hit = deception_hits[src][0]
                    alerts.append(
                        Alert(
                            rule_id="CORR-R16",
                            title="ARTEX-CORR High-Confidence Deception + Recon Correlation",
                            level="critical",
                            src_ip=src,
                            host=str(first_hit.get("host", "deception-sensor")),
                            timestamp=str(first_hit.get("timestamp", "")),
                            matched_count=len(correlated) + 1,
                            evidence_summary=f"동일 출발지({src})에서 R16 디셉션 적중과 {', '.join(correlated)} 동시 탐지",
                            recommended_action="최우선 침해 대응 착수 및 출발지 차단 승인 요청(HITL 필수)",
                            requires_hitl=True,
                            correlated_rules=["R16", *correlated],
                        )
                    )

        # 3b) target_host 기준 교차 IP 상관 승격 (RT-E1: 30분 창 [가정], level=high)
        cross_window_secs = 1800
        seen_cross_hosts: set[str] = set()
        for thost, r_id, r16_src, r16_ep, r16_ev in host_hits:
            if r_id != "R16" or thost == "unknown" or thost in seen_cross_hosts:
                continue
            cross_rules: list[str] = []
            other_srcs: list[str] = []
            for h2, r2, s2, ep2, _ in host_hits:
                if h2 != thost or s2 == r16_src or r2 not in ("R03", "R06", "R21"):
                    continue
                within = True if (r16_ep is None or ep2 is None) else abs(r16_ep - ep2) <= cross_window_secs
                if within:
                    if r2 not in cross_rules:
                        cross_rules.append(r2)
                    if s2 not in other_srcs:
                        other_srcs.append(s2)
            cross_rules.sort()
            if cross_rules:
                seen_cross_hosts.add(thost)
                alerts.append(
                    Alert(
                        rule_id="CORR-R16",
                        title="ARTEX-CORR Cross-IP Target-Host Deception + Recon Correlation",
                        level="high",
                        src_ip=f"cross-ip:{r16_src}+{other_srcs[0]}",
                        host=thost,
                        timestamp=str(r16_ev.get("timestamp", "")),
                        matched_count=len(cross_rules) + 1,
                        evidence_summary=(
                            f"동일 대상 호스트({thost})에서 교차 IP(디셉션 {r16_src}, 정찰 {','.join(other_srcs)}) "
                            f"R16 + {', '.join(cross_rules)} 상관 탐지"
                        ),
                        recommended_action="교차 IP 분산 침투 의심 — 대상 호스트 초동 포렌식 및 격리 검토(HITL 필수)",
                        requires_hitl=True,
                        correlated_rules=["R16", *cross_rules],
                    )
                )

        # 4) AntiFox CloudTrail 상관 (G-04): 다중/동일 주체 AccessDenied 열거 버스트 후
        #    GetSecretValue 또는 S3 GetObject/CopyObject/DeleteObject 성공 시 고위험 상관 경보
        g04_window_secs = int(self.thresholds.get("g04_window_secs", 1800))
        g04_denied_threshold = max(1, int(self.thresholds.get("g04_denied_threshold", 3)))
        g04_critical_actions = frozenset({
            "getsecretvalue",
            "batchgetsecretvalue",
            "copyobject",
            "deleteobject",
            "deleteobjects",
        })
        g04_sensitive_actions = g04_critical_actions | frozenset({"getobject"})
        g04_denied_statuses = frozenset({
            "denied",
            "access_denied",
            "accessdenied",
            "failed",
            "failure",
            "error",
            "unauthorized",
        })

        cloud_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for ev in events:
            et = str(ev.get("event_type", "")).strip().lower()
            if et not in ("cloud_api", "cloudtrail"):
                continue
            src = str(ev.get("src_ip") or "").strip()
            acct = str(ev.get("account") or ev.get("principal") or ev.get("access_key_id") or "").strip()
            if src and src != "unknown":
                gkey = f"ip:{src}"
            elif acct and acct != "unknown":
                gkey = f"acct:{acct}"
            else:
                continue
            cloud_groups[gkey].append(ev)

        for gkey, grp in cloud_groups.items():
            denied_list: list[tuple[int | None, dict[str, Any]]] = []
            success_list: list[tuple[int | None, str, dict[str, Any]]] = []
            for ev in grp:
                action_raw = str(ev.get("action") or ev.get("event_name") or "").strip()
                action_low = action_raw.lower()
                err_low = str(ev.get("error_code") or ev.get("error") or "").strip().lower()
                res_low = str(ev.get("result") or ev.get("status") or ev.get("outcome") or "").strip().lower()
                is_denied = (
                    ("accessdenied" in err_low)
                    or ("unauthorized" in err_low)
                    or ("forbidden" in err_low)
                    or (res_low in g04_denied_statuses)
                )
                ep = _parse_iso_epoch_seconds(ev.get("timestamp"))
                if is_denied:
                    denied_list.append((ep, ev))
                elif action_low in g04_sensitive_actions:
                    success_list.append((ep, action_raw, ev))

            if len(denied_list) < g04_denied_threshold or not success_list:
                continue

            best_hit: tuple[int, str, dict[str, Any], list[dict[str, Any]]] | None = None
            for s_ep, s_action, s_ev in success_list:
                prior_denied: list[dict[str, Any]] = []
                for d_ep, d_ev in denied_list:
                    if s_ep is not None and d_ep is not None:
                        delta = s_ep - d_ep
                        if 0 <= delta <= g04_window_secs:
                            prior_denied.append(d_ev)
                    else:
                        prior_denied.append(d_ev)
                if len(prior_denied) < g04_denied_threshold:
                    continue
                is_crit = s_action.lower() in g04_critical_actions
                rank = 2 if is_crit else 1
                if best_hit is None or rank > best_hit[0]:
                    best_hit = (rank, s_action, s_ev, prior_denied)

            if best_hit is not None:
                rank, s_action, s_ev, prior_denied = best_hit
                principals: set[str] = set()
                for ev_item in (*prior_denied, s_ev):
                    p = str(
                        ev_item.get("access_key_id")
                        or ev_item.get("account")
                        or ev_item.get("principal")
                        or ""
                    ).strip()
                    if p and p != "unknown":
                        principals.add(p)
                lvl = "critical" if rank == 2 else "high"
                rot_note = f" · 다중 자격증명 {len(principals)}종 교체" if len(principals) > 1 else ""
                alerts.append(
                    Alert(
                        rule_id="CORR-G04",
                        title="ARTEX-CORR CloudTrail AccessDenied Enumeration Followed by Sensitive Access",
                        level=lvl,
                        src_ip=str(s_ev.get("src_ip") or "unknown"),
                        host=str(s_ev.get("host") or "cloudtrail"),
                        timestamp=str(s_ev.get("timestamp") or ""),
                        matched_count=len(prior_denied) + 1,
                        evidence_summary=(
                            f"CloudTrail AccessDenied {len(prior_denied)}건 열거 후 "
                            f"민감 API({s_action}) 성공{rot_note}"
                        ),
                        recommended_action=(
                            "클라우드 자격증명 즉시 비활성화·세션 철회 및 "
                            "Secrets Manager/S3 접근 감사 승인 요청(HITL 필수)"
                        ),
                        requires_hitl=True,
                        correlated_rules=["R09", "G-04"],
                    )
                )

        return alerts

    def evaluate_jsonl_file(self, jsonl_path: str | Path, *, strict: bool = False) -> list[Alert]:
        events: list[dict[str, Any]] = []
        self.last_parse_errors = 0
        self.last_parse_warnings = []
        with Path(jsonl_path).open("r", encoding="utf-8") as fh:
            for line_no, raw_line in enumerate(fh, start=1):
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    parsed = json.loads(line)
                except json.JSONDecodeError as exc:
                    if strict:
                        raise
                    self.last_parse_errors += 1
                    self.last_parse_warnings.append(f"JSONL {line_no}행 파싱 오류: {exc}")
                    continue
                if not isinstance(parsed, dict):
                    if strict:
                        raise ValueError(f"JSONL {line_no}행이 JSON 객체가 아닙니다.")
                    self.last_parse_errors += 1
                    self.last_parse_warnings.append(f"JSONL {line_no}행 오류: JSON 객체가 아님")
                    continue
                events.append(parsed)
        return self.evaluate_events(events)
