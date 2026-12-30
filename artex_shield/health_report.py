"""ARTEX-Shield v0.5.0 60초 오프라인 단발 진단(audit-once) & A4 1장 HTML 건강검진 리포트.

보안·프라이버시 불변식:
  1. 외부 네트워크 호출 0건, 외부 CDN/원격 폰트/스크립트 0건 (100% 단일 로컬 HTML).
  2. 원본 로그 라인, 평문 IPv4/IPv6, 실호스트명/도메인, 서비스명, 이메일·토큰은
     최종 HTML 및 JSON 출력물에 절대 기록하지 않는다(Fail-closed 검증).
  3. 자동 차단·프로덕션 변경 0건 (READ-ONLY / OFFLINE / HITL).
"""

from __future__ import annotations

import datetime as dt
import html
import json
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from artex_shield import __version__, ensure_import_path
from artex_shield.ai_triage import (
    PrivacyGuardError,
    _AWS_KEY_RE,
    _EMAIL_RE,
    _IPV4_RE,
    _PRIVATE_KEY_RE,
)

_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\\b(?:password|passwd|secret|api[_-]?key|access_token|token)\\b\\s*[:=]\\s*[^\\s,;\\x22\\x27&]{6,}"
)

ROOT = ensure_import_path()

from engine.detector import SigmaDetector  # noqa: E402
from engine.normalize import FORMATS, FORMAT_ALIASES, detect_format, normalize_file  # noqa: E402
from engine.realtime import find_rust_matcher  # noqa: E402

DEFAULT_RULES = ROOT / "rules" / "sigma"
DEFAULT_THRESHOLDS = ROOT / "config" / "thresholds.example.yaml"
DEFAULT_TARGET_LABEL = "Self-Operated Sample (Masked)"
LEGAL_DISCLAIMER = (
    "공식 포렌식·법률 자문 아님 · 자체 운영 점검 참고용 "
    "(법정 침해·유출 신고 의무는 운영자 본인에게 있음)"
)

ALLOWED_INPUT_SUFFIXES = {".jsonl", ".json", ".log", ".txt"}

# CTO / 비전문 개발자용 보안 코드 -> 평문 1줄 번역 사전 (Single Source of Truth)
RULE_PLAIN_TRANSLATIONS: dict[str, dict[str, str]] = {
    "R01": {
        "ko": "짧은 시간 내 다수 셸 명령 연속 실행(자동화 침투 의심)",
        "en": "Burst shell command execution",
        "check": "해당 시각 SSH/컨테이너 셸 세션과 배포 자동화 작업 여부 확인",
    },
    "R02": {
        "ko": "반복 로그인 실패 또는 계정 대입(브루트포스·스프레이) 의심",
        "en": "Repeated login failure / credential spray",
        "check": "인증 로그에서 대상 계정 잠금·MFA 적용 및 방화벽 차단 정책 확인",
    },
    "R03": {
        "ko": "단시간 다수 웹 경로 탐색(404 스캐너·퍼징) 의심",
        "en": "Web path fuzzing / scanner burst",
        "check": "리버스 프록시 404 급증 경로 확인 및 정상 QA/헬스체크 여부 구분",
    },
    "R04": {
        "ko": "시스템·네트워크 정보 연속 수집(정찰 체인) 의심",
        "en": "Host/network discovery command chain",
        "check": "호스트 정찰 명령(whoami/id/route 등) 실행 프로세스·부모 PID 점검",
    },
    "R05": {
        "ko": "비인가 LLM API 도메인 DNS 질의(AI 기반 자동화 의심)",
        "en": "Unapproved LLM API DNS query",
        "check": "서버 내부에서 외부 LLM API 호출이 승인된 서비스인지 확인",
    },
    "R06": {
        "ko": "공격·스캔 도구 User-Agent(sqlmap/nuclei 등) 탐지",
        "en": "Offensive security scanner User-Agent",
        "check": "WAF/프록시 접근 로그에서 해당 요청의 응답 코드(200 여부) 점검",
    },
    "R07": {
        "ko": "자격증명·비밀파일(/etc/shadow·키덤프) 접근 시도 의심",
        "en": "Credential dump / sensitive file access",
        "check": "즉시 해당 호스트의 권한 상승 흔적 및 비밀키 로테이션 필요 여부 점검",
    },
    "R08": {
        "ko": "단일 출발지에서 다수 내부 호스트로 원격 관리(SSH/RDP) 확산 의심",
        "en": "Remote admin lateral fan-out",
        "check": "내부 점프서버/배스천 정상 작업 여부 및 측면 이동 흔적 확인",
    },
    "R09": {
        "ko": "클라우드 API·시크릿 대량 열거(권한·비밀 조회) 의심",
        "en": "Cloud API / secret enumeration",
        "check": "CloudTrail/감사 로그에서 호출 IAM 주체와 최소권한 위반 여부 점검",
    },
    "R10": {
        "ko": "임시 디렉터리(/tmp) 대용량 압축 아카이브 생성(유출 준비 의심)",
        "en": "Temp directory archive staging",
        "check": "/tmp 및 /var/tmp 신규 압축 파일 생성 주체와 유출 경로 점검",
    },
    "R11": {
        "ko": "비정상 대용량 외부 데이터 전송(데이터 반출 의심)",
        "en": "Large outbound data transfer",
        "check": "아웃바운드 트래픽 목적지·정상 백업 작업 여부 및 DB 덤프 이력 확인",
    },
    "R12": {
        "ko": "클라우드 신규 계정·액세스 키·SSH 공개키 생성(지속성 확보 의심)",
        "en": "Cloud identity / key creation",
        "check": "신규 생성된 IAM 사용자·액세스 키의 승인 티켓 유무 즉시 확인",
    },
    "R13": {
        "ko": "관리자 권한 부여·정책 변경(권한 상승 의심)",
        "en": "Privilege escalation / policy modification",
        "check": "권한 변경 대상 계정과 변경 전후 정책 diff 즉시 검토",
    },
    "R14": {
        "ko": "ARTEX 계열 자동화 침투 아티팩트 문자열 탐지",
        "en": "ARTEX automation artifact string",
        "check": "탐지된 프로세스·파일 경로의 즉시 격리 검토(운영자 승인 후)",
    },
    "R15": {
        "ko": "외부 신뢰 관계(MSP·Cross-Account Role) 비정상 변경 의심",
        "en": "External trust / MSP anomaly",
        "check": "AssumeRole 신뢰 정책에 미인가 외부 계정 ID 포함 여부 확인",
    },
    "R17": {
        "ko": "웹 애플리케이션 프로세스의 하위 셸 실행(RCE 의심)",
        "en": "Webapp spawned child shell",
        "check": "웹서버 워커 하위 프로세스 트리 및 최근 업로드·패치 이력 확인",
    },
    "R18": {
        "ko": "시크릿 접근 직후 데이터베이스 대량 조회(민감정보 접근 의심)",
        "en": "Secret access followed by DB query",
        "check": "/app/.env 등 시크릿 접근 로그와 DB 슬로우/감사 쿼리 이력 점검",
    },
    "R19": {
        "ko": "웹루트에 새 스크립트·웹셸 또는 지속성(cron/SSH) 생성 의심",
        "en": "Webroot script / Linux persistence creation",
        "check": "웹루트 신규 파일과 crontab·~/.ssh/authorized_keys 변경 내역 확인",
    },
    "R20": {
        "ko": "내부 프록시·터널링(chisel/socat 등) 중계 의심",
        "en": "Internal proxy / tunnel relay",
        "check": "비인가 리버스 프록시 프로세스 및 내부 포트 포워딩 설정 확인",
    },
    "R21": {
        "ko": "다수 대상 병렬 자동화 팬아웃(LLM 에이전트형 탐색 의심)",
        "en": "Parallel automated fan-out",
        "check": "동시 다발 요청 출발지 및 내부 자산 스캔 여부 확인",
    },
    "R22": {
        "ko": "클라우드 원격 명령 실행(SSM/RunCommand 등) 오남용 의심",
        "en": "Cloud remote command execution abuse",
        "check": "원격 실행 명령 본문과 실행 주체 IAM 세션의 정상 승인 여부 확인",
    },
    "R23": {
        "ko": "Kubernetes 특권 컨테이너·CronJob·컨테이너 셸 이상 행위 의심",
        "en": "Kubelet / privileged container anomaly",
        "check": "클러스터 Audit 로그에서 특권 Pod·DaemonSet 생성 주체 점검",
    },
    "R24": {
        "ko": "AD 권한 상승 또는 보안 로그·방어 기능 무력화 시도 의심",
        "en": "AD privilege escalation / defense evasion",
        "check": "보안 에이전트·감사 로그 중단 여부 및 도메인 관리자 그룹 변경 확인",
    },
    "R25": {
        "ko": "SQL 인젝션·JNDI·LFI·응답 급증 등 웹 취약점 악용 의심",
        "en": "Web exploit (SQLi/JNDI/LFI/response spike)",
        "check": "해당 URI 엔드포인트 파라미터 검증 및 응답 본문 이상 유출 여부 점검",
    },
    "CORR-G04": {
        "ko": "클라우드 권한 상승 후 비밀 조회·원격 실행으로 이어진 복합 체인 의심",
        "en": "Correlated cloud escalation & secret/exec chain",
        "check": "IAM 정책 변경 주체·세션 토큰 무효화 검토 및 CloudTrail 1시간 이력 확인",
    },
    "CORR-R16": {
        "ko": "디셉션(허니팟) 경로 접촉과 연계된 침입 시도 확인",
        "en": "Deception decoy hit correlation",
        "check": "정상 사용자가 접근할 수 없는 디코이 경로 접근 경위 즉시 확인",
    },
    "AGENT-01": {
        "ko": "외부 콘텐츠 입력 직후 AI 에이전트가 미승인 민감 도구(변경·삭제·네트워크·시크릿)를 호출함 [실험]",
        "en": "Agent invoked unapproved sensitive tool after external content [experimental]",
        "check": "해당 에이전트 세션의 외부 입력 출처와 실행된 도구 승인 정책을 확인",
    },
    "AGENT-02": {
        "ko": "단일 AI 에이전트가 짧은 시간에 미승인 도구 호출을 비정상적으로 반복·폭주함 [실험]",
        "en": "Abnormal agent tool-call burst or repeated invocation [experimental]",
        "check": "에이전트 루프·폭주 원인과 도구 호출 상한(rate limit) 설정을 점검",
    },
    "AGENT-03": {
        "ko": "AI 에이전트가 자격증명·시크릿 접근 직후 외부 네트워크 도구를 연쇄 호출함 [실험]",
        "en": "Agent secret/credential access followed by outbound network call [experimental]",
        "check": "접근된 시크릿 회전 여부와 외부 전송 대상 호스트를 사람이 즉시 확인",
    },
    "AGENT-04": {
        "ko": "미승인 MCP 서버 연결 또는 연결된 MCP 서버의 도구 목록·설명 변경 감지 [실험]",
        "en": "Unapproved MCP server connection or tool definition mutation [experimental]",
        "check": "MCP 서버 허용 목록과 도구 정의 변경 이력을 검토하고 미승인 연결 차단 여부 결정",
    },
    "log_gap": {
        "ko": "로그 파이프라인 누락·파싱 실패(사각지대) 발생 — 해당 구간 추정 등급",
        "en": "Log pipeline gap (unparsed or dropped lines)",
        "check": "로그 수집기 포맷·버퍼 드롭·권한 설정을 점검해 사각지대 해소",
    },
}


# 예약 상관 슬롯(미구현): 현재 Python/Rust 엔진에서 실제 발화되는 상관 룰은 CORR-R16, CORR-G04 2종이다.
# CORR-G01/G02/G03/G05는 향후 Python·Rust 동등성 구현 시 활성화하며, 유령 라벨 혼선을 막기 위해
# RULE_PLAIN_TRANSLATIONS에서 제외했다.
RESERVED_CORRELATION_SLOTS: tuple[str, ...] = ("CORR-G01", "CORR-G02", "CORR-G03", "CORR-G05")


def translate_rule(rule_id: str) -> dict[str, str]:
    key = str(rule_id or "UNKNOWN").strip()
    if key in RULE_PLAIN_TRANSLATIONS:
        return dict(RULE_PLAIN_TRANSLATIONS[key])
    upper = key.upper()
    if upper in RULE_PLAIN_TRANSLATIONS:
        return dict(RULE_PLAIN_TRANSLATIONS[upper])
    if "LOG_GAP" in upper or "GAP" in upper:
        return dict(RULE_PLAIN_TRANSLATIONS["log_gap"])
    return {
        "ko": f"보안 시그널({key}) 탐지 — 운영자 확인 필요",
        "en": f"Security signal ({key}) detected",
        "check": "관련 시간대 원본 로그를 로컬에서 직접 확인(자동 차단 없음)",
    }


def _collect_input_files(input_path: Path) -> list[Path]:
    if not input_path.exists():
        raise FileNotFoundError(f"입력 경로를 찾을 수 없습니다: {input_path}")
    if input_path.is_file():
        return [input_path]
    files = [
        p
        for p in sorted(input_path.rglob("*"))
        if p.is_file() and p.suffix.lower() in ALLOWED_INPUT_SUFFIXES
    ]
    if not files:
        raise ValueError(f"분석할 로그 파일(.jsonl/.json/.log/.txt)이 없습니다: {input_path}")
    return files


def _is_already_normalized(path: Path) -> bool:
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            checked = 0
            matched = 0
            for raw in fh:
                line = raw.strip()
                if not line:
                    continue
                checked += 1
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    return False
                if isinstance(obj, dict) and "event_type" in obj:
                    matched += 1
                if checked >= 5:
                    break
            return checked > 0 and matched == checked
    except OSError:
        return False


def _scan_raw_privacy_counters(files: list[Path]) -> tuple[int, dict[str, int], set[str]]:
    """원본 로그를 메모리에서만 훑어 익명화 카운트와 금지 호스트 집합을 수집한다(출력 미기록)."""
    total_lines = 0
    counters = {
        "ipv4_patterns": 0,
        "email_patterns": 0,
        "secret_or_token_patterns": 0,
        "host_fields_masked": 0,
    }
    observed_hosts: set[str] = set()
    host_json_re = re.compile(r'"(?:host|hostname|domain|service|app)"\s*:\s*"([^"]{3,120})"')

    for f in files:
        with f.open("r", encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                line = raw.strip()
                if not line:
                    continue
                total_lines += 1
                counters["ipv4_patterns"] += len(_IPV4_RE.findall(line))
                counters["email_patterns"] += len(_EMAIL_RE.findall(line))
                sec_hits = (
                    len(_AWS_KEY_RE.findall(line))
                    + len(_BEARER_RE.findall(line))
                    + len(_SECRET_ASSIGN_RE.findall(line))
                    + len(_PRIVATE_KEY_RE.findall(line))
                )
                counters["secret_or_token_patterns"] += sec_hits
                for m in host_json_re.finditer(line):
                    val = m.group(1).strip()
                    if val and val.lower() not in {"localhost", "unknown", "none", "null"}:
                        counters["host_fields_masked"] += 1
                        if len(observed_hosts) < 50:
                            observed_hosts.add(val)
    return total_lines, counters, observed_hosts


def _normalize_all_files(
    files: list[Path],
    fmt: str,
) -> tuple[list[dict[str, Any]], int, int, list[str]]:
    events: list[dict[str, Any]] = []
    skipped_lines = 0
    formats_used: list[str] = []
    req_fmt = FORMAT_ALIASES.get(fmt.lower(), fmt.lower())

    for f in files:
        effective = req_fmt
        if effective == "auto":
            if _is_already_normalized(f):
                effective = "normalized"
            else:
                try:
                    effective = detect_format(f)
                except ValueError:
                    effective = "normalized"

        if effective not in formats_used:
            formats_used.append(effective)

        if effective == "normalized":
            with f.open("r", encoding="utf-8", errors="replace") as fh:
                for raw in fh:
                    s = raw.strip()
                    if not s:
                        continue
                    try:
                        obj = json.loads(s)
                        if isinstance(obj, dict):
                            events.append(obj)
                        else:
                            skipped_lines += 1
                    except json.JSONDecodeError:
                        skipped_lines += 1
        elif effective in FORMATS:
            res = normalize_file(f, effective)
            events.extend(res.events)
            skipped_lines += int(res.skipped_records)
        else:
            raise ValueError(f"지원하지 않는 입력 형식입니다: {fmt!r}")

    return events, skipped_lines, len(files), formats_used


def _run_detection(
    events: list[dict[str, Any]],
    *,
    rules_dir: Path,
    thresholds_path: Path,
    engine: str = "auto",
) -> tuple[list[dict[str, Any]], str]:
    if not events:
        return [], "none"

    rust_bin = find_rust_matcher(ROOT) if engine in {"auto", "rust"} else None
    if rust_bin is not None:
        with tempfile.TemporaryDirectory(prefix="artex-audit-once-") as tmp:
            tmp_dir = Path(tmp)
            ev_path = tmp_dir / "events.jsonl"
            out_path = tmp_dir / "report.json"
            with ev_path.open("w", encoding="utf-8") as fh:
                for ev in events:
                    fh.write(json.dumps(ev, ensure_ascii=False) + "\n")
            cmd = [
                str(rust_bin),
                "match",
                "--rules",
                str(rules_dir),
                "--events",
                str(ev_path),
                "--thresholds",
                str(thresholds_path),
                "--out",
                str(out_path),
            ]
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=120,
            )
            if proc.returncode == 0 and out_path.exists():
                doc = json.loads(out_path.read_text(encoding="utf-8"))
                return list(doc.get("alerts") or []), "rust:artex-log-matcher"
            if engine == "rust":
                raise RuntimeError(f"artex-log-matcher 실행 실패: {proc.stderr.strip()}")

    detector = SigmaDetector(rules_dir, thresholds_path)
    raw_alerts = detector.evaluate_events(events)
    alerts = [a.to_dict() if hasattr(a, "to_dict") else dict(a) for a in raw_alerts]
    return alerts, "python:sigma-detector"


def _build_checklist(top_signals: list[dict[str, Any]], log_gap_count: int) -> list[str]:
    items: list[str] = []
    for sig in top_signals:
        chk = sig.get("recommended_check")
        if chk and chk not in items:
            items.append(f"[{sig['rule_id']}] {chk}")
        if len(items) >= 3:
            break
    if log_gap_count > 0 and len(items) < 3:
        items.append(
            f"[log_gap] 미파싱/누락 로그 {log_gap_count}건의 포맷과 로그 수집기 버퍼 설정을 점검하세요."
        )
    defaults = [
        "[기본 점검 1] 리버스 프록시·SSH 인증 로그 보존 기간과 타임스탬프(UTC/KST) 일관성을 확인하세요.",
        "[기본 점검 2] 관리자 계정 MFA 적용 및 불필요한 공개 포트 노출 여부를 월 1회 점검하세요.",
        "[기본 점검 3] 지속 모니터링이 필요하면 14일 Shadow Mode(로컬 루프백 전용, 외부 전송 0B)로 오탐 기준선을 확보하세요.",
    ]
    for d in defaults:
        if len(items) >= 3:
            break
        items.append(d)
    return items[:3]


def verify_zero_leakage(text: str, observed_hosts: set[str] | None = None) -> list[str]:
    """최종 출력물(JSON/HTML)에 평문 IP·이메일·시크릿·원본 호스트명이 0건인지 검증한다."""
    violations: list[str] = []
    if _IPV4_RE.search(text):
        violations.append("plaintext_ipv4_detected")
    if _EMAIL_RE.search(text):
        violations.append("plaintext_email_detected")
    if _AWS_KEY_RE.search(text):
        violations.append("aws_access_key_detected")
    if _PRIVATE_KEY_RE.search(text):
        violations.append("private_key_detected")
    if _BEARER_RE.search(text):
        violations.append("bearer_token_detected")
    if observed_hosts:
        low = text.lower()
        for h in observed_hosts:
            if len(h) >= 4 and h.lower() in low:
                violations.append("raw_host_or_service_name_detected")
                break
    return violations


def _aggregate_asn_in_memory(
    events: list[dict[str, Any]],
    asn_db_path: Path,
) -> dict[str, Any]:
    """오프라인 ASN CSV로 이벤트 출발지 IP를 메모리에서만 조회·집계한다(평문 IP 0건)."""
    from .asn_lookup import AsnLookup

    lookup = AsnLookup.from_csv(asn_db_path)
    matched = 0
    unmatched = 0
    counts: dict[tuple[str, str, str], int] = {}
    for ev in events:
        raw_ip = str(ev.get("src_ip") or ev.get("client_ip") or ev.get("source_ip") or "").strip()
        if not raw_ip:
            continue
        rec = lookup.lookup(raw_ip)
        if rec is None:
            unmatched += 1
            continue
        matched += 1
        key = (rec.src_asn, rec.src_asn_org, rec.src_country)
        counts[key] = counts.get(key, 0) + 1
    top = [
        {
            "src_asn": k[0],
            "src_asn_org": k[1],
            "src_country": k[2],
            "count": v,
        }
        for k, v in sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:10]
    ]
    return {
        "enabled": True,
        "db_entries": lookup.entry_count,
        "matched_events": matched,
        "unmatched_events": unmatched,
        "top_asns": top,
    }


def run_audit_once(
    input_path: Path,
    *,
    fmt: str = "auto",
    out_html: Path | None = None,
    out_json: Path | None = None,
    target_label: str = DEFAULT_TARGET_LABEL,
    rules_dir: Path = DEFAULT_RULES,
    thresholds_path: Path = DEFAULT_THRESHOLDS,
    engine: str = "auto",
    asn_db_path: Path | None = None,
    show_standards: bool = False,
) -> dict[str, Any]:
    """오프라인 단발 로컬 진단을 수행하고 익명 집계 JSON + A4 1장 HTML 리포트를 생성한다."""
    files = _collect_input_files(input_path)
    total_lines, privacy_counters, observed_hosts = _scan_raw_privacy_counters(files)
    events, skipped_lines, file_count, formats_used = _normalize_all_files(files, fmt)
    asn_summary: dict[str, Any] | None = (
        _aggregate_asn_in_memory(events, Path(asn_db_path)) if asn_db_path is not None else None
    )
    alerts, engine_used = _run_detection(
        events,
        rules_dir=rules_dir,
        thresholds_path=thresholds_path,
        engine=engine,
    )

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    by_rule: dict[str, dict[str, Any]] = {}
    log_gap_alerts = 0
    for a in alerts:
        sev = str(a.get("severity") or a.get("level") or "medium").lower()
        if sev not in sev_counts:
            sev = "informational"
        sev_counts[sev] += 1
        rid = str(a.get("rule_id") or "UNKNOWN").upper()
        if "LOG_GAP" in rid or a.get("log_gap"):
            log_gap_alerts += 1
        entry = by_rule.setdefault(
            rid,
            {"rule_id": rid, "severity": sev, "count": 0},
        )
        entry["count"] += 1
        rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
        if rank.get(sev, 0) > rank.get(entry["severity"], 0):
            entry["severity"] = sev

    log_gap_count = skipped_lines + log_gap_alerts
    denom = max(total_lines, len(events) + skipped_lines, 1)
    log_gap_ratio_pct = round((log_gap_count / denom) * 100.0, 2)

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
    sorted_rules = sorted(
        by_rule.values(),
        key=lambda x: (-sev_rank.get(x["severity"], 0), -x["count"], x["rule_id"]),
    )
    standards_reg: dict[str, dict[str, list[str]]] = {}
    standards_notice: str | None = None
    if show_standards:
        from .standards import NON_CERTIFICATION_NOTICE, load_all_rule_standards
        standards_reg = load_all_rule_standards(Path(rules_dir))
        standards_notice = NON_CERTIFICATION_NOTICE

    top_signals: list[dict[str, Any]] = []
    for item in sorted_rules[:5]:
        tr = translate_rule(item["rule_id"])
        sig_entry: dict[str, Any] = {
            "rule_id": item["rule_id"],
            "severity": item["severity"],
            "count": item["count"],
            "plain_ko": tr["ko"],
            "plain_en": tr["en"],
            "recommended_check": tr["check"],
        }
        if show_standards and item["rule_id"] in standards_reg:
            sig_entry["standards"] = standards_reg[item["rule_id"]]
        top_signals.append(sig_entry)

    high_or_critical = sev_counts["critical"] + sev_counts["high"]
    review_or_fp_candidates = sev_counts["medium"] + sev_counts["low"]
    checklist_3 = _build_checklist(top_signals, log_gap_count)

    now_utc = dt.datetime.now(dt.timezone.utc)
    now_kst = now_utc.astimezone(dt.timezone(dt.timedelta(hours=9)))

    report: dict[str, Any] = {
        "schema_version": "artex.health_check.v1",
        "tool_version": __version__,
        "target_label": target_label,
        "generated_at_utc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "generated_at_kst": now_kst.strftime("%Y-%m-%d %H:%M:%S KST"),
        "execution_mode": "READ-ONLY / OFFLINE",
        "outbound_bytes": 0,
        "production_impact_count": 0,
        "auto_action_disabled": True,
        "engine_used": engine_used,
        "files_analyzed": file_count,
        "formats_detected": formats_used,
        "metrics": {
            "total_lines": total_lines,
            "parsed_events": len(events),
            "total_alerts": len(alerts),
            "high_or_critical_count": high_or_critical,
            "severity_counts": sev_counts,
            "log_gap_count": log_gap_count,
            "log_gap_ratio_pct": log_gap_ratio_pct,
            "review_or_fp_candidates": review_or_fp_candidates,
        },
        "status_badge": "주요 이상 없음" if high_or_critical == 0 else f"확인 필요 ({high_or_critical}건)",
        "top_signals": top_signals,
        "checklist_3": checklist_3,
        "anonymization": {
            "plaintext_ip_in_output": 0,
            "verified_pass": True,
            "patterns_masked_or_excluded": privacy_counters,
            "diff_preview": [
                {
                    "field": "IPv4 / 출발지 주소",
                    "measured_count": int(privacy_counters.get("ipv4_patterns", 0)),
                    "measured_status": (
                        f"실측 감지 {int(privacy_counters.get('ipv4_patterns', 0)):,}건 · "
                        "치환 형식 198.51.100.x · 평문 0건 PASS"
                    ),
                    "after_output": "198.51.100.x (익명화 · 출력 미포함)",
                },
                {
                    "field": "호스트명 / 도메인",
                    "measured_count": int(privacy_counters.get("host_fields_masked", 0)),
                    "measured_status": (
                        f"실측 {int(privacy_counters.get('host_fields_masked', 0)):,}건 마스킹 제외 · HOST-01"
                        if int(privacy_counters.get("host_fields_masked", 0)) > 0
                        else "실측 감지 0건 · 미검출 PASS"
                    ),
                    "after_output": "HOST-01 (익명화 · 출력 미포함)",
                },
                {
                    "field": "이메일 / 인증 토큰",
                    "measured_count": int(privacy_counters.get("email_patterns", 0))
                    + int(privacy_counters.get("secret_or_token_patterns", 0)),
                    "measured_status": (
                        "실측 감지 "
                        f"{int(privacy_counters.get('email_patterns', 0)) + int(privacy_counters.get('secret_or_token_patterns', 0)):,}건 · "
                        + (
                            "완전 제거 · 평문 0건 PASS"
                            if int(privacy_counters.get("email_patterns", 0))
                            + int(privacy_counters.get("secret_or_token_patterns", 0))
                            > 0
                            else "미검출 PASS"
                        )
                    ),
                    "after_output": "[REDACTED] (완전 제거)",
                },
            ],
        },
        "legal_disclaimer": LEGAL_DISCLAIMER,
    }
    if asn_summary is not None:
        report["asn_summary"] = asn_summary
    if show_standards and standards_notice is not None:
        report["show_standards"] = True
        report["standards_notice"] = standards_notice

    json_text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    json_violations = verify_zero_leakage(json_text, observed_hosts)
    if json_violations:
        raise PrivacyGuardError(f"익명화 JSON 출력 검증 실패: {', '.join(json_violations)}")

    html_text = render_health_report_html(report)
    html_violations = verify_zero_leakage(html_text, observed_hosts)
    if html_violations:
        raise PrivacyGuardError(f"익명화 HTML 출력 검증 실패: {', '.join(html_violations)}")

    if out_json is not None:
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json_text, encoding="utf-8")

    if out_html is not None:
        out_html.parent.mkdir(parents=True, exist_ok=True)
        out_html.write_text(html_text, encoding="utf-8")

    return report


def render_health_report_html(report: dict[str, Any]) -> str:
    """외부 CDN 0건, A4 1장 PDF 인쇄 최적화, 라이트/다크 대응 단일 HTML 리포트를 생성한다."""
    e = html.escape
    m = report["metrics"]
    sev = m["severity_counts"]
    anon = report["anonymization"]
    counts = anon["patterns_masked_or_excluded"]
    top_signals = report["top_signals"]
    checklist = report["checklist_3"]
    norm_pct = (100.0 * m["parsed_events"] / m["total_lines"]) if m["total_lines"] else 100.0
    norm_pct = min(norm_pct, 100.0)

    if m["high_or_critical_count"] == 0:
        signal_badge_html = '<span class="badge ok">14일/단발 주요 이상 없음 · HIGH/CRITICAL 0건</span>'
    else:
        signal_badge_html = (
            f'<span class="badge warn">HIGH/CRITICAL {m["high_or_critical_count"]}건 · 운영자 확인 필요</span>'
        )

    if top_signals:
        rows_html = []
        for sig in top_signals:
            sev_cls = e(sig["severity"])
            std_html = ""
            if report.get("show_standards") and isinstance(sig.get("standards"), dict):
                pills: list[str] = []
                for asi in sig["standards"].get("owasp_agentic", []):
                    pills.append(f'<span class="std-pill">OWASP {e(str(asi))}</span>')
                for cwe in sig["standards"].get("cwe", []):
                    pills.append(f'<span class="std-pill">{e(str(cwe))}</span>')
                for cre in sig["standards"].get("opencre_ref", []):
                    pills.append(f'<span class="std-pill">CRE {e(str(cre))}</span>')
                if pills:
                    std_html = '<div class="std-tags mono">' + "".join(pills) + "</div>"
            rows_html.append(
                "<tr>"
                f'<td class="mono"><strong>{e(sig["rule_id"])}</strong></td>'
                f'<td><span class="sev {sev_cls}">{e(sig["severity"].upper())}</span></td>'
                f'<td class="mono num">{sig["count"]}</td>'
                f'<td><div>{e(sig["plain_ko"])}</div><div class="sub">{e(sig["plain_en"])}</div>{std_html}</td>'
                "</tr>"
            )
        signals_block = (
            '<table class="tbl"><thead><tr>'
            "<th>룰 코드</th><th>등급</th><th class='num'>건수</th><th>평문 요약 (CTO 브리핑)</th>"
            "</tr></thead><tbody>"
            + "".join(rows_html)
            + "</tbody></table>"
        )
    else:
        signals_block = (
            '<div class="empty-ok">'
            "<strong>탐지된 이상 징후가 없습니다 (0건).</strong> "
            "입력 로그 전체가 오프라인으로 정상 분석되었으며, 아래 기본 운영 점검 3줄만 확인하시면 됩니다."
            "</div>"
        )

    standards_notice_html = ""
    if report.get("show_standards") and report.get("standards_notice"):
        standards_notice_html = (
            f'<div class="std-notice">{e(str(report["standards_notice"]))}</div>'
        )

    asn_section_html = ""
    asn_data = report.get("asn_summary")
    if isinstance(asn_data, dict) and asn_data.get("top_asns"):
        asn_rows = []
        for row in asn_data["top_asns"][:8]:
            asn_rows.append(
                "<tr>"
                f'<td class="mono"><strong>{e(str(row.get("src_asn") or "-"))}</strong></td>'
                f'<td>{e(str(row.get("src_asn_org") or "-"))}</td>'
                f'<td class="mono">{e(str(row.get("src_country") or "-"))}</td>'
                f'<td class="mono num">{int(row.get("count") or 0):,}</td>'
                "</tr>"
            )
        asn_section_html = (
            "<section>"
            "<h2>"
            "<span>출발지 ASN 요약 (선택형 오프라인 조회)</span>"
            f'<span class="badge ok mono">매칭 {int(asn_data.get("matched_events") or 0):,}건 · 평문 IP 0건</span>'
            "</h2>"
            '<table class="tbl"><thead><tr>'
            "<th>ASN</th><th>조직 (Org)</th><th>국가</th><th class='num'>건수</th>"
            "</tr></thead><tbody>"
            + "".join(asn_rows)
            + "</tbody></table>"
            '<div class="std-notice">오프라인 로컬 ASN CSV 메모리 조회 참고 정보이며, 평문 IP는 저장·출력되지 않습니다.</div>'
            "</section>"
        )

    checklist_html = "".join(f"<li>{e(item)}</li>" for item in checklist)

    diff_rows = []
    for row in anon["diff_preview"]:
        diff_rows.append(
            "<tr>"
            f'<td><strong>{e(row["field"])}</strong></td>'
            f'<td class="mono measured">{e(row.get("measured_status") or row.get("before_pattern") or "")}</td>'
            f'<td class="mono ok-txt">{e(row["after_output"])}</td>'
            "</tr>"
        )
    diff_html = "".join(diff_rows)

    return f"""<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ARTEX Shield Security Health Check</title>
<style>
:root {{
  --bg:#f8fafc; --card:#ffffff; --ink:#0f172a; --sub:#475569; --line:#cbd5e1;
  --accent:#1d4ed8; --ok:#15803d; --ok-bg:#dcfce7; --warn:#b91c1c; --warn-bg:#fee2e2;
  --med:#b45309; --med-bg:#fef3c7; --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
}}
@media (prefers-color-scheme: dark) {{
  :root {{
    --bg:#0b0f17; --card:#111827; --ink:#f8fafc; --sub:#94a3b8; --line:#263042;
    --accent:#60a5fa; --ok:#86efac; --ok-bg:#052e16; --warn:#fca5a5; --warn-bg:#450a0a;
    --med:#fcd34d; --med-bg:#451a03;
  }}
}}
* {{ box-sizing:border-box; }}
body {{
  margin:0; padding:18px; background:var(--bg); color:var(--ink);
  font-family:system-ui,-apple-system,"Apple SD Gothic Neo","Malgun Gothic","Noto Sans KR",sans-serif;
  font-size:13px; line-height:1.45;
}}
.page {{
  max-width:840px; margin:0 auto; background:var(--card);
  border:1px solid var(--line); border-radius:8px; padding:18px 20px;
}}
.mono {{ font-family:var(--mono); font-variant-numeric:tabular-nums; }}
.header {{
  display:flex; justify-content:space-between; align-items:flex-start; gap:12px; flex-wrap:wrap;
  border-bottom:2px solid var(--line); padding-bottom:10px; margin-bottom:12px;
}}
h1 {{ margin:0 0 4px 0; font-size:18px; letter-spacing:-0.2px; }}
.meta {{ font-size:11.5px; color:var(--sub); white-space:nowrap; }}
.header > div:first-child {{ flex:1 1 auto; min-width:0; }}
.meta .nw {{ white-space:nowrap; }}
.measured {{ font-weight:600; }}
.stamp {{
  border:1px solid var(--ok); background:var(--ok-bg); color:var(--ok);
  padding:5px 9px; border-radius:5px; font-size:11px; font-weight:700; white-space:nowrap;
}}
.kpis {{
  display:grid; grid-template-columns:repeat(3,1fr); gap:10px; margin-bottom:12px;
}}
.kpi {{
  border:1px solid var(--line); border-radius:6px; padding:10px 12px;
}}
.kpi .lbl {{ font-size:11px; color:var(--sub); margin-bottom:4px; }}
.kpi .val {{ font-size:20px; font-weight:800; }}
.kpi .det {{ font-size:11px; color:var(--sub); margin-top:3px; }}
section {{ margin-bottom:12px; }}
h2 {{
  margin:0 0 6px 0; font-size:13.5px; display:flex; align-items:center;
  justify-content:space-between; gap:8px; flex-wrap:wrap;
}}
.badge {{
  font-size:11px; font-weight:700; padding:2px 8px; border-radius:4px;
}}
.badge.ok {{ background:var(--ok-bg); color:var(--ok); border:1px solid var(--ok); }}
.badge.warn {{ background:var(--warn-bg); color:var(--warn); border:1px solid var(--warn); }}
.tbl {{ width:100%; border-collapse:collapse; font-size:12px; }}
.tbl th,.tbl td {{ border:1px solid var(--line); padding:5px 8px; text-align:left; vertical-align:top; }}
.tbl th {{ font-size:11px; color:var(--sub); }}
.num {{ text-align:right !important; }}
.sub {{ font-size:11px; color:var(--sub); }}
.sev {{ font-size:10.5px; font-weight:700; padding:1px 6px; border-radius:3px; }}
.sev.critical,.sev.high {{ background:var(--warn-bg); color:var(--warn); }}
.std-tags {{ display:flex; flex-wrap:wrap; gap:4px; margin-top:4px; }}
.std-pill {{ font-size:10px; padding:1px 5px; border-radius:3px; border:1px solid var(--line); color:var(--sub); background:var(--bg); }}
.std-notice {{ margin-top:5px; font-size:11px; color:var(--sub); }}
.sev.medium {{ background:var(--med-bg); color:var(--med); }}
.sev.low,.sev.informational {{ background:var(--ok-bg); color:var(--ok); }}
.empty-ok {{
  border:1px solid var(--ok); background:var(--ok-bg); color:var(--ok);
  padding:8px 10px; border-radius:6px; font-size:12px;
}}
.checklist {{ margin:6px 0 0 0; padding-left:18px; font-size:12px; }}
.checklist li {{ margin-bottom:3px; }}
.anon-bar {{
  display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap;
  margin-bottom:6px; font-size:11.5px; color:var(--sub);
}}
.muted {{ color:var(--sub); }}
.ok-txt {{ color:var(--ok); font-weight:600; }}
footer {{
  margin-top:10px; padding-top:8px; border-top:1px solid var(--line);
  font-size:11px; color:var(--sub); display:flex; justify-content:space-between; gap:8px; flex-wrap:wrap;
}}
@page {{ size:A4 portrait; margin:10mm; }}
@media print {{
  body {{ background:#ffffff !important; color:#0f172a !important; padding:0; }}
  .page {{ border:none; border-radius:0; padding:0; max-width:none; background:#ffffff !important; }}
  :root {{
    --bg:#ffffff; --card:#ffffff; --ink:#0f172a; --sub:#475569; --line:#cbd5e1;
    --ok:#15803d; --ok-bg:#f0fdf4; --warn:#b91c1c; --warn-bg:#fef2f2;
    --med:#b45309; --med-bg:#fffbeb;
  }}
}}
</style>
</head>
<body>
<main class="page">
  <header class="header">
    <div>
      <h1>ARTEX Shield Security Health Check</h1>
      <div class="meta mono">
        <span class="nw">대상: {e(report["target_label"])}</span> ·
        <span class="nw">분석 시각: {e(report["generated_at_kst"])}</span> ·
        <span class="nw">감시 {m["total_lines"]:,}줄 (정규화 {norm_pct:.0f}%) · 엔진 {e(report["engine_used"])}</span>
      </div>
    </div>
    <div class="stamp mono">외부 전송 0B · 프로덕션 영향 0건 (READ-ONLY / OFFLINE)</div>
  </header>

  <section class="kpis" aria-label="핵심 지표 3칸">
    <div class="kpi">
      <div class="lbl">① 탐지 이상 징후 (CRIT / HIGH / MED)</div>
      <div class="val mono">{sev["critical"]} / {sev["high"]} / {sev["medium"]}</div>
      <div class="det">총 경보 {m["total_alerts"]}건 · 자동 차단 OFF (HITL)</div>
    </div>
    <div class="kpi">
      <div class="lbl">② 로그 사각지대 (log_gap 비율)</div>
      <div class="val mono">{m["log_gap_ratio_pct"]:.2f}%</div>
      <div class="det">누락·미파싱 {m["log_gap_count"]:,}건 / 전체 {m["total_lines"]:,}줄</div>
    </div>
    <div class="kpi">
      <div class="lbl">③ 확인 필요 / 오탐 후보</div>
      <div class="val mono">{m["review_or_fp_candidates"]}건</div>
      <div class="det">MEDIUM·LOW 우선 검토 대상</div>
    </div>
  </section>

  <section>
    <h2>
      <span>Top 시그널 &amp; CTO 평문 3줄 점검 체크리스트</span>
      {signal_badge_html}
    </h2>
    {signals_block}
    {standards_notice_html}
    <ol class="checklist">
      {checklist_html}
    </ol>
  </section>
  {asn_section_html}

  <section>
    <h2>
      <span>익명화 Diff 미리보기 (공유 전 프라이버시 확인)</span>
      <span class="badge ok mono">최종 출력물 평문 IP 0건 검증 PASS</span>
    </h2>
    <div class="anon-bar mono">
      <span>
        원본 로그 제외·치환 감지: IPv4 {counts["ipv4_patterns"]:,}건 · 호스트 필드 {counts["host_fields_masked"]:,}건 ·
        이메일 {counts["email_patterns"]:,}건 · 토큰/시크릿 {counts["secret_or_token_patterns"]:,}건
      </span>
      <span>출력물 포함 원본 로그: 0줄</span>
    </div>
    <table class="tbl">
      <thead>
        <tr><th>민감 항목</th><th>이번 실행 실측 (원본은 로컬 메모리에서만 처리)</th><th>최종 리포트/JSON 출력</th></tr>
      </thead>
      <tbody>
        {diff_html}
      </tbody>
    </table>
  </section>

  <footer>
    <span>{e(report["legal_disclaimer"])}</span>
    <span class="mono">ARTEX Defense Suite v{e(report["tool_version"])} · 단발 실행: docker run --rm (종료 즉시 자동 삭제) · 상시 섀도: docker compose down -v (흔적 0 삭제)</span>
  </footer>
</main>
</body>
</html>
"""
