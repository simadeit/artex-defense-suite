"""ARTEX-Shield 6단계 피해규모 자동 추정 엔진 (제안서 3장 구현).

기능:
1. 최초 침해 시점 및 침해 계정 추적
2. 영향 자산·테이블·반환 행 수 집계
3. 증거 수준(기술 로그상 확정(법적 확정 아님) / 추정 / 미확인) 명시적 구분
4. T+1h / T+24h / T+72h 3점 구간 리포트 생성
5. 법정 신고·통지 요건 판단 보조 체크리스트 출력
   - 개인정보 보호법 제34조 제2항(유출 가능성 통지) 및 정보통신망법 이용자 통지 포함
   - 모든 법적 항목에 [외부 변호사 최종 확인 필요] 표시
   - 과징금·손해배상액 산출 금지(공란 유지)
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable

LEGAL_REVIEW_TAG = "[외부 변호사 최종 확인 필요]"
# 법무 권고: "확정"은 기술 로그 기준일 뿐 법적 확정이 아님을 명시한다.
EVIDENCE_CONFIRMED_TECHNICAL = "기술 로그상 확정(법적 확정 아님)"


@dataclass
class DamageReport:
    earliest_compromise_at: str | None
    compromised_accounts: list[str]
    affected_hosts: list[str]
    affected_tables: dict[str, int]
    confirmed_rows_exposed: int
    estimated_rows_upper_bound: int
    evidence_level: str  # 기술 로그상 확정(법적 확정 아님) | 추정 | 미확인
    three_point_estimates: dict[str, dict[str, Any]]
    legal_notification_checklist: list[dict[str, str]]
    regulatory_fine_estimate: str  # 항상 공란("") 유지
    log_continuity_warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "earliest_compromise_at": self.earliest_compromise_at,
            "compromised_accounts": self.compromised_accounts,
            "affected_hosts": self.affected_hosts,
            "affected_tables": self.affected_tables,
            "confirmed_rows_exposed": self.confirmed_rows_exposed,
            "estimated_rows_upper_bound": self.estimated_rows_upper_bound,
            "evidence_level": self.evidence_level,
            "three_point_estimates": self.three_point_estimates,
            "legal_notification_checklist": self.legal_notification_checklist,
            "regulatory_fine_estimate": self.regulatory_fine_estimate,
            "log_continuity_warnings": self.log_continuity_warnings,
            "disclaimer": f"{LEGAL_REVIEW_TAG} 본 리포트는 로그 기반 기술적 피해규모 추정치이며, 법률 판단·과징금 산정을 대체하지 않습니다.",
        }


def _parse_iso_utc(ts: str) -> datetime | None:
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
    return dt.astimezone(timezone.utc)


def _is_explicitly_benign(ev: dict[str, Any]) -> bool:
    if ev.get("is_benign") is True:
        return True
    if str(ev.get("query_type", "")).lower() == "health_check":
        return True
    if str(ev.get("action", "")).lower() == "health_check":
        return True
    return False


def estimate_damage(events: Iterable[dict[str, Any]]) -> DamageReport:
    """웹·인증·DB 감사·동서 프록시 JSONL 이벤트를 집계해 6단계 피해 추정 리포트를 생성한다."""
    event_list = list(events)
    timestamps: list[str] = []
    parsed_timestamps: list[tuple[datetime, str]] = []
    log_continuity_warnings: list[str] = []
    has_log_gap = False
    compromised_accounts: set[str] = set()
    affected_hosts: set[str] = set()
    affected_tables: dict[str, int] = defaultdict(int)
    confirmed_rows = 0
    has_db_audit = False
    has_proxy_or_egress = False
    has_sensitive_columns = False

    compromise_event_types = {
        "process_creation",
        "secret_file_read",
        "db_audit",
        "file_write",
        "proxy_listener",
        "peer_egress_relay",
        "network_transfer",
        "privilege_change",
    }

    for ev in event_list:
        etype = str(ev.get("event_type", ""))
        ts = str(ev.get("timestamp", ""))
        host = str(ev.get("host", ""))
        account = str(ev.get("account", ev.get("user", "")))

        if etype == "log_gap" or ev.get("log_gap") is True:
            has_log_gap = True
            log_continuity_warnings.append(f"로그 연속성 누락 이벤트 감지({host or 'unknown'})")
            continue

        if _is_explicitly_benign(ev):
            continue

        if etype in compromise_event_types:
            if ts:
                timestamps.append(ts)
                parsed = _parse_iso_utc(ts)
                if parsed is not None:
                    parsed_timestamps.append((parsed, ts))
                else:
                    has_log_gap = True
                    log_continuity_warnings.append(f"비표준 타임스탬프 감지({etype}): {ts}")
            else:
                has_log_gap = True
                log_continuity_warnings.append(f"타임스탬프 누락 이벤트 감지({etype})")
            if host:
                affected_hosts.add(host)
            if account:
                compromised_accounts.add(account)

        if etype == "db_audit":
            has_db_audit = True
            table = str(ev.get("table", "unknown_table"))
            rows = int(ev.get("rows_returned", 0))
            affected_tables[table] += rows
            confirmed_rows += rows
            if ev.get("contains_pii") is True:
                has_sensitive_columns = True

        if etype in ("peer_egress_relay", "network_transfer"):
            has_proxy_or_egress = True

    if parsed_timestamps:
        earliest = min(parsed_timestamps, key=lambda pair: pair[0])[1]
    else:
        earliest = min(timestamps) if timestamps else None

    # 증거 수준 분류 (기술 로그상 확정(법적 확정 아님) / 추정 / 미확인)
    if has_db_audit and confirmed_rows > 0 and has_proxy_or_egress and not has_log_gap:
        evidence_level = EVIDENCE_CONFIRMED_TECHNICAL
        upper_bound = int(confirmed_rows * 1.2)
    elif has_db_audit and confirmed_rows > 0 and has_proxy_or_egress and has_log_gap:
        evidence_level = "추정"
        upper_bound = int(confirmed_rows * 1.5)
        log_continuity_warnings.append("로그 연속성 누락으로 증거 수준을 '추정'으로 자동 하향함")
    elif has_db_audit and confirmed_rows > 0:
        evidence_level = "추정"
        upper_bound = int(confirmed_rows * 1.5)
    elif affected_hosts:
        evidence_level = "미확인"
        upper_bound = 0
    else:
        evidence_level = "미확인"
        upper_bound = 0

    three_point = {
        "T+1h": {
            "stage": "초동 잠정 구간 (1시간 이내)",
            "evidence_level": "추정" if confirmed_rows > 0 else "미확인",
            "rows_range": [confirmed_rows, upper_bound],
            "focus": "최초 침해 시점·침해 계정·영향 호스트 격리 대상 식별 및 WORM 증거 확보",
        },
        "T+24h": {
            "stage": "1차 검증 구간 (24시간 이내)",
            "evidence_level": evidence_level,
            "rows_range": [confirmed_rows, upper_bound],
            "focus": "DB 감사 로그·동서 프록시 릴레이 교차 대조 및 초기 신고·통지 요건 법무 검토 착수",
        },
        "T+72h": {
            "stage": "정밀 정산 구간 (72시간 이내)",
            "evidence_level": evidence_level,
            "rows_range": [confirmed_rows, upper_bound],
            "focus": "테이블·정보주체 중복 제거, 유출 확정/가능성 범위 최종 확정 및 관계 기관·이용자 통지안 확정",
        },
    }

    legal_checklist = [
        {
            "item": "정보통신망법 제48조의3 제1항 침해사고 신고 요건 확인 (알게 된 때부터 24시간 이내, 과학기술정보통신부장관 또는 KISA)",
            "status": f"검토 필요 {LEGAL_REVIEW_TAG}",
            "note": (
                "알게 된 때부터 24시간 이내(과기정통부장관 또는 KISA) 신고 대상 여부 확인. "
                "① 제2조 제3호 '정보통신서비스 제공자'(전기통신사업자 및 영리 목적 제공·매개자) 해당 여부 확인, "
                "② 다른 법률에 따라 침해사고의 통지·신고를 한 경우 신고한 것으로 보는 의제 규정(후단) 해당 여부 확인"
            ),
        },
        {
            "item": "개인정보 보호법 제34조 제1항(통지)·제4항(신고), 시행령 제39조·제40조(72시간 이내)",
            "status": f"검토 필요 ({'PII 테이블 접근 확인' if has_sensitive_columns else 'PII 포함 여부 재확인'}) {LEGAL_REVIEW_TAG}",
            "note": (
                "유출 규모(1,000명 이상 여부)·민감정보/고유식별정보 포함·외부 불법접근 해당 여부 확인. "
                "시행령 제40조 제1항 단서: 유출 경로가 확인되어 해당 개인정보를 회수·삭제하는 등 "
                "정보주체의 권익 침해 가능성이 현저히 낮아진 경우 신고 대상에서 제외될 수 있음. "
                "(제34조 제3항은 피해 최소화 대책에 관한 규정으로 신고 조항이 아님)"
            ),
        },
        {
            "item": "개인정보 보호법 제34조 제2항, 시행령 제39조의2·제39조의3 유출등의 '가능성' 통지 요건 검토 (72시간 이내)",
            "status": f"검토 필요 {LEGAL_REVIEW_TAG}",
            "note": "로그 소실 등으로 확정 전이라도 유출등의 가능성이 있음을 알게 된 경우 정보주체 통지 필요성·기한(72시간 이내) 확인",
        },
        {
            "item": "정보통신망법 제48조의3 제4항(2026. 3. 31. 신설) 이용자 통지 검토",
            "status": f"검토 필요 {LEGAL_REVIEW_TAG}",
            "note": (
                "대통령령으로 정하는 침해사고 발생 시 지체 없이 이용자 통지 필요 여부 확인"
                "(다른 법률에 따라 통지한 경우 통지한 것으로 보는 의제 규정 포함). "
                "서비스 이용자 안내 문안 및 고객센터 대응 시나리오 법무·홍보 협의"
            ),
        },
        {
            "item": "신용정보법 제39조의4 개인신용정보 누설 통지·신고 요건 검토",
            "status": f"검토 필요 {LEGAL_REVIEW_TAG}",
            "note": (
                "신용정보회사등이 개인신용정보를 누설한 경우 지체 없이 신용정보주체 통지(제1항), "
                "대통령령으로 정하는 규모 이상인 경우 지체 없이 금융위원회등에 신고(제3항) 해당 여부 확인 "
                f"{LEGAL_REVIEW_TAG}"
            ),
        },
    ]

    return DamageReport(
        earliest_compromise_at=earliest,
        compromised_accounts=sorted(compromised_accounts),
        affected_hosts=sorted(affected_hosts),
        affected_tables=dict(affected_tables),
        confirmed_rows_exposed=confirmed_rows,
        estimated_rows_upper_bound=upper_bound,
        evidence_level=evidence_level,
        three_point_estimates=three_point,
        legal_notification_checklist=legal_checklist,
        regulatory_fine_estimate="",  # 과징금 공란 유지 (법무 경계)
        log_continuity_warnings=log_continuity_warnings,
    )
