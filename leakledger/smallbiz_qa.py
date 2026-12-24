"""영세기업·소상공인용 문답형 초기 대응 체크리스트 (별도 분리 모듈).

절대 법무 경계:
- 유출장부 개인 원장과 분리된 별도 모듈로 운영한다.
- 로그가 부족한 영세기업이 6개 질문에 답하면
  (1) 영향 건수 참고 구간(추정)
  (2) 초기 30분 대응 체크리스트
  만 출력한다.
- 피해 금액, 과징금, 법정 신고 의무 여부(신고 필수/면제 단정)는 절대 산출하거나 출력하지 않는다.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

LEGAL_DISCLAIMER = (
    "[외부 변호사 최종 확인 필요] 이 결과는 로그가 없는 초기 상황의 참고용 추정 구간과 "
    "기술적 초동 점검 목록이며, 법률 자문이나 법정 신고 의무 판단이 아닙니다. "
    "정확한 신고·통지 요건은 개인정보보호위원회·KISA(118) 및 외부 변호사를 통해 확인하세요."
)

QUESTIONS: tuple[dict[str, Any], ...] = (
    {
        "id": "customer_records_band",
        "prompt": "1. 현재 운영 중인 고객·회원·주문 레코드 대략 규모는 어느 정도인가요?",
        "choices": {
            "under_100": "100건 미만",
            "100_to_1000": "100 ~ 1,000건",
            "1000_to_10000": "1,000 ~ 10,000건",
            "over_10000": "10,000건 이상",
            "unknown": "정확히 모름",
        },
    },
    {
        "id": "exposure_scope",
        "prompt": "2. 의심되는 침해·노출 범위는 어디에 가까운가요?",
        "choices": {
            "single_account": "직원·관리자 계정 1개 이상 징후",
            "part_of_files": "특정 폴더·게시판·일부 파일 노출",
            "db_or_admin": "관리자 페이지 전체 또는 DB 접근 의심",
            "unknown": "범위를 아직 알 수 없음",
        },
    },
    {
        "id": "has_access_logs",
        "prompt": "3. 최근 7~30일 웹/접속 로그나 관리자 로그인 기록이 남아 있나요?",
        "choices": {"yes": "예", "partial": "일부만 있음", "no": "없음/모름"},
    },
    {
        "id": "sensitive_fields_present",
        "prompt": "4. 저장된 데이터에 연락처·주소 외 고유식별정보나 결제 관련 정보가 포함되어 있나요?",
        "choices": {"yes": "포함됨", "no": "포함 안 됨", "unknown": "확인 필요"},
    },
    {
        "id": "shared_admin_password",
        "prompt": "5. 관리자 비밀번호를 여러 서비스·직원이 함께 사용 중인가요?",
        "choices": {"yes": "예", "no": "아니오"},
    },
    {
        "id": "backup_available",
        "prompt": "6. 침해 의심 시점 이전의 정상 백업(오프라인 또는 분리 저장)이 있나요?",
        "choices": {"yes": "예", "no": "없음/모름"},
    },
)

BAND_RANGE_MAP: dict[str, tuple[int, int | None]] = {
    "under_100": (1, 100),
    "100_to_1000": (100, 1000),
    "1000_to_10000": (1000, 10000),
    "over_10000": (10000, None),
    "unknown": (1, None),
}


@dataclass(frozen=True)
class SmallBizAssessment:
    affected_range_label: str
    confidence_level: str
    checklist_30min: list[str]
    next_verification_steps: list[str]
    disclaimer: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "affected_range_label": self.affected_range_label,
            "confidence_level": self.confidence_level,
            "checklist_30min": self.checklist_30min,
            "next_verification_steps": self.next_verification_steps,
            "disclaimer": self.disclaimer,
        }


def evaluate_smallbiz_qa(answers: dict[str, str]) -> SmallBizAssessment:
    """문답 결과를 바탕으로 영향 건수 참고 구간(추정)과 초기 30분 체크리스트만 생성한다."""
    band = answers.get("customer_records_band", "unknown")
    scope = answers.get("exposure_scope", "unknown")
    has_logs = answers.get("has_access_logs", "no")
    sensitive = answers.get("sensitive_fields_present", "unknown")
    shared_pw = answers.get("shared_admin_password", "yes")
    backup = answers.get("backup_available", "no")

    low, high = BAND_RANGE_MAP.get(band, (1, None))

    if scope == "single_account":
        range_label = (
            f"추정 참고 구간: 1 ~ {min(high, 50) if high else 50}건 내외 "
            "(단일 계정 열람 범위 확인 전 잠정치)"
        )
    elif scope == "part_of_files":
        if high is not None:
            est_low = max(1, low // 10)
            est_high = max(est_low, high // 2)
            range_label = f"추정 참고 구간: 약 {est_low:,} ~ {est_high:,}건 (일부 파일·게시판 기준 잠정치)"
        else:
            range_label = "추정 참고 구간: 일부 노출(전체 모수 미확인 — 파일 목록 우선 집계 필요)"
    elif scope == "db_or_admin":
        if high is not None:
            range_label = f"추정 참고 구간: 최대 {low:,} ~ {high:,}건 전체 가능 (DB·관리자 전체 접근 의심)"
        else:
            range_label = "추정 참고 구간: 보유 레코드 전체 가능 (모수 즉시 확인 필요)"
    else:
        range_label = "추정 참고 구간: 미확인 (침해 범위·로그 확인 전 수치 단정 불가)"

    if band == "over_10000":
        range_label += " [1만 건 초과 구간: 법적 신고 기준과 무관한 참고 구간]"
    confidence = "추정(로그 일부 확보)" if has_logs in ("yes", "partial") else "미확인(로그 부재 · 참고용)"

    checklist_30min = [
        "[0~5분] 서버 전원 차단·파일 삭제 금지 — 현재 상태와 남은 로그·스크린샷을 먼저 별도 매체에 복사해 보존하세요.",
        "[5~10분] 관리자·호스팅·DB·클라우드 비밀번호를 즉시 변경하고 2단계 인증(OTP)을 켜세요.",
        "[10~15분] 불필요한 외부 관리 포트(SSH/RDP/DB 포트)와 미사용 관리자 계정을 임시 차단하세요.",
        "[15~20분] 호스팅사·웹에이전시에 최근 접속 로그·파일 변경 이력 보존을 요청하세요.",
        "[20~30분] KISA 인터넷침해대응센터(국번 없이 118) 기술 지원 상담을 통해 초동 점검을 요청하세요.",
    ]
    if shared_pw == "yes":
        checklist_30min.append(
            "[추가] 공용 관리자 비밀번호를 쓰던 외부 서비스(메일·쇼핑몰·호스팅) 비밀번호도 모두 분리 변경하세요."
        )
    if sensitive in ("yes", "unknown"):
        checklist_30min.append(
            "[추가] 고유식별정보·결제정보 포함 여부를 확인하고, 확인 즉시 공식 기관 및 외부 변호사 안내를 받으세요 [외부 변호사 최종 확인 필요]."
        )
    if backup == "no":
        checklist_30min.append(
            "[추가] 복구 작업 전 현재 디스크·DB 스냅샷을 읽기 전용으로 1부 백업해 증거 훼손을 막으세요."
        )

    next_steps = [
        "호스팅/클라우드 로그를 확보해 '확정 / 추정 / 미확인' 3단계로 영향 범위를 다시 정리합니다.",
        "고객 안내문 발송·관계 기관 문의 여부는 공식 기관(KISA 118 · 개인정보포털)과 외부 변호사 검토 후 결정합니다 [외부 변호사 최종 확인 필요].",
    ]

    return SmallBizAssessment(
        affected_range_label=range_label,
        confidence_level=confidence,
        checklist_30min=checklist_30min,
        next_verification_steps=next_steps,
        disclaimer=LEGAL_DISCLAIMER,
    )
