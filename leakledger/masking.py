"""민감정보 패턴 자동 마스킹 및 금지 입력 탐지 유틸리티.

기본 원칙:
- 주민등록번호, 카드번호, 비밀번호, 인증코드는 원장에 평문 저장하지 않는다.
- 전화번호·이메일 등은 메모나 표시에 자동 마스킹한다.
"""

from __future__ import annotations

import re
from typing import Any

RE_RRN = re.compile(r"\b(\d{6})[-\s]?([1-4]\d{6})\b")
RE_CARD = re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b")
RE_PHONE = re.compile(r"\b(01[016789]|02|0[3-6]\d)[-\s]?(\d{3,4})[-\s]?(\d{4})\b")
RE_EMAIL = re.compile(r"\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")


def mask_phone(text: str) -> str:
    """전화번호 가운데 자리를 마스킹한다."""
    return RE_PHONE.sub(lambda m: f"{m.group(1)}-****-{m.group(3)}", text)


def mask_email(text: str) -> str:
    """이메일 로컬 파트를 앞 2글자만 남기고 마스킹한다."""
    def _repl(m: re.Match[str]) -> str:
        local, domain = m.group(1), m.group(2)
        prefix = local[:2] if len(local) >= 2 else local[:1]
        return f"{prefix}***@{domain}"
    return RE_EMAIL.sub(_repl, text)


def mask_rrn(text: str) -> str:
    """주민등록번호 패턴을 완전 마스킹한다."""
    return RE_RRN.sub("[주민번호-마스킹됨]", text)


def mask_card(text: str) -> str:
    """카드번호 패턴을 마스킹한다."""
    return RE_CARD.sub("[카드번호-마스킹됨]", text)


def mask_sensitive_text(text: str) -> str:
    """메모·자유 입력 문자열에서 민감 패턴을 일괄 마스킹한다."""
    if not text:
        return ""
    out = mask_rrn(text)
    out = mask_card(out)
    out = mask_phone(out)
    out = mask_email(out)
    return out


def detect_prohibited_secrets(text: str) -> list[str]:
    """저장 금지 고위험 민감 패턴(주민번호·카드번호) 존재 여부를 반환한다."""
    found: list[str] = []
    if not text:
        return found
    if RE_RRN.search(text):
        found.append("resident_registration_number")
    if RE_CARD.search(text):
        found.append("payment_card_number")
    return found


def sanitize_record_for_export(record: dict[str, Any]) -> dict[str, Any]:
    """내보내기 전 모든 텍스트 필드에 마스킹을 재적용한다."""
    cleaned: dict[str, Any] = {}
    for k, v in record.items():
        if isinstance(v, str):
            cleaned[k] = mask_sensitive_text(v)
        else:
            cleaned[k] = v
    return cleaned
