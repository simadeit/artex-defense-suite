"""ARTEX-Shield 표준 식별자 참조 레지스트리 및 검증기 (오프라인 전용).

법무·라이선스 원칙:
1. OWASP Agentic Top 10 (2026) · CWE · OpenCRE의 **식별자 문자열만** 참조한다(원문 설명 복사 0건).
2. 외부 네트워크 호출(opencre.org API 등)은 수행하지 않는다(네트워크 호출 0건).
3. 본 매핑은 참고용 기술 식별자이며 공인 보안 인증·준수 판정이 아니다.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

NON_CERTIFICATION_NOTICE = (
    "참고용 표준 식별자 매핑(식별자 전용, 오프라인)이며 공인 보안 인증·준수 판정이 아닙니다."
)

VALID_OWASP_AGENTIC_IDS: frozenset[str] = frozenset(f"ASI{i:02d}" for i in range(1, 11))
ALLOWED_STANDARD_KEYS: frozenset[str] = frozenset({"owasp_agentic", "cwe", "opencre_ref"})

_CWE_RE = re.compile(r"^CWE-[1-9][0-9]{0,5}$")
_OPENCRE_RE = re.compile(r"^[0-9]{3}-[0-9]{3}$")
_URL_RE = re.compile(r"(?i)https?://|opencre\.org")

# 엔진 내장 상관 룰 및 파이프라인 신호용 식별자 전용 매핑 (YAML 룰은 각 *.yml의 x_artex_standards 사용)
BUILTIN_SIGNAL_STANDARDS: dict[str, dict[str, list[str]]] = {
    "CORR-R16": {
        "owasp_agentic": ["ASI02"],
    },
    "CORR-G04": {
        "owasp_agentic": ["ASI03"],
    },
    "log_gap": {
        "owasp_agentic": ["ASI08"],
        "cwe": ["CWE-778"],
        "opencre_ref": ["184-284"],
    },
}


def validate_standards_metadata(meta: Any, *, rule_id: str = "") -> list[str]:
    """x_artex_standards 블록이 식별자 전용·오프라인 스키마를 준수하는지 검증한다."""
    errors: list[str] = []
    prefix = f"[{rule_id}] " if rule_id else ""
    if not isinstance(meta, dict):
        return [f"{prefix}x_artex_standards must be a mapping"]

    unknown = set(meta.keys()) - ALLOWED_STANDARD_KEYS
    if unknown:
        errors.append(f"{prefix}disallowed keys in x_artex_standards: {sorted(unknown)}")

    for key, val in meta.items():
        if key not in ALLOWED_STANDARD_KEYS:
            continue
        if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
            errors.append(f"{prefix}{key} must be a list of identifier strings")
            continue
        for item in val:
            if _URL_RE.search(item):
                errors.append(f"{prefix}{key} must not contain URLs: {item!r}")
                continue
            if len(item) > 32:
                errors.append(f"{prefix}{key} identifier too long (no prose allowed): {item!r}")
                continue
            if key == "owasp_agentic" and item not in VALID_OWASP_AGENTIC_IDS:
                errors.append(f"{prefix}invalid OWASP Agentic ID: {item!r}")
            elif key == "cwe" and not _CWE_RE.match(item):
                errors.append(f"{prefix}invalid CWE ID: {item!r}")
            elif key == "opencre_ref" and not _OPENCRE_RE.match(item):
                errors.append(f"{prefix}invalid OpenCRE ID: {item!r}")
    return errors


def load_all_rule_standards(rules_dir: Path) -> dict[str, dict[str, list[str]]]:
    """Sigma YAML 룰 디렉터리와 내장 신호의 x_artex_standards 식별자 사전을 로드한다."""
    import sys

    engine_parent = rules_dir.parent.parent
    if str(engine_parent) not in sys.path:
        sys.path.insert(0, str(engine_parent))
    from engine.yaml_loader import load_yaml_file  # type: ignore[import-not-found]

    registry: dict[str, dict[str, list[str]]] = {
        k: {sk: list(sv) for sk, sv in v.items()}
        for k, v in BUILTIN_SIGNAL_STANDARDS.items()
    }
    for path in sorted(Path(rules_dir).glob("*.yml")):
        doc = load_yaml_file(path)
        rid = str(doc.get("id") or "").strip().upper()
        meta = doc.get("x_artex_standards")
        if rid and isinstance(meta, dict):
            cleaned: dict[str, list[str]] = {}
            for k in ("owasp_agentic", "cwe", "opencre_ref"):
                vals = meta.get(k)
                if isinstance(vals, list) and vals:
                    cleaned[k] = [str(x).strip() for x in vals if str(x).strip()]
            if cleaned:
                registry[rid] = cleaned
    return registry


def get_rule_standards(rule_id: str, rules_dir: Path | None = None) -> dict[str, list[str]]:
    """단일 룰 ID의 표준 식별자 매핑을 반환한다(없으면 빈 dict)."""
    key = str(rule_id or "").strip()
    if key in BUILTIN_SIGNAL_STANDARDS:
        return {k: list(v) for k, v in BUILTIN_SIGNAL_STANDARDS[key].items()}
    upper = key.upper()
    if upper in BUILTIN_SIGNAL_STANDARDS:
        return {k: list(v) for k, v in BUILTIN_SIGNAL_STANDARDS[upper].items()}
    if rules_dir is None:
        rules_dir = Path(__file__).resolve().parent.parent / "artex-shield" / "rules" / "sigma"
    if rules_dir.exists():
        reg = load_all_rule_standards(rules_dir)
        return reg.get(upper, {})
    return {}
