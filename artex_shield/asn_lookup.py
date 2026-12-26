"""ARTEX-Shield 오프라인 IPLocate 호환 ASN/국가 CSV 조회기 (Zero-Dep, 평문 IP 0건).

설계·프라이버시·라이선스 불변식:
1. 순수 Python 표준 라이브러리(csv, ipaddress, bisect) 전용 — 외부 의존성 0건, 네트워크 호출 0건.
2. 외부 ASN 데이터베이스 파일(CC BY-SA 4.0 등)은 저장소에 절대 번들링하지 않는다(Opt-in 로컬 경로 지정).
3. 평문 IP는 메모리에서만 조회에 사용하고, 반환값·객체 상태·로그에 평문 IP를 저장하지 않는다.
4. 잘못된 IP 문자열·이미 익명화된 값(anon:...)·사설 IP에 대해 예외를 던지지 않고 None을 반환(fail-open).
"""

from __future__ import annotations

import bisect
import csv
import ipaddress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable


@dataclass(frozen=True)
class AsnRecord:
    """평문 IP를 포함하지 않는 순수 ASN·조직·국가 메타데이터."""

    src_asn: str
    src_asn_org: str
    src_country: str

    def to_tags(self) -> dict[str, str]:
        return {
            "src_asn": self.src_asn,
            "src_asn_org": self.src_asn_org,
            "src_country": self.src_country,
        }


def _normalize_asn(raw: str) -> str:
    val = str(raw or "").strip()
    if not val or val.lower() in {"none", "null", "n/a", "-", "unknown"}:
        return ""
    if val.upper().startswith("AS"):
        return f"AS{val[2:].strip()}"
    if val.isdigit():
        return f"AS{val}"
    return val


def _normalize_country(raw: str) -> str:
    val = str(raw or "").strip().upper()
    if not val or val in {"NONE", "NULL", "N/A", "-", "UNKNOWN"}:
        return ""
    return val[:8]


def _normalize_org(raw: str) -> str:
    val = str(raw or "").strip()
    if not val or val.lower() in {"none", "null", "n/a", "-"}:
        return ""
    return val[:120]


def _parse_range(
    cidr: str | None,
    start_ip: str | None,
    end_ip: str | None,
) -> tuple[int, int, int] | None:
    """CIDR 또는 시작/종료 IP 문자열을 (ip_version, start_int, end_int)로 변환한다."""
    if cidr:
        c = cidr.strip()
        if not c:
            return None
        try:
            net = ipaddress.ip_network(c, strict=False)
            return (net.version, int(net.network_address), int(net.broadcast_address))
        except ValueError:
            return None
    if start_ip and end_ip:
        try:
            s_addr = ipaddress.ip_address(start_ip.strip())
            e_addr = ipaddress.ip_address(end_ip.strip())
            if s_addr.version != e_addr.version:
                return None
            si, ei = int(s_addr), int(e_addr)
            if ei < si:
                return None
            return (s_addr.version, si, ei)
        except ValueError:
            return None
    return None


class AsnLookup:
    """IPv4/IPv6 정렬 구간 테이블 기반 O(log N) 오프라인 ASN 조회기."""

    def __init__(
        self,
        v4_ranges: list[tuple[int, int, AsnRecord]],
        v6_ranges: list[tuple[int, int, AsnRecord]],
    ) -> None:
        v4_sorted = sorted(v4_ranges, key=lambda x: (x[0], -(x[1] - x[0])))
        v6_sorted = sorted(v6_ranges, key=lambda x: (x[0], -(x[1] - x[0])))
        self._v4_starts = [r[0] for r in v4_sorted]
        self._v4_ranges = v4_sorted
        self._v6_starts = [r[0] for r in v6_sorted]
        self._v6_ranges = v6_sorted

    @property
    def entry_count(self) -> int:
        return len(self._v4_ranges) + len(self._v6_ranges)

    @classmethod
    def from_csv(cls, csv_path: str | Path) -> "AsnLookup":
        """IPLocate 호환 CSV(CIDR 또는 start_ip/end_ip)를 로드한다."""
        path = Path(csv_path)
        if not path.exists() or not path.is_file():
            raise FileNotFoundError(f"ASN CSV 파일을 찾을 수 없습니다: {path}")

        v4: list[tuple[int, int, AsnRecord]] = []
        v6: list[tuple[int, int, AsnRecord]] = []

        with path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
            reader = csv.reader(fh)
            first_row: list[str] | None = None
            for row in reader:
                if not row or all(not c.strip() for c in row):
                    continue
                if row[0].strip().startswith("#"):
                    continue
                first_row = [c.strip() for c in row]
                break

            if first_row is None:
                return cls([], [])

            lower_cols = [c.lower() for c in first_row]
            header_tokens = {
                "network", "cidr", "ip_cidr", "subnet",
                "start_ip", "end_ip", "ip_range_start", "ip_range_end",
                "asn", "as_number", "org", "as_name", "as_org", "org_name",
                "country", "country_code",
            }
            has_header = any(c in header_tokens for c in lower_cols)

            def _pick_idx(candidates: tuple[str, ...]) -> int | None:
                for cand in candidates:
                    if cand in lower_cols:
                        return lower_cols.index(cand)
                return None

            if has_header:
                idx_cidr = _pick_idx(("network", "cidr", "ip_cidr", "subnet"))
                idx_start = _pick_idx(("start_ip", "ip_range_start", "range_start", "from_ip"))
                idx_end = _pick_idx(("end_ip", "ip_range_end", "range_end", "to_ip"))
                idx_asn = _pick_idx(("asn", "as_number", "autonomous_system_number"))
                idx_org = _pick_idx(("org", "as_name", "as_org", "org_name", "organization", "autonomous_system_organization"))
                idx_country = _pick_idx(("country_code", "country", "iso_code"))
                rows_iter = reader
            else:
                # 헤더 없는 기본 포맷: cidr,asn,org,country
                idx_cidr, idx_start, idx_end = 0, None, None
                idx_asn, idx_org, idx_country = 1, 2, 3
                rows_iter = _prepend_row(first_row, reader)

            for raw_row in rows_iter:
                if not raw_row or all(not c.strip() for c in raw_row):
                    continue
                if raw_row[0].strip().startswith("#"):
                    continue

                def _cell(idx: int | None) -> str:
                    if idx is None or idx >= len(raw_row):
                        return ""
                    return raw_row[idx].strip()

                parsed = _parse_range(
                    _cell(idx_cidr) if idx_cidr is not None else None,
                    _cell(idx_start) if idx_start is not None else None,
                    _cell(idx_end) if idx_end is not None else None,
                )
                if parsed is None:
                    continue
                ver, s_int, e_int = parsed
                rec = AsnRecord(
                    src_asn=_normalize_asn(_cell(idx_asn)),
                    src_asn_org=_normalize_org(_cell(idx_org)),
                    src_country=_normalize_country(_cell(idx_country)),
                )
                if not (rec.src_asn or rec.src_asn_org or rec.src_country):
                    continue
                if ver == 4:
                    v4.append((s_int, e_int, rec))
                else:
                    v6.append((s_int, e_int, rec))

        return cls(v4, v6)

    def lookup(self, ip_str: str | None) -> AsnRecord | None:
        """메모리 내 이진 탐색으로 IP의 ASN/조직/국가 정보를 조회한다(평문 IP 미보관)."""
        if not ip_str or not isinstance(ip_str, str):
            return None
        s = ip_str.strip()
        if not s or s.startswith("anon:") or s.endswith(".x"):
            return None
        if "/" in s:
            s = s.split("/", 1)[0].strip()
        try:
            addr = ipaddress.ip_address(s)
        except ValueError:
            return None

        target = int(addr)
        starts = self._v4_starts if addr.version == 4 else self._v6_starts
        ranges = self._v4_ranges if addr.version == 4 else self._v6_ranges
        if not starts:
            return None

        idx = bisect.bisect_right(starts, target) - 1
        # 가장 좁은 매칭 구간(longest prefix)을 우선 선택하기 위해 인접 중첩 구간 확인
        best_rec: AsnRecord | None = None
        best_span: int | None = None
        cur = idx
        steps = 0
        while cur >= 0 and steps < 64:
            s_int, e_int, rec = ranges[cur]
            if s_int <= target <= e_int:
                span = e_int - s_int
                if best_span is None or span < best_span:
                    best_span = span
                    best_rec = rec
            elif target > e_int and best_rec is not None:
                break
            cur -= 1
            steps += 1
        return best_rec


def _prepend_row(first: list[str], rest: Any):
    yield first
    yield from rest


def enrich_event_asn_in_memory(
    event: dict[str, Any],
    lookup: AsnLookup | None,
    *,
    anonymize_ip: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """평문 src_ip를 해싱하기 직전 메모리에서만 ASN 태그를 추출하고, 필요 시 즉시 익명화한다.

    반환되는 새 딕셔너리에는 anonymize_ip가 지정된 경우 평문 src_ip가 남지 않는다.
    """
    out = dict(event)
    raw_ip = str(out.get("src_ip") or out.get("client_ip") or out.get("source_ip") or "").strip()
    if lookup is not None and raw_ip:
        rec = lookup.lookup(raw_ip)
        if rec is not None:
            out.update(rec.to_tags())
    if anonymize_ip is not None and raw_ip:
        anon = anonymize_ip(raw_ip)
        if "src_ip" in out:
            out["src_ip"] = anon
        if "client_ip" in out:
            out["client_ip"] = anon
        if "source_ip" in out:
            out["source_ip"] = anon
    return out
