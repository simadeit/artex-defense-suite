#!/usr/bin/env python3
"""ARTEX Defense Suite 버전 정합성 자동 검사 (2-Strike Rule 회귀 게이트).

검증 항목:
  1. 4개 기준 파일의 버전 문자열이 모두 동일한 SemVer(X.Y.Z)인지 검사:
     - rust/artex-log-matcher/Cargo.toml
     - rust/leakledger-rs/Cargo.toml
     - pyproject.toml
     - artex_shield/__init__.py
  2. --tag vX.Y.Z (또는 refs/tags/vX.Y.Z) 지정 시 태그와 패키지 버전 일치 강제.
  3. --binary <path> (복수 지정 가능) 지정 시 '<binary> --version' 출력과 패키지 버전 일치 강제.

표준 라이브러리 전용 (외부 의존성 0건, 네트워크 호출 0건).
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")

VERSION_SOURCES: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "rust/artex-log-matcher/Cargo.toml",
        "Cargo.toml (artex-log-matcher)",
        re.compile(r'^version\s*=\s*"([^"]+)"', re.MULTILINE),
    ),
    (
        "rust/leakledger-rs/Cargo.toml",
        "Cargo.toml (leakledger-rs)",
        re.compile(r'^version\s*=\s*"([^"]+)"', re.MULTILINE),
    ),
    (
        "pyproject.toml",
        "pyproject.toml",
        re.compile(r'^version\s*=\s*"([^"]+)"', re.MULTILINE),
    ),
    (
        "artex_shield/__init__.py",
        "artex_shield/__init__.py",
        re.compile(r'^__version__\s*=\s*"([^"]+)"', re.MULTILINE),
    ),
]


def read_versions(root: Path = ROOT) -> dict[str, str]:
    found: dict[str, str] = {}
    for rel_path, _label, pattern in VERSION_SOURCES:
        full_path = root / rel_path
        if not full_path.exists():
            raise FileNotFoundError(f"버전 파일이 존재하지 않습니다: {rel_path}")
        text = full_path.read_text(encoding="utf-8")
        m = pattern.search(text)
        if not m:
            raise ValueError(f"버전 문자열을 찾을 수 없습니다: {rel_path}")
        found[rel_path] = m.group(1).strip()
    return found


def normalize_tag(raw_tag: str) -> str:
    tag = raw_tag.strip()
    if tag.startswith("refs/tags/"):
        tag = tag[len("refs/tags/") :]
    return tag


def check_binary_version(binary_path: Path, expected_version: str) -> tuple[bool, str]:
    if not binary_path.exists():
        return False, f"바이너리가 존재하지 않습니다: {binary_path}"
    proc = subprocess.run(
        [str(binary_path), "--version"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=15,
    )
    out = (proc.stdout or "").strip() or (proc.stderr or "").strip()
    if proc.returncode != 0:
        return False, f"{binary_path} --version 종료코드={proc.returncode}, 출력={out!r}"
    if expected_version not in out:
        return False, f"{binary_path} --version 출력({out!r})에 기대 버전({expected_version!r})이 없습니다"
    return True, out


def verify_version_sync(
    *,
    root: Path = ROOT,
    tag: str | None = None,
    binaries: list[Path] | None = None,
) -> tuple[bool, str, list[str]]:
    errors: list[str] = []
    versions = read_versions(root)
    unique = sorted(set(versions.values()))

    for rel, ver in versions.items():
        if not SEMVER_RE.match(ver):
            errors.append(f"유효한 SemVer가 아닙니다: {rel} -> {ver!r}")

    if len(unique) != 1:
        detail = ", ".join(f"{k}={v}" for k, v in versions.items())
        errors.append(f"패키지 버전 불일치: {detail}")
        expected = unique[0] if unique else ""
    else:
        expected = unique[0]

    if tag:
        norm_tag = normalize_tag(tag)
        expected_tag = f"v{expected}"
        if norm_tag != expected_tag:
            errors.append(
                f"릴리스 태그({norm_tag!r})와 패키지 버전({expected_tag!r})이 일치하지 않습니다"
            )

    for bin_path in binaries or []:
        ok, msg = check_binary_version(bin_path, expected)
        if not ok:
            errors.append(msg)

    return len(errors) == 0, expected, errors


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="ARTEX Defense Suite 버전 일관성 및 태그/바이너리 검증")
    p.add_argument("--root", default=str(ROOT), help="저장소 루트 경로")
    p.add_argument("--tag", default=None, help="릴리스 태그 (예: v0.5.0 또는 refs/tags/v0.5.0)")
    p.add_argument(
        "--binary",
        action="append",
        default=[],
        help="검증할 실행 바이너리 경로 (--version 출력 비교, 복수 지정 가능)",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        ok, version, errors = verify_version_sync(
            root=Path(args.root),
            tag=args.tag,
            binaries=[Path(b) for b in args.binary],
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1

    if not ok:
        for err in errors:
            print(f"[FAIL] {err}", file=sys.stderr)
        return 1

    extras = []
    if args.tag:
        extras.append(f"tag={normalize_tag(args.tag)}")
    if args.binary:
        extras.append(f"binaries={len(args.binary)} OK")
    suffix = f" ({', '.join(extras)})" if extras else ""
    print(f"[PASS] version sync verified: {version}{suffix}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
