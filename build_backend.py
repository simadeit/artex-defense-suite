"""로컬 빌드 백엔드 래퍼 (setuptools 위임).

휠·sdist 생성 시 기존 구현 디렉터리 `artex-shield/`(하이픈 포함, 기존 경로 호환용)의
런타임 파일을 `artex_shield/_impl/`로 복사해 설치본에서도 룰·설정·스크립트를 찾을 수 있게 한다.
소스 트리에서는 `artex_shield.shield_root()`가 `artex-shield/`를 우선 사용한다.
외부 네트워크를 사용하지 않는다.
"""

from __future__ import annotations

import shutil
from pathlib import Path

from setuptools import build_meta as _orig

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "artex-shield"
DST = ROOT / "artex_shield" / "_impl"
INCLUDE_DIRS = ["engine", "deception", "rules", "config", "lab", "forensics", "dashboard", "integrations", "guardrails"]
IGNORE = shutil.ignore_patterns("__pycache__", "output", "sandbox_output", "*.pyc", "_probe.jsonl")


def _sync_impl() -> None:
    if not SRC.is_dir():
        return
    if DST.exists():
        shutil.rmtree(DST)
    DST.mkdir(parents=True)
    for name in INCLUDE_DIRS:
        if (SRC / name).is_dir():
            shutil.copytree(SRC / name, DST / name, ignore=IGNORE)


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    _sync_impl()
    return _orig.build_wheel(wheel_directory, config_settings, metadata_directory)


def build_sdist(sdist_directory, config_settings=None):
    _sync_impl()
    return _orig.build_sdist(sdist_directory, config_settings)


def build_editable(wheel_directory, config_settings=None, metadata_directory=None):
    return _orig.build_editable(wheel_directory, config_settings, metadata_directory)


def get_requires_for_build_wheel(config_settings=None):
    return _orig.get_requires_for_build_wheel(config_settings)


def get_requires_for_build_sdist(config_settings=None):
    return _orig.get_requires_for_build_sdist(config_settings)


def get_requires_for_build_editable(config_settings=None):
    return _orig.get_requires_for_build_editable(config_settings)


def prepare_metadata_for_build_wheel(metadata_directory, config_settings=None):
    _sync_impl()
    return _orig.prepare_metadata_for_build_wheel(metadata_directory, config_settings)


def __getattr__(name):
    return getattr(_orig, name)
