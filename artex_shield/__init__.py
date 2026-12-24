"""ARTEX-Shield 설치형 패키지 래퍼.

구현 코드는 기존 경로 호환을 위해 `artex-shield/` 디렉터리에 그대로 두고,
이 패키지는 해당 디렉터리를 import 경로에 추가해 `python3 -m artex_shield` 및
설치형 CLI(`artex-shield`)를 제공한다.
"""

from __future__ import annotations

import sys
from pathlib import Path

__version__ = "0.2.0"


def shield_root() -> Path:
    """구현 디렉터리(artex-shield/) 경로. 소스 트리 우선, 설치본은 패키지 내부 _impl."""
    here = Path(__file__).resolve().parent
    for candidate in (here.parent / "artex-shield", here / "_impl"):
        if (candidate / "engine" / "detector.py").exists():
            return candidate
    raise FileNotFoundError("ARTEX-Shield 구현 디렉터리(artex-shield/)를 찾을 수 없습니다.")


def ensure_import_path() -> Path:
    root = shield_root()
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    return root
