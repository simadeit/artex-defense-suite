"""의존성 제로 YAML 로더.

PyYAML이 설치되어 있으면 yaml.safe_load를 사용하고,
미설치 환경에서도 Sigma YAML 및 config/*.yaml 서브셋을 정확히 파싱한다.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

try:
    import yaml as _pyyaml  # type: ignore[import-not-found]
except ImportError:
    _pyyaml = None


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val:
        return ""
    if val in ("true", "True"):
        return True
    if val in ("false", "False"):
        return False
    if val in ("null", "None", "~"):
        return None
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        if val.startswith('"'):
            try:
                return json.loads(val)
            except json.JSONDecodeError:
                return val[1:-1]
        return val[1:-1]
    try:
        return int(val)
    except ValueError:
        pass
    try:
        return float(val)
    except ValueError:
        pass
    return val


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _parse_yaml_subset(text: str) -> dict[str, Any]:
    lines: list[tuple[int, str]] = []
    for raw in text.splitlines():
        cleaned = _strip_comment(raw)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        lines.append((indent, cleaned.strip()))

    def parse_block(index: int, min_indent: int) -> tuple[Any, int]:
        if index >= len(lines):
            return {}, index
        first_indent, first_content = lines[index]
        if first_content.startswith("- "):
            arr: list[Any] = []
            while index < len(lines):
                ind, content = lines[index]
                if ind < min_indent or not content.startswith("- "):
                    break
                item_raw = content[2:].strip()
                arr.append(_parse_scalar(item_raw))
                index += 1
            return arr, index

        mapping: dict[str, Any] = {}
        while index < len(lines):
            ind, content = lines[index]
            if ind < min_indent:
                break
            if ind > first_indent:
                break
            if ":" not in content:
                index += 1
                continue
            key, rest = content.split(":", 1)
            key = key.strip()
            rest = rest.strip()
            index += 1
            if rest:
                mapping[key] = _parse_scalar(rest)
            else:
                if index < len(lines) and lines[index][0] > ind:
                    child, index = parse_block(index, lines[index][0])
                    mapping[key] = child
                else:
                    mapping[key] = None
        return mapping, index

    result, _ = parse_block(0, 0)
    if not isinstance(result, dict):
        raise ValueError("최상위 YAML 구조는 매핑(dict)이어야 합니다.")
    return result


def load_yaml_file(path: str | Path) -> dict[str, Any]:
    text = Path(path).read_text(encoding="utf-8")
    if _pyyaml is not None:
        data = _pyyaml.safe_load(text)
        return data if isinstance(data, dict) else {}
    return _parse_yaml_subset(text)
