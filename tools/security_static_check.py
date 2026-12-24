#!/usr/bin/env python3
"""자체 보안 정적 점검 (표준 라이브러리만 사용, 외부 통신 없음).

점검 항목:
 1. 외부 URL 자동 호출: urllib / http.client / socket / requests 등으로 루프백 외 호스트에 접속하는 코드 0건
 2. 하드코딩 시크릿(API 키·토큰·개인키·비밀번호 리터럴) 0건
 3. 웹 UI 외부 리소스(CDN·외부 폰트·외부 스크립트 src) 0건
 4. 위험 실행(eval/exec/os.system/shell=True) 0건
종료 코드: 위반 0건이면 0, 아니면 1.
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {"__pycache__", ".pytest_cache", "build", "dist", "_impl", ".git"}
LOOPBACK = {"127.0.0.1", "localhost", "::1", "0.0.0.0"}
NET_MODULES = {"urllib.request", "urllib", "http.client", "requests", "socket", "aiohttp", "httpx"}
NET_CALLS = {"urlopen", "urlretrieve", "HTTPConnection", "HTTPSConnection", "create_connection", "get", "post", "request"}

SECRET_PATTERNS = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("openai_like_key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("assigned_secret", re.compile(
        r"(?i)\b(password|passwd|secret|api[_-]?key|token)\b\s*[:=]\s*['\"](?![\s$<{])[^'\"\s]{8,}['\"]")),
]
EXTERNAL_ASSET = re.compile(r"""(?i)(src|href)\s*=\s*['"]https?://|@import\s+url\(\s*['"]?https?://|url\(\s*['"]?https?://""")
DANGEROUS = re.compile(r"\b(eval|exec)\s*\(|os\.system\s*\(|shell\s*=\s*True")


def iter_files(suffixes: tuple[str, ...]):
    for p in sorted(ROOT.rglob("*")):
        if any(part in SKIP_DIRS or part.endswith(".egg-info") for part in p.parts):
            continue
        if p.is_file() and p.suffix in suffixes:
            yield p


def _host_of(url: str) -> str:
    m = re.match(r"^[a-z]+://([^/:]+)", url)
    return m.group(1) if m else url.split(":")[0].split("/")[0]


def check_network_calls(path: Path, findings: list[str]) -> int:
    """네트워크 호출 수를 세고, 루프백 외 리터럴 대상이면 위반으로 기록한다."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    calls = 0
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        name = f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else "")
        mod = ""
        if isinstance(f, ast.Attribute):
            parts = []
            v = f.value
            while isinstance(v, ast.Attribute):
                parts.append(v.attr)
                v = v.value
            if isinstance(v, ast.Name):
                parts.append(v.id)
            mod = ".".join(reversed(parts))
        is_net = name in NET_CALLS and (
            mod in NET_MODULES or mod.split(".")[0] in {"urllib", "http", "requests", "socket"}
            or (name in {"urlopen", "HTTPConnection", "HTTPSConnection"} )
        )
        if name in {"connect", "connect_ex"} and mod.startswith("socket"):
            is_net = True
        if not is_net:
            continue
        calls += 1
        targets: list[str] = []
        for a in list(node.args) + [k.value for k in node.keywords]:
            if isinstance(a, ast.Constant) and isinstance(a.value, str):
                targets.append(a.value)
            elif isinstance(a, ast.JoinedStr):
                lit = "".join(v.value for v in a.values if isinstance(v, ast.Constant))
                targets.append(lit)
            elif isinstance(a, ast.Tuple):
                for e in a.elts:
                    if isinstance(e, ast.Constant) and isinstance(e.value, str):
                        targets.append(e.value)
        for t in targets:
            if t.startswith(("http://", "https://")) or name in {"HTTPConnection", "HTTPSConnection", "connect"}:
                host = _host_of(t)
                if host and host not in LOOPBACK and not host.startswith("{"):
                    findings.append(f"{path.relative_to(ROOT)}:{node.lineno} 외부 대상 네트워크 호출: {t}")
        if name == "HTTPSConnection":
            findings.append(f"{path.relative_to(ROOT)}:{node.lineno} HTTPS 외부 연결 사용")
    return calls


def main() -> int:
    findings: list[str] = []
    net_calls = 0
    py_files = list(iter_files((".py",)))
    for p in py_files:
        net_calls += check_network_calls(p, findings)

    text_files = list(iter_files((".py", ".sh", ".yml", ".yaml", ".html", ".js", ".toml", ".md", ".json")))
    text_files += [p for p in (ROOT / "deploy").glob("*") if p.is_file() and p not in text_files]
    secrets = 0
    ext_assets = 0
    dangerous = 0
    for p in text_files:
        text = p.read_text(encoding="utf-8", errors="replace")
        rel = p.relative_to(ROOT)
        for label, rx in SECRET_PATTERNS:
            for m in rx.finditer(text):
                secrets += 1
                findings.append(f"{rel}: 하드코딩 시크릿 의심({label})")
        if p.suffix in {".py", ".html", ".js"} or p.name.endswith(".html"):
            for m in EXTERNAL_ASSET.finditer(text):
                # 가이드에 '표시'되는 공식 URL(텍스트)은 허용, 실제 로드 속성만 검사
                ext_assets += 1
                findings.append(f"{rel}: 외부 리소스 로드 의심: {m.group(0)}")
        if p.suffix in {".py", ".sh"} and p.name != "security_static_check.py":
            for m in DANGEROUS.finditer(text):
                dangerous += 1
                findings.append(f"{rel}: 위험 실행 의심: {m.group(0)}")

    print(f"검사 파일: Python {len(py_files)}개 · 텍스트 {len(text_files)}개")
    print(f"네트워크 호출 지점(루프백 테스트·랩 포함): {net_calls}건")
    ext_calls = sum(1 for f in findings if "외부 대상 네트워크 호출" in f or "HTTPS 외부" in f)
    print(f"외부 도메인 자동 호출: {ext_calls}건")
    print(f"하드코딩 시크릿: {secrets}건")
    print(f"외부 리소스 로드(CDN·폰트·스크립트): {ext_assets}건")
    print(f"위험 실행(eval/exec/os.system/shell=True): {dangerous}건")
    for f in findings:
        print("  -", f)
    ok = not findings
    print("SECURITY STATIC CHECK:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
