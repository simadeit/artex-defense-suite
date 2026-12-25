#!/usr/bin/env python3
"""ARTEX DFIR 포렌식 증거 체인 로컬 자동 검증 스위트 (초안, Python 3 표준 라이브러리 전용).

지원 포맷
1) Phase 2(v0.3.0) artex-log-matcher stream --snapshot-dir 번들 (stream.rs write_snapshot / verify_bundle 와 동일 규칙)
   - raw_window.jsonl / alert.json / chain.jsonl / chain_of_custody.json / manifest.sha256
   - chain 레코드: {"seq", "captured_at_utc", "prev_hash", "payload_sha256", "entry_hash"}
   - entry_hash = SHA-256("{seq}|{captured_at_utc}|{prev_hash}|{payload_sha256}")
   - 첫 레코드 prev_hash = 이전 번들의 bundle_root_hash (최초 번들은 GENESIS = "0"*64)
   - bundle_root_hash = 마지막 레코드 entry_hash
2) dfir-inspector-graph.v1 JSON (--graph-json)

검증 항목
(a) 파일·해시 체인 무결성(1바이트 변조, seq 누락/삭제/역전, 번들 간 prev_bundle_hash 연결)
(b) log_gap -> '추정' 강등 원칙
(c) 법무·금지 필드 가드레일
(d) CLI: --bundle / --bundles-dir / --graph-json / --json, 종료코드 0(PASS) / 1(FAIL)

면책: 법률·손해사정 자문 아님 / 공식 포렌식 증거 아님. [법무 확인 필요]
본 도구의 PASS 는 로컬 자체 무결성 참고 결과이며 증거능력을 보장하지 않습니다. [외부 변호사 최종 확인 필요]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DISCLAIMER = "법률·손해사정 자문 아님 / 공식 포렌식 증거 아님"
DISCLAIMER_PARTS = ("법률·손해사정 자문 아님", "공식 포렌식 증거 아님")
GENESIS = "0" * 64
CONFIRMED = "기술 로그상 확정(법적 확정 아님)"
ALLOWED_LEVELS = {CONFIRMED, "추정", "미확인"}
BUNDLE_FILES = ("raw_window.jsonl", "alert.json", "chain.jsonl", "chain_of_custody.json")
FORBIDDEN_KEYS = {
    "financial_loss",
    "estimated_damage_krw",
    "fine_amount",
    "penalty_amount",
    "reporting_required",
    "legal_obligation",
    "statutory_deadline_asserted",
}
GAP_REASONS = {"queue_drop", "source_disconnect", "file_truncated", "parse_error", "oversized_line", "clock_skew"}
GRAPH_SCHEMA = "dfir-inspector-graph.v1"
NODE_TYPES = {"external_ip", "account", "host", "service", "db_table", "secret_artifact", "webshell_file", "relay_proxy"}
RELATIONS = {"recon", "credential_access", "lateral_move", "db_query", "file_write", "proxy_relay", "exfil_suspect", "correlation"}
MAX_NODES = 200  # [가정]
MAX_EDGES = 500  # [가정]
UTC_Z = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")
IPV4 = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")
ALERT_SUFFIX = re.compile(r"(al-\d+-[0-9a-f]+)$")
LEGAL_TAGS = ("[법무 확인 필요]", "[외부 변호사 최종 확인 필요]")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Report:
    def __init__(self, target: str, kind: str) -> None:
        self.target = target
        self.kind = kind
        self.errors: list[dict[str, str]] = []
        self.warnings: list[dict[str, str]] = []
        self.info: dict[str, Any] = {}

    def fail(self, code: str, msg: str) -> None:
        self.errors.append({"code": code, "message": msg})

    def warn(self, code: str, msg: str) -> None:
        self.warnings.append({"code": code, "message": msg})

    @property
    def ok(self) -> bool:
        return not self.errors

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "kind": self.kind,
            "result": "PASS" if self.ok else "FAIL",
            "errors": self.errors,
            "warnings": self.warnings,
            "info": self.info,
            "disclaimer": DISCLAIMER,
            "legal_notice": "[외부 변호사 최종 확인 필요] 본 검증은 로컬 자체 무결성 참고용이며 공식 포렌식 증거능력을 보장하지 않습니다.",
        }


def walk(obj: Any, path: str = "$"):
    yield path, obj
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from walk(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from walk(v, f"{path}[{i}]")


def check_forbidden(rep: Report, docs: list[tuple[str, Any]]) -> None:
    for name, doc in docs:
        for path, node in walk(doc):
            if isinstance(node, dict):
                for k, v in node.items():
                    if k in FORBIDDEN_KEYS:
                        rep.fail("FORBIDDEN_FIELD", f"{name}:{path}.{k} 금지 필드(금전·과징금·신고의무 단정) 혼입")
                    if k == "regulatory_fine_estimate" and v not in ("", None):
                        rep.fail("FINE_ESTIMATE_NONEMPTY", f"{name}:{path}.{k} 는 항상 공란이어야 함")


def collect_strings(doc: Any) -> list[str]:
    return [n for _, n in walk(doc) if isinstance(n, str)]


def check_disclaimer(rep: Report, texts: list[str], where: str, native_notice_ok: bool = False) -> None:
    joined = "\n".join(texts)
    missing = [p for p in DISCLAIMER_PARTS if p not in joined]
    if not missing:
        return
    if native_notice_ok and "공식 포렌식 증거능력" in joined and "[외부 변호사 최종 확인 필요]" in joined:
        rep.warn(
            "DISCLAIMER_NATIVE_V030",
            f"{where}: v0.3.0 네이티브 legal_notice 만 존재(표준 면책 문구 '{DISCLAIMER}' 미포함). Phase 2.5 에서 표준 면책 문구 추가 권고.",
        )
        return
    rep.fail("DISCLAIMER_MISSING", f"{where}: 필수 면책 문구 누락 {missing}")


def is_utc_iso(ts: Any) -> bool:
    if not isinstance(ts, str) or not UTC_Z.match(ts.strip()):
        return False
    try:
        datetime.fromisoformat(ts.strip()[:-1] + "+00:00").astimezone(timezone.utc)
        return True
    except ValueError:
        return False


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def parse_manifest(text: str) -> tuple[dict[str, str], str, str]:
    files: dict[str, str] = {}
    root = ""
    prev = GENESIS
    for line in text.splitlines():
        if line.startswith("# bundle_root_hash "):
            root = line[len("# bundle_root_hash "):].strip()
        elif line.startswith("# prev_bundle_hash "):
            prev = line[len("# prev_bundle_hash "):].strip()
        elif line.strip():
            parts = line.split("  ", 1)
            if len(parts) == 2:
                files[parts[1].strip()] = parts[0].strip()
    return files, root, prev


def detect_gaps_in_raw(raw_lines: list[str]) -> list[str]:
    reasons: list[str] = []
    for idx, line in enumerate(raw_lines, 1):
        if not line.strip():
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            reasons.append(f"line {idx}: parse_error(JSON 파싱 불가)")
            continue
        if not isinstance(ev, dict):
            reasons.append(f"line {idx}: parse_error(객체 아님)")
            continue
        if ev.get("event_type") == "log_gap" or ev.get("log_gap") is True:
            reasons.append(f"line {idx}: log_gap({ev.get('gap_reason', 'unspecified')})")
            continue
        ts = ev.get("timestamp", ev.get("@timestamp"))
        if ts is None or ts == "":
            reasons.append(f"line {idx}: 타임스탬프 누락")
        elif not is_utc_iso(ts):
            reasons.append(f"line {idx}: 비표준 타임스탬프({ts})")
    return reasons


def find_evidence_levels(docs: list[Any]) -> list[tuple[str, str]]:
    out = []
    for doc in docs:
        for path, node in walk(doc):
            if isinstance(node, dict) and isinstance(node.get("evidence_level"), str):
                out.append((path, node["evidence_level"]))
    return out


INTEGRITY_CODES = {"MANIFEST_MISMATCH", "PAYLOAD_TAMPERED", "ENTRY_HASH_MISMATCH", "CHAIN_BREAK", "BUNDLE_ROOT_MISMATCH",
                   "CUSTODY_ROOT_MISMATCH", "PREV_BUNDLE_MISMATCH", "CHAIN_SEQ_REVERSED", "CHAIN_RECORD_INVALID"}
INCOMPLETE_CODES = {"FILE_MISSING", "MANIFEST_ENTRY_MISSING", "MANIFEST_FILE_MISSING", "CHAIN_SEQ_GAP", "RAW_LINE_MISSING",
                    "CHAIN_LENGTH_MISMATCH", "CUSTODY_COUNT_MISMATCH", "CHAIN_SEQ_INVALID"}


def verify_bundle(bundle: Path, leakledger_docs: list[tuple[str, Any]] | None = None) -> tuple[Report, dict[str, Any]]:
    rep = Report(str(bundle), "bundle")
    meta: dict[str, Any] = {"bundle_root_hash": None, "prev_bundle_hash": None}
    if not bundle.is_dir():
        rep.fail("BUNDLE_NOT_DIR", f"번들 디렉터리 없음: {bundle}")
        return rep, meta

    docs: list[tuple[str, Any]] = []
    texts: list[str] = []
    missing_required = False
    for name in BUNDLE_FILES + ("manifest.sha256",):
        if not (bundle / name).is_file():
            rep.fail("FILE_MISSING", f"필수 파일 누락: {name}")
            missing_required = True
    for p in sorted(bundle.glob("*.json")):
        try:
            d = load_json(p)
            docs.append((p.name, d))
            texts.extend(collect_strings(d))
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            rep.fail("JSON_INVALID", f"{p.name}: {e}")
    ll = leakledger_docs or []
    if missing_required:
        rep.info["chain_integrity"] = "incomplete"
        check_forbidden(rep, docs + ll)
        return rep, meta

    files, root_expected, prev_manifest = parse_manifest((bundle / "manifest.sha256").read_text(encoding="utf-8"))
    meta["prev_bundle_hash"] = prev_manifest
    for name in BUNDLE_FILES:
        if name not in files:
            rep.fail("MANIFEST_ENTRY_MISSING", f"manifest 에 {name} 항목 없음")
            continue
        if sha256_hex((bundle / name).read_bytes()) != files[name]:
            rep.fail("MANIFEST_MISMATCH", f"manifest 해시 불일치(변조 의심): {name}")
    for name in files:
        if name not in BUNDLE_FILES:
            if not (bundle / name).is_file():
                rep.fail("MANIFEST_FILE_MISSING", f"manifest 에 기록된 파일 없음: {name}")
            elif sha256_hex((bundle / name).read_bytes()) != files[name]:
                rep.fail("MANIFEST_MISMATCH", f"manifest 해시 불일치(변조 의심): {name}")

    custody: dict[str, Any] = {}
    try:
        c = load_json(bundle / "chain_of_custody.json")
        if isinstance(c, dict):
            custody = c
        else:
            rep.fail("CUSTODY_INVALID", "chain_of_custody.json 이 객체가 아님")
    except Exception as e:  # noqa: BLE001
        rep.fail("CUSTODY_INVALID", f"chain_of_custody.json 파싱 실패: {e}")
    if custody:
        texts.append(str(custody.get("legal_notice", "")))
        if custody.get("prev_bundle_hash") != prev_manifest:
            rep.fail("PREV_BUNDLE_MISMATCH", "custody.prev_bundle_hash 와 manifest prev_bundle_hash 불일치")
        if root_expected and custody.get("bundle_root_hash") != root_expected:
            rep.fail("CUSTODY_ROOT_MISMATCH", "custody.bundle_root_hash 와 manifest bundle_root_hash 불일치")

    raw_bytes = (bundle / "raw_window.jsonl").read_bytes()
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        rep.fail("RAW_NOT_UTF8", "raw_window.jsonl 이 UTF-8 이 아님")
        raw_text = raw_bytes.decode("utf-8", errors="replace")
    raw_lines = raw_text.splitlines()

    chain_lines = [l for l in (bundle / "chain.jsonl").read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()]
    prev = prev_manifest
    count = 0
    expected_seq = 1
    last_seq: int | None = None
    for i, line in enumerate(chain_lines):
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            rep.fail("CHAIN_RECORD_INVALID", f"chain.jsonl {i + 1}행 파싱 실패")
            continue
        if not isinstance(rec, dict):
            rep.fail("CHAIN_RECORD_INVALID", f"chain.jsonl {i + 1}행이 객체가 아님")
            continue
        seq = rec.get("seq")
        captured = str(rec.get("captured_at_utc", ""))
        if not isinstance(seq, int) or isinstance(seq, bool):
            rep.fail("CHAIN_SEQ_INVALID", f"chain {i + 1}행 seq 가 정수가 아님")
        else:
            if last_seq is not None and seq < last_seq:
                rep.fail("CHAIN_SEQ_REVERSED", f"chain seq 역전: {last_seq} -> {seq}")
            elif seq > expected_seq:
                rep.fail("CHAIN_SEQ_GAP", f"chain seq 누락/삭제: {expected_seq} 기대, {seq} 발견")
            elif seq < expected_seq and not (last_seq is not None and seq < last_seq):
                rep.fail("CHAIN_SEQ_GAP", f"chain seq 중복: {seq}")
            last_seq = seq
            expected_seq = seq + 1
        if rec.get("prev_hash") != prev:
            rep.fail("CHAIN_BREAK", f"chain 연결 끊김 at seq {seq}")
        if i >= len(raw_lines):
            rep.fail("RAW_LINE_MISSING", f"raw_window 라인 없음 at seq {seq}")
        else:
            if rec.get("payload_sha256") != sha256_hex(raw_lines[i].encode("utf-8")):
                rep.fail("PAYLOAD_TAMPERED", f"raw_window 변조 at seq {seq}")
        entry = sha256_hex(f"{seq}|{captured}|{rec.get('prev_hash', '')}|{rec.get('payload_sha256', '')}".encode("utf-8"))
        if rec.get("entry_hash") != entry:
            rep.fail("ENTRY_HASH_MISMATCH", f"entry_hash 불일치 at seq {seq}")
        prev = str(rec.get("entry_hash", ""))
        count += 1
    if count != len([l for l in raw_lines if l.strip()]):
        rep.fail("CHAIN_LENGTH_MISMATCH", f"chain 레코드 수({count}) != raw_window 라인 수({len(raw_lines)}) — 삭제/추가 의심")
    if isinstance(custody.get("chain_entries"), int) and custody["chain_entries"] != count:
        rep.fail("CUSTODY_COUNT_MISMATCH", f"custody.chain_entries({custody['chain_entries']}) != chain 레코드 수({count})")
    if root_expected and root_expected != prev:
        rep.fail("BUNDLE_ROOT_MISMATCH", "bundle_root_hash 가 마지막 entry_hash 와 불일치")
    # 블루↔DFIR 공통 경보 키 계약 v1 정합성 검증 (alert.json 내 존재 시 엄격 대조, v0.3.0 하위 호환 유지)
    alert_doc = next((d for name, d in docs if name == "alert.json" and isinstance(d, dict)), None)
    if isinstance(alert_doc, dict):
        a_bid = alert_doc.get("bundle_id")
        if a_bid is not None and str(a_bid) != str(custody.get("bundle_id", "")):
            rep.fail(
                "ALERT_BUNDLE_ID_MISMATCH",
                f"alert.json bundle_id({a_bid}) != custody.bundle_id({custody.get('bundle_id')})",
            )
        a_head = alert_doc.get("chain_head_hash")
        if a_head is not None and root_expected and str(a_head) != str(root_expected):
            rep.fail(
                "ALERT_CHAIN_HEAD_MISMATCH",
                f"alert.json chain_head_hash({a_head}) != custody.bundle_root_hash({root_expected})",
            )
        a_ip_anon = alert_doc.get("src_ip_anon")
        if isinstance(a_ip_anon, str) and a_ip_anon and not a_ip_anon.endswith("/24") and not a_ip_anon.startswith(("anon:", "distributed:", "cross-ip:")):
            m_ip = IPV4.search(a_ip_anon)
            if m_ip and m_ip.group(4) != "0" and not a_ip_anon.startswith("127."):
                rep.fail("ALERT_UNMASKED_IP", f"alert.json src_ip_anon 에 비마스킹 IP 포함: {a_ip_anon}")

    meta["bundle_root_hash"] = custody.get("bundle_root_hash") or root_expected or prev

    codes = {e["code"] for e in rep.errors}
    integrity = "tampered" if codes & INTEGRITY_CODES else ("incomplete" if codes & INCOMPLETE_CODES else "verified")
    rep.info["chain_integrity"] = integrity
    rep.info["chain_entries"] = count
    rep.info["bundle_root_hash"] = meta["bundle_root_hash"]
    rep.info["prev_bundle_hash"] = prev_manifest

    gap_reasons = detect_gaps_in_raw(raw_lines)
    for k in ("dropped_events_count", "parse_error_count", "log_gap_records_in_window"):
        v = custody.get(k)
        if isinstance(v, int) and v > 0:
            gap_reasons.append(f"custody.{k}={v}")
    for name, d in ll:
        for path, node in walk(d):
            if isinstance(node, dict) and node.get("has_log_gap") is True:
                gap_reasons.append(f"{name}:{path}.has_log_gap=true")
    levels = find_evidence_levels([d for _, d in docs] + [d for _, d in ll])
    has_gap = bool(gap_reasons)
    rep.info["has_log_gap"] = has_gap
    rep.info["log_gap_reasons"] = gap_reasons[:20]
    rep.info["evidence_levels"] = [lv for _, lv in levels]
    for path, lv in levels:
        if lv not in ALLOWED_LEVELS:
            rep.fail("EVIDENCE_LEVEL_INVALID", f"{path}: 허용되지 않은 evidence_level '{lv}'")
        if has_gap and lv == CONFIRMED:
            rep.fail("LOG_GAP_NOT_DOWNGRADED", f"{path}: log_gap 존재 시 evidence_level 은 '추정' 또는 '미확인' 이어야 함")

    check_forbidden(rep, docs + ll)
    ll_texts = [s for _, d in ll for s in collect_strings(d)]
    check_disclaimer(rep, texts + ll_texts, "bundle", native_notice_ok=True)
    return rep, meta


def find_leakledger_for(bundle: Path, bundles_root: Path) -> list[tuple[str, Any]]:
    m = ALERT_SUFFIX.search(bundle.name)
    if not m:
        return []
    fname = f"leakledger_draft_{m.group(1)}.json"
    for base in (bundle, bundles_root, bundles_root.parent, bundles_root / "leakledger", bundles_root.parent / "leakledger"):
        p = base / fname
        if p.is_file():
            try:
                return [(str(p), load_json(p))]
            except Exception:  # noqa: BLE001
                return []
    return []


def verify_bundles_dir(root: Path) -> Report:
    rep = Report(str(root), "bundles_dir")
    if not root.is_dir():
        rep.fail("DIR_NOT_FOUND", f"디렉터리 없음: {root}")
        return rep
    bundles = sorted(p for p in root.iterdir() if p.is_dir() and (p / "manifest.sha256").is_file())
    if not bundles:
        rep.fail("NO_BUNDLES", "manifest.sha256 을 가진 번들 디렉터리가 없음")
        return rep
    metas = []
    results = []
    for b in bundles:
        r, m = verify_bundle(b, find_leakledger_for(b, root))
        results.append(r)
        metas.append((b, m))
        for e in r.errors:
            rep.fail(e["code"], f"{b.name}: {e['message']}")
        for w in r.warnings:
            rep.warn(w["code"], f"{b.name}: {w['message']}")
    # 번들 디렉터리명은 호스트명이 앞에 오므로 이름 정렬이 생성 순서를 보장하지 않는다.
    # 따라서 prev_bundle_hash -> bundle_root_hash 연결 관계로 순서를 복원한다.
    by_prev: dict[str, list] = {}
    for item in metas:
        by_prev.setdefault(str(item[1]["prev_bundle_hash"]), []).append(item)
    roots = [it for it in metas if it[1]["prev_bundle_hash"] == GENESIS]
    ordered: list = []
    if len(roots) == 1:
        cur = roots[0]
        seen: set[str] = set()
        while cur is not None and cur[0].name not in seen:
            ordered.append(cur)
            seen.add(cur[0].name)
            nxt = by_prev.get(str(cur[1]["bundle_root_hash"]), [])
            if len(nxt) > 1:
                rep.fail("BUNDLE_CHAIN_FORK", f"{cur[0].name} 을 이전 번들로 가리키는 번들이 {len(nxt)}개(분기)")
            cur = nxt[0] if nxt else None
        unlinked = sorted(it[0].name for it in metas if it[0].name not in seen)
        if unlinked:
            rep.fail("BUNDLE_CHAIN_BREAK", f"GENESIS 부터 연결되지 않는 번들: {unlinked} (prev_bundle_hash 불일치 또는 중간 번들 누락)")
    elif not roots:
        rep.fail("BUNDLE_CHAIN_BREAK", "GENESIS(prev_bundle_hash=0*64) 로 시작하는 번들이 없음 — 첫 번들 누락 또는 prev_bundle_hash 불일치")
    else:
        rep.fail("BUNDLE_CHAIN_FORK", f"GENESIS 로 시작하는 번들이 {len(roots)}개")
    rep.info["bundle_count"] = len(metas)
    rep.info["chain_order"] = [it[0].name for it in ordered]
    rep.info["bundles"] = [r.to_dict() for r in results]
    return rep


def check_masked_ips(rep: Report, doc: Any) -> None:
    for path, node in walk(doc):
        if isinstance(node, dict):
            for k, v in node.items():
                if k.endswith("_masked") or k == "label_masked":
                    vals = v if isinstance(v, list) else [v]
                    for s in vals:
                        if isinstance(s, str):
                            for m in IPV4.finditer(s):
                                if not (m.group(4) == "0" and s[m.end():m.end() + 3] == "/24"):
                                    rep.fail("UNMASKED_IP", f"{path}.{k}: 마스킹되지 않은 IPv4 '{s}'")


def verify_graph(path: Path) -> Report:
    rep = Report(str(path), "graph_json")
    try:
        doc = load_json(path)
    except Exception as e:  # noqa: BLE001
        rep.fail("JSON_INVALID", f"JSON 파싱 실패: {e}")
        return rep
    if not isinstance(doc, dict):
        rep.fail("SCHEMA_INVALID", "최상위가 객체가 아님")
        return rep
    if doc.get("schema_version") != GRAPH_SCHEMA:
        rep.fail("SCHEMA_VERSION", f"schema_version 은 '{GRAPH_SCHEMA}' 이어야 함")
    for key in ("incident_summary", "timeline", "evidence_status", "affected_assets", "damage_scope",
                "legal_review_items", "attack_chain_graph", "disclaimer"):
        if key not in doc:
            rep.fail("REQUIRED_MISSING", f"필수 키 누락: {key}")
    summ = doc.get("incident_summary") if isinstance(doc.get("incident_summary"), dict) else {}
    if summ.get("target_track") != "ops_incident_draft":
        rep.fail("SUMMARY_INVALID", "incident_summary.target_track 은 'ops_incident_draft' 이어야 함")
    if summ.get("status") != "draft_unverified":
        rep.fail("SUMMARY_INVALID", "incident_summary.status 는 'draft_unverified' 이어야 함")

    es = doc.get("evidence_status") if isinstance(doc.get("evidence_status"), dict) else {}
    level = es.get("evidence_level")
    if level not in ALLOWED_LEVELS:
        rep.fail("EVIDENCE_LEVEL_INVALID", f"evidence_status.evidence_level 허용값 아님: {level}")
    if es.get("chain_integrity") not in ("verified", "tampered", "incomplete", "unverified"):
        rep.fail("CHAIN_INTEGRITY_INVALID", f"evidence_status.chain_integrity 허용값 아님: {es.get('chain_integrity')}")

    gap_reasons: list[str] = []
    if es.get("has_log_gap") is True:
        gap_reasons.append("evidence_status.has_log_gap=true")
    for k in ("dropped_events_count", "parse_error_count"):
        if isinstance(es.get(k), int) and es[k] > 0:
            gap_reasons.append(f"evidence_status.{k}={es[k]}")
    timeline = doc.get("timeline") if isinstance(doc.get("timeline"), list) else []
    last = None
    for i, ev in enumerate(timeline):
        if not isinstance(ev, dict):
            continue
        if ev.get("kind") == "log_gap" or ev.get("log_gap") is True:
            gap_reasons.append(f"timeline[{i}] log_gap({ev.get('gap_reason', 'marker')})")
            continue
        ts = ev.get("timestamp_utc")
        if ts in (None, ""):
            gap_reasons.append(f"timeline[{i}] 타임스탬프 누락")
        elif not is_utc_iso(ts):
            gap_reasons.append(f"timeline[{i}] 비표준 타임스탬프")
        else:
            if last is not None and ts < last:
                rep.warn("TIMELINE_ORDER", f"timeline[{i}] 시간 역순")
            last = ts

    graph = doc.get("attack_chain_graph") if isinstance(doc.get("attack_chain_graph"), dict) else {}
    nodes = graph.get("nodes") if isinstance(graph.get("nodes"), list) else []
    edges = graph.get("edges") if isinstance(graph.get("edges"), list) else []
    ids = set()
    for n in nodes:
        if not isinstance(n, dict):
            continue
        ids.add(n.get("id"))
        if n.get("node_type") not in NODE_TYPES:
            rep.fail("NODE_TYPE_INVALID", f"node {n.get('id')}: node_type 허용값 아님 {n.get('node_type')}")
        if n.get("compromise_confidence") not in ("observed", "inferred", "unknown"):
            rep.fail("NODE_CONFIDENCE_INVALID", f"node {n.get('id')}: compromise_confidence 허용값 아님")
    gap_edges = 0
    for e in edges:
        if not isinstance(e, dict):
            continue
        if e.get("source") not in ids or e.get("target") not in ids:
            rep.fail("EDGE_DANGLING", f"edge {e.get('id')}: source/target 노드 없음")
        if e.get("relation") not in RELATIONS:
            rep.fail("EDGE_RELATION_INVALID", f"edge {e.get('id')}: relation 허용값 아님 {e.get('relation')}")
        if e.get("is_gap_inferred") is True:
            gap_edges += 1
    if gap_edges and not gap_reasons:
        rep.warn("GAP_EDGE_WITHOUT_GAP", "is_gap_inferred 엣지가 있으나 log_gap 근거가 기록되지 않음")
    if (len(nodes) > MAX_NODES or len(edges) > MAX_EDGES) and graph.get("truncated") is not True:
        rep.fail("GRAPH_LIMIT_EXCEEDED", f"노드 {len(nodes)}/{MAX_NODES}, 엣지 {len(edges)}/{MAX_EDGES} 초과인데 truncated != true")
    if "truncated" in graph and not isinstance(graph["truncated"], bool):
        rep.fail("TRUNCATED_INVALID", "attack_chain_graph.truncated 는 boolean")
    rep.info.update({"nodes": len(nodes), "edges": len(edges), "gap_inferred_edges": gap_edges,
                     "has_log_gap": bool(gap_reasons), "log_gap_reasons": gap_reasons[:20], "evidence_level": level})

    if gap_reasons and level == CONFIRMED:
        rep.fail("LOG_GAP_NOT_DOWNGRADED", "log_gap 존재 시 evidence_level 은 '추정' 또는 '미확인' 이어야 함")
    if gap_reasons and es.get("has_log_gap") is not True:
        rep.fail("HAS_LOG_GAP_FLAG_MISSING", "log_gap 근거가 있으나 evidence_status.has_log_gap != true")
    ds = doc.get("damage_scope") if isinstance(doc.get("damage_scope"), dict) else {}
    if ds.get("stage") not in (None, "T+1h", "T+24h", "T+72h"):
        rep.fail("STAGE_INVALID", f"damage_scope.stage 허용값 아님: {ds.get('stage')}")

    items = doc.get("legal_review_items") if isinstance(doc.get("legal_review_items"), list) else []
    for i, it in enumerate(items):
        s = json.dumps(it, ensure_ascii=False)
        if not any(t in s for t in LEGAL_TAGS):
            rep.fail("LEGAL_TAG_MISSING", f"legal_review_items[{i}] 에 [법무 확인 필요] 표기 없음")

    check_masked_ips(rep, doc)
    check_forbidden(rep, [(path.name, doc)])
    disc = doc.get("disclaimer", "")
    check_disclaimer(rep, [disc] if isinstance(disc, str) else [], "graph_json.disclaimer")
    return rep


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ARTEX DFIR 증거 체인 로컬 검증 (법률·손해사정 자문 아님 / 공식 포렌식 증거 아님)")
    ap.add_argument("--bundle", type=Path, help="단일 스냅샷 번들 디렉터리")
    ap.add_argument("--bundles-dir", type=Path, help="여러 번들을 담은 디렉터리(번들 간 체인 검증)")
    ap.add_argument("--graph-json", type=Path, action="append", default=[], help="dfir-inspector-graph.v1 JSON (반복 가능)")
    ap.add_argument("--leakledger", type=Path, action="append", default=[], help="--bundle 과 함께 검사할 leakledger 초안 JSON")
    ap.add_argument("--json", action="store_true", help="JSON 출력")
    args = ap.parse_args(argv)
    if not (args.bundle or args.bundles_dir or args.graph_json):
        ap.error("--bundle, --bundles-dir, --graph-json 중 하나 이상 필요")

    reports: list[Report] = []
    if args.bundle:
        ll = []
        for p in args.leakledger:
            try:
                ll.append((str(p), load_json(p)))
            except Exception as e:  # noqa: BLE001
                r = Report(str(p), "leakledger")
                r.fail("JSON_INVALID", str(e))
                reports.append(r)
        if not ll:
            ll = find_leakledger_for(args.bundle, args.bundle.parent)
        reports.append(verify_bundle(args.bundle, ll)[0])
    if args.bundles_dir:
        reports.append(verify_bundles_dir(args.bundles_dir))
    for g in args.graph_json:
        reports.append(verify_graph(g))

    ok = all(r.ok for r in reports)
    if args.json:
        print(json.dumps({"result": "PASS" if ok else "FAIL", "reports": [r.to_dict() for r in reports],
                          "disclaimer": DISCLAIMER}, ensure_ascii=False, indent=2))
    else:
        for r in reports:
            print(f"[{'PASS' if r.ok else 'FAIL'}] {r.kind}: {r.target}")
            for e in r.errors:
                print(f"  - ERROR {e['code']}: {e['message']}")
            for w in r.warnings:
                print(f"  - WARN  {w['code']}: {w['message']}")
        print(f"결과: {'PASS' if ok else 'FAIL'}")
        print(f"면책: {DISCLAIMER} [외부 변호사 최종 확인 필요]")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
