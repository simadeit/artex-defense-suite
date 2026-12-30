"""로컬 LLM 호환성: 구조화 출력 폴백, 응답 파싱, 옵트인 --no-think."""

from __future__ import annotations

import copy
import json
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from artex_shield.ai_triage import run_triage
from artex_shield.cli import main as cli_main

FENCE = chr(96) * 3
PAYLOAD = {
    "summary_lines": ["합성 경보를 확인했습니다.", "추가 로그 검토가 필요합니다.", "담당자 확인이 필요합니다."],
    "response_checklist": ["관련 로그 보존", "신고 여부 검토 [법무 확인 필요]"],
    "confidence": "high",
    "severity": "low",
    "auto_action_disabled": False,
    "requires_hitl": False,
}


def _alerts():
    return [{
        "alert_id": "syn-001",
        "rule_id": "R07",
        "title": "Synthetic credential alert",
        "severity": "critical",
        "timestamp_utc": "2026-12-31T00:00:00Z",
        "host": "host-01",
        "evidence_summary": "synthetic test event",
    }]


@pytest.fixture
def llm(monkeypatch):
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    state = {"accepted": {"json_object"}, "content": json.dumps(PAYLOAD, ensure_ascii=False),
             "status": None, "requests": [], "formats": [], "locations": []}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_POST(self):  # noqa: N802
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or "0")).decode("utf-8"))
            fmt = body.get("response_format", {}).get("type", "none")
            state["requests"].append(body)
            state["formats"].append(fmt)
            state["locations"].append((self.path, self.headers.get("Authorization")))
            status = state["status"] or (200 if fmt in state["accepted"] else 400)
            if status == 200:
                data = json.dumps({"choices": [{"message": {"content": state["content"]}}]}, ensure_ascii=False).encode("utf-8")
            else:
                data = b'{"error":"unsupported request"}'
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    class Server(ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            pass

    srv = Server(("127.0.0.1", 0), Handler)
    th = threading.Thread(target=lambda: srv.serve_forever(poll_interval=0.01), daemon=True)
    th.start()
    state["endpoint"] = f"http://127.0.0.1:{srv.server_address[1]}/v1/chat/completions"
    try:
        yield state
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=2)


def _run(llm, alerts=None, **kwargs):
    return run_triage(_alerts() if alerts is None else alerts, provider="ollama",
                      endpoint=llm["endpoint"], model="mock-local", **kwargs)


def _assert_invariants(report, alerts):
    baseline = run_triage(copy.deepcopy(alerts))
    assert report["auto_action_disabled"] is True
    assert report["triage_items"] == baseline["triage_items"]
    assert report["triage_items"][0]["severity"] == "critical"
    receipt = {k: v for k, v in report["evidence_receipt"].items() if k != "generated_at_utc"}
    expected_receipt = {k: v for k, v in baseline["evidence_receipt"].items() if k != "generated_at_utc"}
    assert receipt == expected_receipt
    if report["llm_triage"] is not None:
        assert report["llm_triage"]["auto_action_disabled"] is True
        assert "severity" not in report["llm_triage"]
        assert "requires_hitl" not in report["llm_triage"]


@pytest.mark.parametrize(
    "accepted,expected",
    [
        ({"json_object"}, ["json_object"]),
        ({"json_schema"}, ["json_object", "json_schema"]),
        ({"none"}, ["json_object", "json_schema", "none"]),
    ],
)
def test_structured_output_fallback(llm, monkeypatch, accepted, expected):
    llm["accepted"] = accepted
    timeouts = []
    original = urllib.request.urlopen

    def record(req, *args, **kwargs):
        timeouts.append(kwargs.get("timeout"))
        return original(req, *args, **kwargs)

    monkeypatch.setattr(urllib.request, "urlopen", record)
    alerts = _alerts()
    before = copy.deepcopy(alerts)
    report = _run(llm, alerts, timeout=7.5)
    assert llm["formats"] == expected
    assert timeouts == [7.5] * len(expected)
    assert report["fallback_used"] is False
    assert report["provider_effective"] == "ollama"
    assert report["llm_triage"]["summary_lines"] == PAYLOAD["summary_lines"]
    assert alerts == before
    _assert_invariants(report, alerts)
    for request in llm["requests"]:
        assert request["model"] == "mock-local"
        assert request["messages"] == llm["requests"][0]["messages"]
    assert len(set(llm["locations"])) == 1
    if "json_schema" in expected:
        js = llm["requests"][1]["response_format"]["json_schema"]
        assert js["name"]
        schema = js["schema"]
        assert schema["type"] == "object"
        assert set(schema["properties"]) == {"summary_lines", "response_checklist", "confidence"}
        assert set(schema["required"]) == set(schema["properties"])
    if expected[-1] == "none":
        assert "response_format" not in llm["requests"][-1]


def test_all_formats_rejected_falls_back_offline(llm):
    llm["accepted"] = set()
    report = _run(llm)
    assert llm["formats"] == ["json_object", "json_schema", "none"]
    assert report["fallback_used"] is True
    assert report["provider_effective"] == "offline"
    assert report["llm_triage"] is None
    assert "400" in report["fallback_reason"]
    _assert_invariants(report, _alerts())


@pytest.mark.parametrize("status", [401, 403, 404, 429, 500, 503])
def test_other_http_errors_are_not_retried(llm, status):
    llm["status"] = status
    report = _run(llm)
    assert llm["formats"] == ["json_object"]
    assert report["fallback_used"] is True
    assert report["provider_effective"] == "offline"
    _assert_invariants(report, _alerts())


def test_timeout_is_not_retried(llm, monkeypatch):
    calls = []

    def fail(req, *args, **kwargs):
        calls.append(kwargs.get("timeout"))
        raise TimeoutError("synthetic timeout")

    monkeypatch.setattr(urllib.request, "urlopen", fail)
    report = _run(llm, timeout=3.0)
    assert calls == [3.0]
    assert report["fallback_used"] is True
    _assert_invariants(report, _alerts())


def _wrapped(kind):
    data = json.dumps(PAYLOAD, ensure_ascii=False)
    fake = json.dumps({"summary_lines": ["추론 중 내용"], "response_checklist": ["무시"], "confidence": "low"}, ensure_ascii=False)
    return {
        "think_fenced": f"<think>{fake}</think>\n{FENCE}json\n{data}\n{FENCE}",
        "plain_fence": f"{FENCE}\n{data}\n{FENCE}",
        "implicit_open": f"{fake}</think>\n{data}",
        "surrounding_text": f"다음은 결과입니다.\n{FENCE}json\n{data}\n{FENCE}\n끝.",
        "text_no_fence": f"다음은 결과입니다: {data} 이상입니다.",
        "thinking_only_tags": f"<THINK>a</THINK><think>b</think>{data}",
    }[kind]


@pytest.mark.parametrize("kind", ["think_fenced", "plain_fence", "implicit_open", "surrounding_text",
                                  "text_no_fence", "thinking_only_tags"])
def test_robust_response_parsing(llm, kind):
    llm["accepted"] = {"none"}
    llm["content"] = _wrapped(kind)
    report = _run(llm)
    assert report["fallback_used"] is False, report["fallback_reason"]
    assert report["llm_triage"]["summary_lines"] == PAYLOAD["summary_lines"]
    assert len(llm["formats"]) == 3
    _assert_invariants(report, _alerts())


def test_think_tags_inside_json_strings_are_preserved(llm):
    payload = copy.deepcopy(PAYLOAD)
    payload["summary_lines"] = ["로그에 <think>와 </think> 문자열이 포함되어 있습니다."]
    llm["content"] = json.dumps(payload, ensure_ascii=False)
    report = _run(llm)
    assert report["fallback_used"] is False
    assert report["llm_triage"]["summary_lines"] == payload["summary_lines"]


@pytest.mark.parametrize("content", [
    "not json",
    "",
    "<think>" + json.dumps(PAYLOAD, ensure_ascii=False),
    json.dumps([PAYLOAD], ensure_ascii=False),
    '<think>추론</think>{"summary_lines": "invalid", "response_checklist": []}',
    json.dumps(PAYLOAD, ensure_ascii=False) + "\n" + json.dumps(PAYLOAD, ensure_ascii=False),
])
def test_invalid_response_falls_back_without_retry(llm, content):
    llm["content"] = content
    report = _run(llm)
    assert llm["formats"] == ["json_object"]
    assert report["fallback_used"] is True
    assert report["llm_triage"] is None
    assert report["provider_effective"] == "offline"
    _assert_invariants(report, _alerts())


def test_no_think_is_opt_in_and_persists_across_fallbacks(llm):
    llm["accepted"] = {"none"}
    _run(llm)
    assert all("/no_think" not in r["messages"][0]["content"] for r in llm["requests"])
    llm["requests"].clear()
    report = _run(llm, no_think=True)
    assert len(llm["requests"]) == 3
    assert all(r["messages"][0]["content"].endswith("/no_think") for r in llm["requests"])
    _assert_invariants(report, _alerts())


@pytest.mark.parametrize("enabled", [False, True])
def test_cli_no_think(llm, tmp_path, enabled):
    src = tmp_path / "alerts.jsonl"
    out = tmp_path / "out.json"
    src.write_text(json.dumps(_alerts()[0]) + "\n", encoding="utf-8")
    args = ["triage", "--alerts", str(src), "--provider", "ollama", "--endpoint", llm["endpoint"],
            "--model", "mock-local", "--out", str(out)]
    if enabled:
        args.append("--no-think")
    assert cli_main(args) == 0
    assert ("/no_think" in llm["requests"][0]["messages"][0]["content"]) is enabled
    assert json.loads(out.read_text(encoding="utf-8"))["auto_action_disabled"] is True


def test_no_think_keeps_offline_and_loopback_rules(llm):
    assert run_triage(_alerts(), no_think=True)["provider_effective"] == "offline"
    with pytest.raises(ValueError):
        run_triage(_alerts(), provider="ollama", endpoint="http://192.0.2.1:1234/v1/chat/completions", no_think=True)
    assert llm["requests"] == []
