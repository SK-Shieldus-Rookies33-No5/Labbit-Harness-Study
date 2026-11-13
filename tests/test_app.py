"""전체 흐름 통합 테스트: 실제 구현을 조립하고 모델과 HTTP 전송만 대체한다."""

import json

import httpx

from base_harness.app import Harness
from base_harness.audit import read_events
from base_harness.config import HarnessConfig, PolicyConfig
from base_harness.model import ScriptedClient
from base_harness.tools.builtin import http_get_tool, report_finding_tool
from base_harness.types import (
    FinishReason,
    Message,
    ModelResponse,
    StopReason,
    ToolCall,
    Verdict,
)


def _calls(*calls: ToolCall) -> ModelResponse:
    return ModelResponse(Message("assistant", tool_calls=calls), FinishReason.TOOL_CALLS)


def _text(text: str) -> ModelResponse:
    return ModelResponse(Message("assistant", text), FinishReason.STOP)


def _harness(tmp_path, script) -> tuple[Harness, ScriptedClient]:
    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, headers={"server": "demo"}, text="hello")
    )
    model = ScriptedClient(script)
    config = HarnessConfig(policy=PolicyConfig(allowed_hosts=("127.0.0.1:8080",)), log_dir=tmp_path)
    tools = [http_get_tool(transport=transport), report_finding_tool()]
    return Harness(config, model=model, tools=tools), model


def test_scan_flow_produces_linked_log_and_reports(tmp_path):
    finding_args = {
        "check": "security-headers",
        "verdict": "FAIL",
        "title": "보안 헤더 누락",
        "target": "http://127.0.0.1:8080/",
        "rationale": "응답에 CSP 헤더가 없다.",
        "evidence": [{"call_id": "c1", "note": "GET / 응답 헤더"}],
    }
    harness, model = _harness(
        tmp_path,
        [
            _calls(ToolCall("c1", "http_get", {"url": "http://127.0.0.1:8080/"})),
            _calls(ToolCall("c2", "report_finding", finding_args)),
            _text("점검 완료"),
        ],
    )
    output = harness.run("보안 헤더 점검")
    result = output.result

    assert result.stop_reason is StopReason.COMPLETED
    assert (result.steps, result.tool_calls) == (3, 2)
    assert [f.verdict for f in result.findings] == [Verdict.FAIL]
    # 모델은 도구 결과 본문에서 증거 id를 볼 수 있다.
    assert model.calls[1][0][-1].content.startswith("[call_id=c1 status=ok]\n")

    events = read_events(output.log_path)
    assert [e["event"] for e in events][0] == "run_start"
    assert events[-1]["event"] == "run_end"
    logged_calls = {e["data"]["call_id"] for e in events if e["event"] == "tool_result"}
    report = json.loads(output.reports["json"].read_text(encoding="utf-8"))
    cited = {ref["call_id"] for f in report["findings"] for ref in f["evidence"]}
    assert cited <= logged_calls  # 판정의 증거가 로그에서 추적된다
    assert report["summary"]["FAIL"] == 1
    assert report["run"]["log_path"] == str(output.log_path)
    assert "보안 헤더 누락" in output.reports["markdown"].read_text(encoding="utf-8")


def test_out_of_scope_target_is_blocked_and_logged(tmp_path):
    harness, model = _harness(
        tmp_path,
        [_calls(ToolCall("c1", "http_get", {"url": "http://example.com/"})), _text("차단됨")],
    )
    output = harness.run("범위 밖 요청")

    assert "status=blocked" in model.calls[1][0][-1].content
    blocks = [e for e in read_events(output.log_path) if e["event"] == "policy_block"]
    assert len(blocks) == 1 and "url_scope" in blocks[0]["data"]["reason"]


def test_unverified_fail_is_rejected(tmp_path):
    args = {
        "check": "sqli",
        "verdict": "FAIL",
        "title": "t",
        "target": "http://127.0.0.1:8080/",
        "rationale": "추정",
    }
    harness, _ = _harness(tmp_path, [_calls(ToolCall("c1", "report_finding", args)), _text("끝")])
    assert harness.run("근거 없는 판정").result.findings == ()


def test_runs_do_not_share_state(tmp_path):
    harness, _ = _harness(tmp_path, [_text("a"), _text("b")])
    first, second = harness.run("1"), harness.run("2")
    assert first.result.run_id != second.result.run_id
    assert first.log_path != second.log_path
