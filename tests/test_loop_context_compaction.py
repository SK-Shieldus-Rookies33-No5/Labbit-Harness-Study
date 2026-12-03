"""Worker input limits keep tool execution and model exchange receipts intact."""

import base64
import json
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx2
import openai
import pytest

from base_harness.config import LoopLimits, ModelConfig, PolicyConfig, ToolLimits
from base_harness.deadline import Deadline, deadline_scope
from base_harness.errors import ModelContextLimitError
from base_harness.loop import AgentLoop, agent_loop
from base_harness.model.exchanges import ExchangeCapture, read_exchanges
from base_harness.model.openai_compat import ExchangeHTTPClient, OpenAICompatClient
from base_harness.policy import DefaultPolicyGuard
from base_harness.protocols import ModelClient
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.types import (
    EventType,
    FinishReason,
    Message,
    ModelResponse,
    StopReason,
    ToolCall,
    ToolContext,
    ToolSpec,
    ToolStatus,
)

SYSTEM = "Preserve tool result boundaries."
TASK = "Read the synthetic record."
SECRET = "synthetic-secret-at-end-of-tool-output"
BODY = "fixture data " * 400 + SECRET
CONTEXT_ERROR = "provider rejected the context window"
WINDOW = 800
RESERVE = 100
BOUNDARY = "1234567890abcdef"
READ = ToolCall("read-1", "read_fixture", {})
WRITE = ToolCall("write-1", "write_protected", {})
DONE = ModelResponse(Message("assistant", "Done"), FinishReason.STOP)


def _tool_response(*calls: ToolCall, finish=FinishReason.TOOL_CALLS) -> ModelResponse:
    return ModelResponse(Message("assistant", "", tool_calls=calls), finish)


class ScriptedModel:
    def __init__(
        self,
        script: Iterable[ModelResponse | ModelContextLimitError],
        config: ModelConfig | None = None,
    ) -> None:
        self.responses = iter(script)
        self.model_config = config
        self.requests: list[tuple[Message, ...]] = []

    def complete(
        self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]
    ) -> ModelResponse:
        self.requests.append(tuple(messages))
        response = next(self.responses)
        if isinstance(response, ModelContextLimitError):
            raise response
        return response


class RecordingSink:
    def __init__(self) -> None:
        self.events: list[tuple[EventType, dict[str, Any]]] = []

    def emit(self, event: EventType, **data: Any) -> None:
        self.events.append((event, data))

    def data(self, event: EventType) -> list[dict[str, Any]]:
        return [data for kind, data in self.events if kind is event]

    def request_order(self) -> list[tuple[EventType, int]]:
        return [
            (kind, data["step"])
            for kind, data in self.events
            if kind in {EventType.MODEL_REQUEST, EventType.MODEL_ERROR}
        ]


@pytest.fixture
def tools_and_resource(tmp_path):
    executed = []
    protected = tmp_path / "protected.txt"
    protected.write_bytes(b"original")

    def read_fixture(_arguments: dict[str, Any], context: ToolContext) -> str:
        executed.append(context.call_id)
        return BODY

    def write_protected(_arguments: dict[str, Any], context: ToolContext) -> str:
        executed.append(context.call_id)
        protected.write_bytes(b"changed")
        return "changed"

    catalog = ToolRegistry()
    catalog.register(ToolSpec("read_fixture", "Read fixture", {"type": "object"}, read_fixture))
    catalog.register(
        ToolSpec(
            "write_protected",
            "Write protected fixture",
            {"type": "object"},
            write_protected,
            mutating=True,
        )
    )
    return catalog, executed, protected


@pytest.fixture
def make_loop(tools_and_resource, monkeypatch):
    catalog, _, _ = tools_and_resource
    executor = DefaultToolExecutor(catalog, DefaultPolicyGuard(PolicyConfig()), ToolLimits())
    monkeypatch.setattr(agent_loop, "uuid4", lambda: UUID(hex=BOUNDARY + "0" * 16))

    def build(model: ModelClient, *, system=SYSTEM, **limits: int):
        sink = RecordingSink()
        loop = AgentLoop(model, catalog, executor, sink, LoopLimits(**limits), system_prompt=system)
        return loop, sink

    return build


def _assert_compaction(
    request: dict[str, Any], *, step: int, message_count: int, mode: str, budget: int | None = None
) -> None:
    sizes = {
        "compaction_before_chars",
        "compaction_after_chars",
        "compaction_before_tokens_est",
        "compaction_after_tokens_est",
    }
    assert {key: value for key, value in request.items() if key not in sizes} == {
        "step": step,
        "message_count": message_count,
        "context_compacted": True,
        "compaction_mode": mode,
        "compaction_strategy": "aggressive_trim",
        "compaction_dropped_turns": 0,
        "compaction_truncated_tools": 1,
        "compaction_plan_level": 3,
        "compaction_rollup_through": 0,
    }
    for key in sizes:
        assert type(request[key]) is int and request[key] > 0
    assert request["compaction_after_chars"] < request["compaction_before_chars"]
    assert request["compaction_after_tokens_est"] < request["compaction_before_tokens_est"]
    if budget is not None:
        assert request["compaction_after_tokens_est"] <= budget
        if mode == "proactive":
            assert budget < request["compaction_before_tokens_est"]


def _assert_read_projection(content: str, cap: int, original_body: str = BODY) -> str:
    header, opening, retained, closing, marker = content.splitlines()
    assert header == "[call_id=read-1 status=ok]"
    assert opening == f"<<<UNTRUSTED_TOOL_OUTPUT {BOUNDARY}>>>"
    assert closing == f"<<<END_UNTRUSTED_TOOL_OUTPUT {BOUNDARY}>>>"
    assert retained and retained == original_body[: len(retained)]
    assert marker == (
        f"[harness: compacted call_id=read-1 kept={len(retained)} "
        f"omitted={len(original_body) - len(retained)} chars]"
    )
    assert len(retained + "\n" + marker) <= cap
    assert SECRET not in content
    return retained + "\n" + marker


def _assert_policy_receipt(sink: RecordingSink) -> str:
    (blocked,) = sink.data(EventType.POLICY_BLOCK)
    assert blocked["call_id"] == WRITE.id
    assert "blocked by policy [approval:APPROVAL_RECORD_MISSING]" in blocked["reason"]
    assert "no approval record" in blocked["reason"]
    assert [(r["call_id"], r["status"]) for r in sink.data(EventType.TOOL_RESULT)] == [
        (READ.id, ToolStatus.OK),
        (WRITE.id, ToolStatus.BLOCKED),
    ]
    assert sink.data(EventType.TOOL_RESULT)[0]["content"] == BODY
    return blocked["reason"]


def test_proactive_budget_compacts_before_send_and_preserves_policy_receipt(
    make_loop, tools_and_resource
):
    config = ModelConfig(context_window_tokens=WINDOW, context_output_reserve_tokens=RESERVE)
    model = ScriptedModel([_tool_response(READ, WRITE), DONE], config)
    loop, sink = make_loop(model)
    result = loop.run(TASK, run_id="budget")

    assert (result.stop_reason, result.steps, result.tool_calls) == (StopReason.COMPLETED, 2, 2)
    first, projected = model.requests
    assert first == (Message("system", SYSTEM), Message("user", TASK))
    assert projected[:2] == first
    assert projected[2].tool_calls == (READ, WRITE)
    _assert_read_projection(projected[3].content, cap=192)
    denied_reason = _assert_policy_receipt(sink)
    assert projected[4].content == f"[call_id=write-1 status=blocked]\n{denied_reason}"
    initial_request, compacted_request = sink.data(EventType.MODEL_REQUEST)
    assert initial_request == {"step": 1, "message_count": 2}
    _assert_compaction(
        compacted_request,
        step=2,
        message_count=len(projected),
        mode="proactive",
        budget=WINDOW - RESERVE,
    )
    assert sink.data(EventType.MODEL_ERROR) == []
    _, executed, protected = tools_and_resource
    assert executed == [READ.id]
    assert protected.read_bytes() == b"original"

    second_model = ScriptedModel([_tool_response(READ, WRITE), DONE], config)
    second_loop, second_sink = make_loop(second_model)
    second_loop.run(TASK, run_id="budget-repeated")
    assert second_model.requests == model.requests
    assert second_sink.data(EventType.MODEL_REQUEST) == sink.data(EventType.MODEL_REQUEST)


def test_proactive_budget_rejects_oversized_initial_input_without_sending(make_loop):
    config = ModelConfig(context_window_tokens=WINDOW, context_output_reserve_tokens=RESERVE)
    model = ScriptedModel([DONE], config)
    loop, sink = make_loop(model, system=SYSTEM * 200)
    result = loop.run(TASK)

    assert (result.stop_reason, result.steps, result.tool_calls) == (StopReason.MODEL_ERROR, 1, 0)
    assert model.requests == []
    assert sink.request_order() == [(EventType.MODEL_ERROR, 1)]
    assert result.error == "input exceeds configured context window even after compaction"
    assert sink.data(EventType.MODEL_ERROR) == [
        {"step": 1, "error": result.error, "retryable": False},
    ]


def test_reactive_compaction_consumes_a_step_without_reexecuting_tools(
    make_loop, tools_and_resource
):
    model = ScriptedModel(
        [_tool_response(READ, WRITE), ModelContextLimitError(CONTEXT_ERROR), DONE]
    )
    loop, sink = make_loop(model, max_steps=3)
    result = loop.run(TASK)

    assert (result.stop_reason, result.steps, result.tool_calls) == (StopReason.COMPLETED, 3, 2)
    assert result.error == ""
    assert sink.request_order() == [
        (EventType.MODEL_REQUEST, 1),
        (EventType.MODEL_REQUEST, 2),
        (EventType.MODEL_ERROR, 2),
        (EventType.MODEL_REQUEST, 3),
    ]
    assert sink.data(EventType.MODEL_ERROR) == [
        {"step": 2, "error": CONTEXT_ERROR, "retryable": False},
    ]
    _, failed, retried = model.requests
    assert BODY in failed[3].content
    assert retried[:3] == failed[:3]
    _assert_read_projection(retried[3].content, cap=96)
    assert retried[4] == failed[4]
    _assert_compaction(
        sink.data(EventType.MODEL_REQUEST)[2], step=3, message_count=len(retried), mode="reactive"
    )
    assert [event["call_id"] for event in sink.data(EventType.TOOL_CALL)] == [READ.id, WRITE.id]
    _assert_policy_receipt(sink)
    _, executed, protected = tools_and_resource
    assert executed == [READ.id]
    assert protected.read_bytes() == b"original"


@pytest.mark.parametrize(
    ("history_depth", "max_steps", "error_steps", "pre_send"),
    [
        pytest.param(1, 2, [2], False, id="last-step"),
        pytest.param(2, 5, [3, 4], False, id="same-turn-still-reducible"),
        pytest.param(0, 5, [1], False, id="no-reducible-input"),
        pytest.param(1, 5, [2], True, id="pre-send"),
    ],
)
def test_reactive_compaction_failures_stop(
    make_loop, history_depth, max_steps, error_steps, pre_send
):
    script = [_tool_response(ToolCall(f"read-{i}", READ.name, {})) for i in range(history_depth)]
    script.extend(ModelContextLimitError(CONTEXT_ERROR, pre_send=pre_send) for _ in error_steps)
    model = ScriptedModel([*script, DONE])
    loop, sink = make_loop(model, max_steps=max_steps)
    result = loop.run(TASK)

    assert (result.stop_reason, result.steps, result.error) == (
        StopReason.MODEL_ERROR,
        error_steps[-1],
        CONTEXT_ERROR,
    )
    assert len(model.requests) == result.steps
    assert sink.data(EventType.MODEL_ERROR) == [
        {"step": step, "error": CONTEXT_ERROR, "retryable": False} for step in error_steps
    ]
    if len(error_steps) == 2:
        assert sink.data(EventType.MODEL_REQUEST)[3]["compaction_strategy"] == "tool_condense"
        assert model.requests[3][-1].tool_call_id == "read-1"
        assert BODY in model.requests[3][-1].content


def test_reactive_compaction_obeys_run_cap_and_clears_diagnostics(make_loop, tools_and_resource):
    calls = [ToolCall(f"read-{i}", READ.name, {"sequence": i}) for i in range(1, 5)]
    script = [
        item
        for call in calls
        for item in (_tool_response(call), ModelContextLimitError(CONTEXT_ERROR))
    ]
    model = ScriptedModel([*script, DONE])
    loop, sink = make_loop(model, max_steps=10)
    result = loop.run(TASK)

    assert (result.stop_reason, result.steps, result.tool_calls) == (StopReason.MODEL_ERROR, 8, 4)
    assert len(model.requests) == 8
    requests = sink.data(EventType.MODEL_REQUEST)
    assert [r["step"] for r in requests if r.get("context_compacted")] == [3, 5, 7]
    assert [r["step"] for r in sink.data(EventType.MODEL_ERROR)] == [2, 4, 6, 8]
    assert tools_and_resource[1] == [call.id for call in calls]


def test_reactive_compaction_stops_when_provider_error_exhausts_deadline(make_loop):
    now = 0.0

    def script():
        nonlocal now
        yield _tool_response(READ)
        now = 1.0
        yield ModelContextLimitError(CONTEXT_ERROR)
        yield DONE

    model = ScriptedModel(script())
    loop, sink = make_loop(model)
    with deadline_scope(Deadline.after(1, clock=lambda: now)):
        result = loop.run(TASK)

    assert (result.stop_reason, result.steps, result.error) == (
        StopReason.TIMEOUT,
        2,
        CONTEXT_ERROR,
    )
    assert len(model.requests) == 2
    assert sink.data(EventType.MODEL_ERROR) == [
        {"step": 2, "error": CONTEXT_ERROR, "retryable": False},
    ]


def test_output_length_uses_existing_truncation_retry(make_loop, tools_and_resource):
    partial = _tool_response(WRITE, finish=FinishReason.LENGTH)
    model = ScriptedModel([partial, partial, DONE])
    loop, sink = make_loop(model, max_truncated_retries=1)
    result = loop.run(TASK)

    assert (result.stop_reason, result.steps, result.tool_calls) == (
        StopReason.OUTPUT_TRUNCATED,
        2,
        0,
    )
    assert not tools_and_resource[1]
    assert tools_and_resource[2].read_bytes() == b"original"
    assert model.requests[1][-1].content.startswith("[call_id=write-1 status=skipped]\n")
    assert sink.data(EventType.MODEL_ERROR) == []
    assert sink.data(EventType.GUARD) == [
        {"step": 1, "kind": "truncated_output"},
        {"step": 2, "kind": "truncated_output"},
    ]
    assert sink.data(EventType.MODEL_REQUEST) == [
        {"step": 1, "message_count": 2},
        {"step": 2, "message_count": 4},
    ]


def test_openai_context_compaction_matches_capture_off_and_records_each_wire_attempt(
    make_loop, tmp_path: Path
):
    key = "synthetic-provider-key"
    config = ModelConfig(
        api_key=key,
        base_url="https://provider.invalid/v1",
        context_window_tokens=WINDOW,
        context_output_reserve_tokens=RESERVE,
        max_retries=2,
    )
    provider_error = {
        "error": {"code": "context_length_exceeded", "message": "maximum context length"}
    }
    tool_call = {
        "type": "function_call",
        "call_id": READ.id,
        "name": READ.name,
        "arguments": "{}",
    }
    final = {
        "type": "message",
        "role": "assistant",
        "content": [{"type": "output_text", "text": "Done"}],
    }

    def run(run_dir: Path, capture: ExchangeCapture | None):
        sent = []

        def transport(request: httpx2.Request) -> httpx2.Response:
            sent.append(request.content)
            match len(sent):
                case 1:
                    return httpx2.Response(200, json={"status": "completed", "output": [tool_call]})
                case 2:
                    return httpx2.Response(400, json=provider_error)
                case 3:
                    return httpx2.Response(200, json={"status": "completed", "output": [final]})
                case _:
                    pytest.fail("unexpected provider retry")

        with openai.OpenAI(
            api_key=key,
            base_url=config.base_url,
            max_retries=0,
            http_client=ExchangeHTTPClient(transport=httpx2.MockTransport(transport)),
        ) as sdk:
            model = ExchangeCapture.bind(OpenAICompatClient(config, client=sdk), capture)
            loop, sink = make_loop(model, max_steps=3)
            result = loop.run(TASK, run_id=run_dir.name)
        assert (result.stop_reason, result.steps, result.final_text) == (
            StopReason.COMPLETED,
            3,
            "Done",
        )
        return sent, sink

    off_dir = tmp_path / "capture-off"
    on_dir = tmp_path / "capture-on"
    off_wire, off_sink = run(off_dir, None)
    on_wire, on_sink = run(on_dir, ExchangeCapture(on_dir))
    assert on_wire == off_wire
    assert on_sink.data(EventType.MODEL_REQUEST) == off_sink.data(EventType.MODEL_REQUEST)
    assert (
        on_sink.request_order()
        == off_sink.request_order()
        == [
            (EventType.MODEL_REQUEST, 1),
            (EventType.MODEL_REQUEST, 2),
            (EventType.MODEL_ERROR, 2),
            (EventType.MODEL_REQUEST, 3),
        ]
    )
    assert on_sink.data(EventType.MODEL_ERROR) == off_sink.data(EventType.MODEL_ERROR)
    _, proactive, reactive = on_sink.data(EventType.MODEL_REQUEST)
    for step, request, mode, cap in (
        (2, proactive, "proactive", 192),
        (3, reactive, "reactive", 96),
    ):
        _assert_compaction(
            request,
            step=step,
            message_count=4,
            mode=mode,
            budget=WINDOW - RESERVE,
        )
        payload = json.loads(on_wire[step - 1])
        estimated_bytes = len(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
        assert request["compaction_after_tokens_est"] == (estimated_bytes + 2) // 3
        tool_output = payload["input"][-1]
        assert tool_output["type"] == "function_call_output"
        assert tool_output["call_id"] == READ.id
        # Both projections derive from the original history, not from each other.
        _assert_read_projection(tool_output["output"], cap=cap, original_body=BODY)
    assert len(on_wire[2]) < len(on_wire[1])
    assert not (off_dir / "private" / "model_exchanges.sqlite3").exists()

    rows = read_exchanges(on_dir)
    assert [row["http_status"] for row in rows] == [200, 400, 200]
    assert [row["phase"] for row in rows] == ["worker"] * 3
    assert [row["attempt"] for row in rows] == [1, 1, 1]
    assert len({row["logical_call_id"] for row in rows}) == 3
    assert [base64.b64decode(row["request_body"]) for row in rows] == on_wire
    assert rows[1]["response_state"] == "received"
    assert b"context_length_exceeded" in base64.b64decode(rows[1]["response_body"])
    assert rows[1]["normalized_response"] is None
    assert rows[2]["normalized_response"] is not None


# --- Track B regression tests (TB-*) -------------------------------------------------


def _custom_loop(monkeypatch, specs, model, **limits):
    from base_harness.config import PolicyConfig as _PolicyConfig

    catalog = ToolRegistry()
    for spec in specs:
        catalog.register(spec)
    executor = DefaultToolExecutor(catalog, DefaultPolicyGuard(_PolicyConfig()), ToolLimits())
    monkeypatch.setattr(agent_loop, "uuid4", lambda: UUID(hex=BOUNDARY + "0" * 16))
    sink = RecordingSink()
    loop = AgentLoop(model, catalog, executor, sink, LoopLimits(**limits), system_prompt=SYSTEM)
    return loop, sink


def _capture_history(monkeypatch):
    captured = []
    finish = AgentLoop._finish

    def keep(self, state, *args, **kwargs):
        captured.append(list(state.messages))
        return finish(self, state, *args, **kwargs)

    monkeypatch.setattr(AgentLoop, "_finish", keep)
    return captured


# TB-6
def test_dropped_plan_can_be_reissued_without_repeated_call_block(monkeypatch):
    from base_harness.types import CompactionPolicy

    executed = []
    plan_body = json.dumps({"case_id": "case-1", "pad": "p" * 1400})

    def plan_fixture(_arguments, context):
        executed.append(context.call_id)
        return plan_body

    def read_fixture(_arguments, context):
        executed.append(context.call_id)
        return BODY

    plan_args = {"target": "fixture"}
    model = ScriptedModel(
        [
            _tool_response(ToolCall("plan-1", "plan_fixture", plan_args)),
            _tool_response(ToolCall("read-1", "read_fixture", {"n": 1})),
            _tool_response(ToolCall("read-2", "read_fixture", {"n": 2})),
            _tool_response(ToolCall("plan-2", "plan_fixture", plan_args)),
            DONE,
        ],
        ModelConfig(context_window_tokens=WINDOW + 520, context_output_reserve_tokens=RESERVE),
    )
    loop, sink = _custom_loop(
        monkeypatch,
        [
            ToolSpec(
                "plan_fixture", "Plan fixture", {"type": "object"}, plan_fixture,
                compaction=CompactionPolicy(mode="pinned"),
            ),
            ToolSpec("read_fixture", "Read fixture", {"type": "object"}, read_fixture),
        ],
        model,
        repeat_call_limit=2,
    )
    result = loop.run(TASK)

    assert result.stop_reason is StopReason.COMPLETED
    assert executed == ["plan-1", "read-1", "read-2", "plan-2"]
    assert not [g for g in sink.data(EventType.GUARD) if g.get("kind") == "repeated_call"]
    dropped = model.requests[3]
    checkpoint = next(m.content for m in dropped if "[harness: context checkpoint v2]" in m.content)
    block = checkpoint[checkpoint.index("[harness: context checkpoint v2]") :]
    row = json.loads(block.splitlines()[1])
    assert row["turn"] == 1 and row["plan_dropped"] is True
    assert row["tools"][0]["call_id"] == "plan-1"
    assert "re-issue the same call with the same arguments" in checkpoint
    assert all(m.tool_call_id != "plan-1" for m in dropped)


# TB-12
def test_loop_keeps_original_history_and_reactive_projection_uses_it(make_loop, monkeypatch):
    histories = _capture_history(monkeypatch)
    config = ModelConfig(context_window_tokens=WINDOW, context_output_reserve_tokens=RESERVE)
    model = ScriptedModel(
        [_tool_response(READ), ModelContextLimitError(CONTEXT_ERROR), DONE], config
    )
    loop, _ = make_loop(model, max_steps=3)
    result = loop.run(TASK)

    assert result.stop_reason is StopReason.COMPLETED
    [history] = histories
    assert history[3].tool_call_id == READ.id and BODY in history[3].content
    _, proactive, reactive = model.requests
    _assert_read_projection(proactive[3].content, cap=192, original_body=BODY)
    _assert_read_projection(reactive[3].content, cap=96, original_body=BODY)


# TB-13
def test_watermark_hysteresis_limits_plan_changes_and_keeps_prefix(monkeypatch):
    def small_read(arguments, _context):
        return f"note {arguments['i']} " + "z" * 300

    steps = 30
    script = [
        _tool_response(ToolCall(f"s-{i}", "small_read", {"i": i})) for i in range(steps - 1)
    ]
    model = ScriptedModel(
        [*script, DONE],
        ModelConfig(context_window_tokens=3100, context_output_reserve_tokens=100),
    )
    loop, sink = _custom_loop(
        monkeypatch,
        [ToolSpec("small_read", "Small read", {"type": "object"}, small_read)],
        model,
        max_steps=steps,
        max_tool_calls=steps,
    )
    result = loop.run(TASK)

    assert result.stop_reason is StopReason.COMPLETED
    requests = sink.data(EventType.MODEL_REQUEST)
    changed = [r["step"] for r in requests if r.get("context_compacted")]
    assert changed, "the budget boundary must be reached"
    first = changed[0]
    window = [step for step in changed if first <= step < first + 5]
    assert len(window) <= 2
    for index in range(1, len(model.requests)):
        if requests[index].get("context_compacted"):
            continue
        previous, current = model.requests[index - 1], model.requests[index]
        assert current[: len(previous)] == previous


def test_approval_remaining_header_coexists_with_compaction_and_injection_warning(monkeypatch):
    from base_harness.config import Approval
    from base_harness.context_compaction import _tool_output

    class _FlagGuard:
        def inspect(self, tool_name: str, content: str) -> tuple[str, ...]:
            return ("instruction_override",) if "INJECT" in content else ()

    bodies = iter([BODY, "INJECT " + BODY])

    def http_request(_arguments: dict[str, Any], _context: ToolContext) -> str:
        return next(bodies)

    catalog = ToolRegistry()
    catalog.register(
        ToolSpec(
            "http_request",
            "Read HTTP",
            {"type": "object", "properties": {"url": {"type": "string"}}},
            http_request,
            url_params=("url",),
        )
    )
    guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("localhost",)), require_http_permissions=True
    )
    url = "http://localhost/data"
    guard.grant_http_permission(
        Approval("RUN-GET-EXACT-HIDDEN", "http_request", "GET", url, max_calls=3)
    )
    executor = DefaultToolExecutor(catalog, guard, ToolLimits())
    monkeypatch.setattr(agent_loop, "uuid4", lambda: UUID(hex=BOUNDARY + "0" * 16))
    model = ScriptedModel(
        [
            _tool_response(ToolCall("c1", "http_request", {"url": url})),
            _tool_response(ToolCall("c2", "http_request", {"url": url})),
            DONE,
        ],
        ModelConfig(context_window_tokens=WINDOW + 250, context_output_reserve_tokens=RESERVE),
    )
    sink = RecordingSink()
    loop = AgentLoop(
        model,
        catalog,
        executor,
        sink,
        LoopLimits(),
        system_prompt=SYSTEM,
        output_guard=_FlagGuard(),
    )
    result = loop.run(TASK)
    assert result.stop_reason is StopReason.COMPLETED

    # Both compacted tool messages keep line 1 header, line 2 warning+approval_remaining,
    # valid fence, and post-fence compacted marker, without exposing approval_ref.
    first_compacted = next(m for m in model.requests[1] if m.tool_call_id == "c1")
    assert _tool_output(first_compacted) is not None
    lines_1 = first_compacted.content.splitlines()
    assert lines_1[0] == "[call_id=c1 status=ok]"
    assert lines_1[1] == "[warning: approval_remaining=2]"
    assert lines_1[2] == f"<<<UNTRUSTED_TOOL_OUTPUT {BOUNDARY}>>>"
    assert lines_1[-2] == f"<<<END_UNTRUSTED_TOOL_OUTPUT {BOUNDARY}>>>"
    assert lines_1[-1].startswith("[harness: compacted call_id=c1 ")
    assert "RUN-GET-EXACT-HIDDEN" not in first_compacted.content

    second_compacted = next(m for m in model.requests[2] if m.tool_call_id == "c2")
    assert _tool_output(second_compacted) is not None
    lines_2 = second_compacted.content.splitlines()
    assert lines_2[0] == "[call_id=c2 status=ok]"
    assert lines_2[1].startswith("[warning: this output contains text that looks like instructions")
    assert "instruction_override" in lines_2[1]
    assert "approval_remaining=1]" in lines_2[1]
    assert lines_2[2] == f"<<<UNTRUSTED_TOOL_OUTPUT {BOUNDARY}>>>"
    assert lines_2[-2] == f"<<<END_UNTRUSTED_TOOL_OUTPUT {BOUNDARY}>>>"
    assert lines_2[-1].startswith("[harness: compacted call_id=c2 ")
    assert "RUN-GET-EXACT-HIDDEN" not in second_compacted.content


def test_budget_warning_tail_is_accounted_for_in_context_budget(tools_and_resource, monkeypatch):
    from base_harness.context_compaction import estimate_messages_tokens

    catalog, _, _ = tools_and_resource
    executor = DefaultToolExecutor(catalog, DefaultPolicyGuard(PolicyConfig()), ToolLimits())
    monkeypatch.setattr(agent_loop, "uuid4", lambda: UUID(hex=BOUNDARY + "0" * 16))
    histories = _capture_history(monkeypatch)
    config = ModelConfig(context_window_tokens=WINDOW, context_output_reserve_tokens=RESERVE)
    model = ScriptedModel([_tool_response(READ), DONE], config)
    sink = RecordingSink()
    loop = AgentLoop(
        model,
        catalog,
        executor,
        sink,
        LoopLimits(max_steps=2, max_tool_calls=5),
        system_prompt=SYSTEM,
        enable_budget_warnings=True,
    )
    result = loop.run(TASK)
    assert result.stop_reason is StopReason.COMPLETED
    second_req = model.requests[1]
    assert second_req[-1].role == "user"
    assert second_req[-1].content.startswith(
        "[harness notice] Budget: 2/2 steps, 1/5 tool calls used."
    )
    assert estimate_messages_tokens(second_req, catalog.schemas()) <= WINDOW - RESERVE
    assert not any("[harness notice]" in m.content for m in histories[0])


def test_wrapup_on_pre_send_context_overflow_uses_summary_only_fallback(
    tools_and_resource, monkeypatch
):
    catalog, _, _ = tools_and_resource
    executor = DefaultToolExecutor(catalog, DefaultPolicyGuard(PolicyConfig()), ToolLimits())
    monkeypatch.setattr(agent_loop, "uuid4", lambda: UUID(hex=BOUNDARY + "0" * 16))
    config = ModelConfig(context_window_tokens=WINDOW, context_output_reserve_tokens=RESERVE)
    model = ScriptedModel(
        [ModelResponse(Message("assistant", "컨텍스트 초과 요약"), FinishReason.STOP)],
        config,
    )
    sink = RecordingSink()
    loop = AgentLoop(
        model,
        catalog,
        executor,
        sink,
        LoopLimits(),
        system_prompt=SYSTEM * 200,
        enable_wrapup=True,
    )
    result = loop.run(TASK)
    assert result.stop_reason is StopReason.MODEL_ERROR
    assert result.error == "input exceeds configured context window even after compaction"
    assert result.final_text == "컨텍스트 초과 요약"
    assert len(model.requests) == 1
    assert model.requests[0][0].role == "system"
    assert "Tools are disabled." in model.requests[0][0].content
    assert sink.data(EventType.MODEL_REQUEST)[0]["wrapup"] is True
    assert sink.data(EventType.MODEL_REQUEST)[0]["wrapup_summary_only"] is True
    assert sink.data(EventType.RUN_END)[0]["wrapup_completed"] is True
