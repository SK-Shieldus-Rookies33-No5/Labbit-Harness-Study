import json
from types import SimpleNamespace

import pytest

from base_harness.context_compaction import (
    PayloadCompactionResult,
    estimate_client_input_tokens,
    estimate_messages_tokens,
)
from base_harness.errors import ModelError, PlannerError
from base_harness.planner.iterative import PlannerContextRecovery, run_planner_conversation
from base_harness.tools import ToolRegistry
from base_harness.types import (
    FinishReason,
    Message,
    ModelResponse,
    ObjectiveSpec,
    RunConstraints,
    ToolCall,
    ToolResult,
    ToolSpec,
    ToolStatus,
)

_TOO_LARGE = "planner input exceeds configured context window even after compaction"
_BUDGET = 2000
_DONE = ModelResponse(
    Message("assistant", '{"action":"complete","proposed_outcome":"achieved","summary":"ok"}'),
    FinishReason.STOP,
)
_SYSTEM = "You plan the inventory review of a bakery catalog."
_BIG_USER = json.dumps({"objective": "Review the bakery catalog", "notes": "loaf " * 600})
_SMALL_USER = json.dumps({"objective": "Review the bakery catalog", "notes": "loaf " * 120})
_MEDIUM_USER = json.dumps({"objective": "Review the bakery catalog", "notes": "loaf " * 400})
_RAW_BYTES_TO_WIRE = 4  # the fake wire form is four times the raw serialized size


class _Model:
    """Records every request; its wire estimate is larger than the raw estimate."""

    def __init__(self, responses, *, budget=_BUDGET, wire_factor=_RAW_BYTES_TO_WIRE):
        self.responses = iter(responses)
        self.requests = []
        self.wire_factor = wire_factor
        self.model_config = SimpleNamespace(
            context_window_tokens=budget + 256, context_output_reserve_tokens=256,
        )
        self.budget = budget

    def estimate_payload_bytes(self, messages, tools):
        raw = sum(len(m.content) for m in messages) + len(json.dumps(list(tools)))
        return raw * self.wire_factor

    def complete(self, messages, tools):
        self.requests.append((tuple(messages), list(tools)))
        response = next(self.responses)
        if isinstance(response, Exception):
            raise response
        return response


class _Sink:
    def __init__(self):
        self.costs = []
        self.events = []

    def emit(self, event, **data):
        self.events.append((event, data))

    def _record_planner_cost(self, *, steps=0, tool_calls=0):
        self.costs.append((steps, tool_calls))

    @property
    def steps(self):
        return sum(steps for steps, _ in self.costs)


class _Reproject:
    """Spy for reproject_initial_user; returns a shorter serialized payload."""

    def __init__(self, serialized=_SMALL_USER, *, fits=True):
        self.calls = 0
        self.serialized = serialized
        self.fits = fits

    def __call__(self):
        self.calls += 1
        if self.serialized is None:
            return None
        return PayloadCompactionResult(
            payload={}, serialized=self.serialized, compacted=True, mode="reactive",
            strategy="spy", before_chars=len(_BIG_USER), after_chars=len(self.serialized),
            before_tokens_est=0, after_tokens_est=0, omitted_items=1, fits_budget=self.fits,
        )


class _Executor:
    def __init__(self, content):
        self.content = content
        self.executed = []

    def execute(self, call, context):
        self.executed.append(call.id)
        return ToolResult(call.id, call.name, ToolStatus.OK, self.content)


def _catalog(description="Read a local note"):
    catalog = ToolRegistry()
    catalog.register(ToolSpec("read_note", description, {"type": "object"}, lambda *_: ""))
    return catalog


def _spec(**limits):
    return ObjectiveSpec("Review the bakery catalog", constraints=RunConstraints(**limits))


def _run(model, messages, *, spec=None, catalog=None, executor=None, sink=None,
         reproject=None, recovery=None):
    return run_planner_conversation(
        model, catalog or ToolRegistry(), spec or _spec(), messages,
        executor=executor, event_sink=sink, run_id="preflight", error_cls=PlannerError,
        reproject_initial_user=reproject, context_recovery=recovery,
    )


def _messages(user=_BIG_USER, system=_SYSTEM):
    return [Message("system", system), Message("user", user)]


def _tool_call(call_id):
    call = ToolCall(call_id, "read_note", {})
    return ModelResponse(Message("assistant", tool_calls=(call,)), FinishReason.TOOL_CALLS)


def _fits(model, messages, schemas):
    return estimate_client_input_tokens(model, messages, schemas) <= model.budget


def test_first_step_gap_between_raw_and_wire_estimate_reprojects_before_sending():
    model, sink, reproject = _Model([_DONE]), _Sink(), _Reproject()
    recovery = PlannerContextRecovery()
    messages = _messages()
    # The initial payload fits the raw estimate but not the wire estimate.
    assert estimate_messages_tokens(messages, []) <= _BUDGET
    assert not _fits(model, messages, [])

    content, step, tool_calls = _run(
        model, messages, sink=sink, reproject=reproject, recovery=recovery,
    )

    assert (content, step, tool_calls) == (_DONE.message.content, 1, 0)
    assert reproject.calls == 1
    [(sent, schemas)] = model.requests
    assert schemas == []
    assert [m.role for m in sent] == ["system", "user"]
    assert sent[0].content == _SYSTEM
    assert sent[1].content == _SMALL_USER
    assert len(sent[1].content) < len(_BIG_USER)
    assert _fits(model, sent, schemas)
    assert sink.costs == [(1, 0)]
    assert sink.steps == 1
    assert recovery.compactions == 0
    assert recovery.initial_user == _SMALL_USER
    assert messages[1].content == _BIG_USER  # the append-only original is untouched
    assert sink.events == []  # no model error was raised, so none is recorded


def test_later_turn_reduces_oversized_history_and_sends_current_schemas():
    # One planner tool call with a large result spends max_planner_tool_calls_per_round, so
    # step 2 is a decision step and offers no schemas (the fake model has no tool_choice
    # support), while step 1 offered read_note. Step 1 is reduced by the initial-payload
    # reprojection; step 2 must still fit under its own (empty) schema list with the tool
    # result in history, so the plan trims the result; the tool is never run twice.
    # Closest faithful case: a payload that fits step 1 raw but needs reprojection only at
    # step 2 is not reachable, because compact_for_retry returns False (no reprojection)
    # whenever the reactive plan changes but still does not fit.
    model = _Model([_tool_call("read-1"), _DONE], wire_factor=3)
    sink, reproject = _Sink(), _Reproject()
    executor, recovery = _Executor("Bakery shelf note " * 700), PlannerContextRecovery()
    messages = _messages(user=_MEDIUM_USER)
    spec = _spec(planner_tools=("read_note",), max_planner_tool_calls_per_round=1,
                 max_planner_steps_per_round=3)

    content, step, tool_calls = _run(
        model, messages, spec=spec, catalog=_catalog(), executor=executor, sink=sink,
        reproject=reproject, recovery=recovery,
    )

    assert (content, step, tool_calls) == (_DONE.message.content, 2, 1)
    assert executor.executed == ["read-1"]
    assert len(model.requests) == 2
    (first, first_schemas), (second, second_schemas) = model.requests
    assert [s["function"]["name"] for s in first_schemas] == ["read_note"]
    assert second_schemas == []
    assert first_schemas != second_schemas
    assert _fits(model, first, first_schemas)
    assert _fits(model, second, second_schemas)
    # The full history exceeded the budget under the schemas of this request.
    assert not _fits(model, messages, second_schemas)
    roles = [m.role for m in second]
    assert roles == ["system", "user", "assistant", "tool", "user"]
    # Step 1 needed the initial-payload reprojection; step 2 keeps it (the reprojection is
    # not asked for again) and additionally trims the tool result under the plan.
    assert first[1].content == _SMALL_USER
    assert second[1].content == _SMALL_USER
    assert reproject.calls == 1
    assert recovery.initial_user == _SMALL_USER
    assert recovery.plan.level > 0
    assert second[3].tool_call_id == "read-1"
    assert len(second[3].content) < len(executor.content)
    assert "[harness: compacted call_id=read-1 " in second[3].content
    assert len(messages[3].content) > len(second[3].content)  # original history is intact
    assert sink.costs.count((1, 0)) == 2
    assert sink.steps == 2
    assert recovery.compactions == 0


def test_no_eligible_reduction_raises_without_sending_or_charging():
    model, sink = _Model([_DONE]), _Sink()
    recovery = PlannerContextRecovery()

    with pytest.raises(PlannerError, match=_TOO_LARGE) as failure:
        _run(model, _messages(), sink=sink, recovery=recovery)

    assert type(failure.value) is PlannerError
    assert str(failure.value) == _TOO_LARGE
    assert model.requests == []
    assert sink.costs == []
    assert recovery.compactions == 0
    assert recovery.initial_user is None


@pytest.mark.parametrize(
    "reproject",
    [
        pytest.param(_Reproject(None), id="no-projection"),
        pytest.param(_Reproject(_BIG_USER + " "), id="not-shorter"),
        pytest.param(_Reproject(_SMALL_USER, fits=False), id="projection-does-not-fit"),
    ],
)
def test_ineligible_reprojection_is_rejected_without_sending(reproject):
    model, sink, recovery = _Model([_DONE]), _Sink(), PlannerContextRecovery()

    with pytest.raises(PlannerError, match=_TOO_LARGE):
        _run(model, _messages(), sink=sink, reproject=reproject, recovery=recovery)

    assert reproject.calls == 1
    assert model.requests == []
    assert sink.costs == []
    assert recovery.initial_user is None
    assert recovery.compactions == 0


@pytest.mark.parametrize("prefix", ["system", "schemas"])
@pytest.mark.parametrize("fits", [True, False])
def test_oversize_immutable_prefix_is_bounded_and_never_sent(prefix, fits):
    reproject = _Reproject(_SMALL_USER, fits=fits)
    sink = _Sink()
    if prefix == "system":
        messages = _messages(system="Bakery rules. " * 3000)
        catalog = spec = executor = None
    else:
        messages = _messages()
        catalog = _catalog(description="Read a local note. " * 3000)
        spec = _spec(planner_tools=("read_note",), max_planner_steps_per_round=3)
        executor = _Executor("note")
    model = _Model([_DONE, _DONE, _DONE])

    with pytest.raises(PlannerError, match=_TOO_LARGE):
        _run(model, messages, spec=spec, catalog=catalog, executor=executor, sink=sink,
             reproject=reproject)

    assert model.requests == []
    assert sink.costs == []
    assert reproject.calls <= 1


def test_fitting_request_never_calls_reproject():
    model, sink, reproject = _Model([_DONE]), _Sink(), _Reproject()
    recovery = PlannerContextRecovery()
    messages = _messages(user=_SMALL_USER)
    assert _fits(model, messages, [])

    content, step, _ = _run(model, messages, sink=sink, reproject=reproject, recovery=recovery)

    assert (content, step) == (_DONE.message.content, 1)
    assert reproject.calls == 0
    [(sent, schemas)] = model.requests
    assert sent == tuple(messages)
    assert schemas == []
    assert sink.costs == [(1, 0)]
    assert recovery.compactions == 0
    assert recovery.initial_user is None


def test_model_error_on_fitting_request_is_not_a_preflight_reprojection():
    model = _Model([ModelError("synthetic provider failure"), _DONE])
    sink, reproject = _Sink(), _Reproject()
    messages = _messages(user=_SMALL_USER)

    with pytest.raises(PlannerError, match="planning model failed: synthetic provider failure"):
        _run(model, messages, spec=_spec(max_planner_steps_per_round=3), sink=sink,
             reproject=reproject)

    assert reproject.calls == 0
    assert len(model.requests) == 1  # no retry
    assert model.requests[0][0] == tuple(messages)
    assert sink.costs == [(1, 0)]


def test_refusal_on_fitting_request_is_not_a_preflight_reprojection():
    refusal = ModelResponse(Message("assistant", ""), FinishReason.REFUSAL)
    model, sink, reproject = _Model([refusal, _DONE]), _Sink(), _Reproject()

    with pytest.raises(PlannerError, match="did not finish normally"):
        _run(model, _messages(user=_SMALL_USER), spec=_spec(max_planner_steps_per_round=3),
             sink=sink, reproject=reproject)

    assert reproject.calls == 0
    assert len(model.requests) == 1
    assert sink.costs == [(1, 0)]
