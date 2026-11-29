"""등록 계약과 실행기의 상태·시간·출력 제한을 검증한다."""

import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Barrier, Event, Thread
from time import monotonic
from typing import Any
from unittest.mock import Mock

import pytest

from base_harness.config import Approval, PolicyConfig, ToolLimits
from base_harness.deadline import Deadline, deadline_scope
from base_harness.errors import ToolRegistrationError
from base_harness.policy import DefaultPolicyGuard
from base_harness.protocols import PolicyGuard, ToolCatalog, ToolExecutor
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools import executor as executor_module
from base_harness.types import (
    Finding,
    PolicyDecision,
    ToolCall,
    ToolContext,
    ToolOutput,
    ToolResult,
    ToolSpec,
    ToolStatus,
    Verdict,
)


def echo(arguments: dict[str, Any], context: ToolContext) -> str:
    return "hello"


def spec() -> ToolSpec:
    return ToolSpec("echo", "Echo", {"type": "object", "properties": {}}, echo)


class FakeGuard:
    def __init__(self, decision: PolicyDecision | None = None) -> None:
        self.decision = decision or PolicyDecision.allow()

    def check(self, spec: ToolSpec, arguments: dict[str, Any]) -> PolicyDecision:
        return self.decision


def execute(
    tool: ToolSpec | None = None,
    *,
    call: ToolCall | None = None,
    decision: PolicyDecision | None = None,
    limits: ToolLimits | None = None,
) -> ToolResult:
    executor = make_executor(tool or spec(), FakeGuard(decision), limits=limits)
    assert isinstance(executor, ToolExecutor)
    return executor.execute(call or ToolCall("c1", "echo", {}), ToolContext("run", "c1"))


def test_registry_duplicate() -> None:
    registry = ToolRegistry()
    registry.register(spec())
    with pytest.raises(ToolRegistrationError, match="duplicate"):
        registry.register(spec())


@pytest.mark.parametrize("name", ["", "1tool", "bad name", "x" * 65])
def test_registry_bad_name(name: str) -> None:
    with pytest.raises(ToolRegistrationError, match="name"):
        ToolRegistry().register(replace(spec(), name=name))


@pytest.mark.parametrize("schema", [{"type": "invalid"}, {"type": "string"}, {}])
def test_registry_bad_schema(schema: dict[str, Any]) -> None:
    with pytest.raises(ToolRegistrationError, match="schema"):
        ToolRegistry().register(replace(spec(), parameters=schema))


@pytest.mark.parametrize("field", ["url_params", "path_params"])
def test_registry_undeclared_scope(field: str) -> None:
    with pytest.raises(ToolRegistrationError, match="not declared"):
        ToolRegistry().register(replace(spec(), **{field: ("missing",)}))


def test_registry_order_and_protocol() -> None:
    registry = ToolRegistry()
    registry.register_all([spec(), replace(spec(), name="second")])
    assert isinstance(registry, ToolCatalog)
    assert registry.names() == ["echo", "second"]
    assert [item["function"]["name"] for item in registry.schemas()] == registry.names()
    assert registry.get("missing") is None


def test_executor_ok() -> None:
    result = execute()
    assert result.status is ToolStatus.OK
    assert result.content == "hello"
    assert result.duration_ms >= 0


def test_executor_unknown_tool() -> None:
    result = execute(call=ToolCall("c", "missing", None))
    assert result.status is ToolStatus.UNKNOWN_TOOL
    assert "echo" in result.content


def test_executor_parse_error() -> None:
    result = execute(call=ToolCall("c", "echo", None, parse_error="bad JSON"))
    assert result.status is ToolStatus.INVALID_ARGS
    assert result.content == "bad JSON"


def test_executor_schema_error() -> None:
    tool = replace(spec(), parameters={"type": "object", "required": ["url"]})
    result = execute(tool)
    assert result.status is ToolStatus.INVALID_ARGS
    assert "url" in result.content


def test_executor_blocked() -> None:
    result = execute(decision=PolicyDecision.deny("scope", "outside"))
    assert result.status is ToolStatus.BLOCKED
    assert result.content == "blocked by policy [scope]: outside"


@pytest.fixture
def single_use_guard() -> DefaultPolicyGuard:
    approval = Approval(tool="echo", method="", url="", approval_ref="ONE", max_calls=1)
    return DefaultPolicyGuard(PolicyConfig(approvals=(approval,)))


def make_executor(
    tool: ToolSpec, guard: PolicyGuard, *, limits: ToolLimits | None = None
) -> DefaultToolExecutor:
    catalog = ToolRegistry()
    catalog.register(tool)
    return DefaultToolExecutor(catalog, guard, limits or ToolLimits())


def test_thread_start_failure_preserves_approval(
    monkeypatch: pytest.MonkeyPatch, single_use_guard: DefaultPolicyGuard
) -> None:
    handler = Mock(return_value="hello")
    guard_check = Mock(wraps=single_use_guard.check)
    monkeypatch.setattr(single_use_guard, "check", guard_check)
    executor = make_executor(replace(spec(), mutating=True, handler=handler), single_use_guard)
    call = ToolCall("c1", "echo", {})
    context = ToolContext("run", "c1")

    def fail_start(thread: Thread) -> None:
        raise RuntimeError("cannot start thread")

    with monkeypatch.context() as patch:
        patch.setattr(executor_module.Thread, "start", fail_start)
        failed = executor.execute(call, context)

    assert failed.status is ToolStatus.ERROR
    assert failed.content == "RuntimeError: cannot start thread"
    assert failed.approval_ref == ""
    handler.assert_not_called()

    retried = executor.execute(call, context)
    assert retried.status is ToolStatus.OK
    assert retried.approval_ref == "ONE"
    handler.assert_called_once()
    assert guard_check.call_count == 1


@pytest.mark.parametrize("raises", [False, True], ids=["deny", "raise"])
def test_guard_rejection_releases_waiting_thread(
    monkeypatch: pytest.MonkeyPatch, raises: bool
) -> None:
    threads: list[Thread] = []
    live_threads_at_check: list[Thread] = []
    handler = Mock(return_value="hello")

    class TrackedThread(Thread):
        def start(self) -> None:
            super().start()
            threads.append(self)

    class RejectingGuard:
        def check(self, tool: ToolSpec, arguments: dict[str, Any]) -> PolicyDecision:
            live_threads_at_check.extend(thread for thread in threads if thread.is_alive())
            if raises:
                raise ValueError("broken guard")
            return PolicyDecision.deny("scope", "outside")

    monkeypatch.setattr(executor_module, "Thread", TrackedThread)
    executor = make_executor(replace(spec(), handler=handler), RejectingGuard())
    result = executor.execute(ToolCall("c1", "echo", {}), ToolContext("run", "c1"))

    assert result.status is (ToolStatus.ERROR if raises else ToolStatus.BLOCKED)
    assert result.content == (
        "ValueError: broken guard" if raises else "blocked by policy [scope]: outside"
    )
    assert result.approval_ref == ""
    for thread in threads:
        thread.join(timeout=1)
        assert not thread.is_alive()
    handler.assert_not_called()
    assert len(threads) == 1
    assert live_threads_at_check == threads


@pytest.mark.parametrize("status", [ToolStatus.ERROR, ToolStatus.TIMEOUT])
def test_approved_handler_failure_keeps_consumed_approval(
    single_use_guard: DefaultPolicyGuard, status: ToolStatus
) -> None:
    release = Event()
    finished = Event()

    def fail_handler(arguments: dict[str, Any], context: ToolContext) -> str:
        try:
            if status is ToolStatus.ERROR:
                raise ValueError("broken handler")
            release.wait()
            return "late"
        finally:
            finished.set()

    handler = Mock(side_effect=fail_handler)
    executor = make_executor(
        replace(spec(), mutating=True, handler=handler),
        single_use_guard,
        limits=ToolLimits(timeout_s=0.02) if status is ToolStatus.TIMEOUT else None,
    )
    call = ToolCall("c1", "echo", {})
    context = ToolContext("run", "c1")
    try:
        result = executor.execute(call, context)
        retry = executor.execute(call, context)
    finally:
        release.set()

    assert result.status is status
    assert result.approval_ref == "ONE"
    assert retry.status is ToolStatus.BLOCKED
    assert retry.approval_ref == ""
    assert "ONE call budget exhausted" in retry.content
    assert finished.wait(timeout=1)
    handler.assert_called_once()


def test_concurrent_calls_respect_single_use_approval(single_use_guard: DefaultPolicyGuard) -> None:
    handler = Mock(return_value="hello")
    executor = make_executor(replace(spec(), mutating=True, handler=handler), single_use_guard)
    callers = Barrier(8, timeout=5)

    def invoke(index: int) -> ToolResult:
        call_id = f"c{index}"
        callers.wait()
        return executor.execute(ToolCall(call_id, "echo", {}), ToolContext("run", call_id))

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(invoke, range(8)))

    outcomes = [(result.status, result.approval_ref) for result in results]
    assert outcomes.count((ToolStatus.OK, "ONE")) == 1
    assert outcomes.count((ToolStatus.BLOCKED, "")) == 7
    handler.assert_called_once()


@pytest.mark.parametrize(
    ("name", "arguments", "status"),
    [
        ("missing", {}, ToolStatus.UNKNOWN_TOOL),
        ("echo", None, ToolStatus.INVALID_ARGS),
        ("echo", {"value": 1}, ToolStatus.INVALID_ARGS),
        ("echo", {"value": "valid"}, ToolStatus.TIMEOUT),
    ],
)
def test_preflight_rejection_skips_thread_and_policy(
    monkeypatch: pytest.MonkeyPatch, name: str, arguments: dict[str, Any] | None, status: ToolStatus
) -> None:
    start_thread = Mock()
    monkeypatch.setattr(executor_module, "Thread", start_thread)
    guard = Mock()
    handler = Mock(return_value="hello")
    parameters = {
        "type": "object",
        "properties": {"value": {"type": "string"}},
        "required": ["value"],
    }
    executor = make_executor(replace(spec(), parameters=parameters, handler=handler), guard)
    with deadline_scope(Deadline(0, clock=lambda: 0)):
        result = executor.execute(ToolCall("c1", name, arguments), ToolContext("run", "c1"))

    assert result.status is status
    assert result.approval_ref == ""
    start_thread.assert_not_called()
    guard.check.assert_not_called()
    handler.assert_not_called()


def test_executor_timeout_returns_promptly() -> None:
    release = Event()

    def handler(arguments: dict[str, Any], context: ToolContext) -> str:
        release.wait()
        return "late"

    started = monotonic()
    try:
        result = execute(replace(spec(), handler=handler), limits=ToolLimits(timeout_s=0.02))
        assert result.status is ToolStatus.TIMEOUT
        assert monotonic() - started < 0.5
    finally:
        release.set()


def test_executor_exception() -> None:
    def handler(arguments: dict[str, Any], context: ToolContext) -> str:
        raise ValueError("broken")

    result = execute(replace(spec(), handler=handler))
    assert result.status is ToolStatus.ERROR
    assert result.content == "ValueError: broken"


def test_executor_bad_return() -> None:
    result = execute(replace(spec(), handler=lambda args, context: 123))
    assert result.status is ToolStatus.ERROR
    assert "int" in result.content


def test_executor_error_output() -> None:
    result = execute(
        replace(spec(), handler=lambda args, context: ToolOutput("bad", is_error=True))
    )
    assert result.status is ToolStatus.ERROR
    assert result.content == "bad"


def test_executor_truncation() -> None:
    result = execute(limits=ToolLimits(max_output_chars=3))
    assert result.content == "hel\n[truncated: 2 chars dropped]"
    assert result.truncated


@pytest.mark.parametrize("override, expected", [(None, 2.0), (0.5, 0.5)])
def test_executor_context_timeout(override: float | None, expected: float) -> None:
    def handler(arguments: dict[str, Any], context: ToolContext) -> str:
        assert context.timeout_s == expected
        assert context.run_id == "run"
        return "ok"

    result = execute(
        replace(spec(), handler=handler, timeout_s=override), limits=ToolLimits(timeout_s=2)
    )
    assert result.status is ToolStatus.OK


def test_executor_findings() -> None:
    finding = Finding("check", Verdict.REVIEW, "title", "target", "why")
    result = execute(
        replace(spec(), handler=lambda args, context: ToolOutput("recorded", (finding,)))
    )
    assert result.findings == (finding,)


def test_timeout_does_not_hold_interpreter_open() -> None:
    script = """
from threading import Event
from base_harness.config import ToolLimits
from base_harness.tools import ToolRegistry, DefaultToolExecutor
from base_harness.types import ToolSpec, ToolContext, ToolCall, PolicyDecision

class Guard:
    def check(self, spec, arguments):
        return PolicyDecision.allow()

registry = ToolRegistry()
registry.register(ToolSpec("stuck", "stuck", {"type": "object"},
                           lambda args, context: Event().wait()))
executor = DefaultToolExecutor(registry, Guard(), ToolLimits(timeout_s=0.01))
print(executor.execute(ToolCall("c", "stuck", {}), ToolContext("r", "c")).status)
"""
    completed = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, timeout=3, check=True
    )
    assert completed.stdout.strip() == "timeout"
