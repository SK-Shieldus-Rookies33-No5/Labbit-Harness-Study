"""등록 계약과 실행기의 상태·시간·출력 제한을 검증한다."""

import subprocess
import sys
from dataclasses import replace
from threading import Event
from time import monotonic
from typing import Any

import pytest

from base_harness.config import ToolLimits
from base_harness.errors import ToolRegistrationError
from base_harness.protocols import ToolCatalog, ToolExecutor
from base_harness.tools import DefaultToolExecutor, ToolRegistry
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
    catalog = ToolRegistry()
    catalog.register(tool or spec())
    executor = DefaultToolExecutor(catalog, FakeGuard(decision), limits or ToolLimits())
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
