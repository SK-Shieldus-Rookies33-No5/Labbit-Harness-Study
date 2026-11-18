"""명시 등록한 합성 관찰의 입력, 출력, 판정 근거 경계를 검증한다."""

import json
import socket
import subprocess

import pytest

from base_harness.config import PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.adapters import SkillAdapter, SkillDefinition
from base_harness.tools.builtin import report_finding_tool
from base_harness.tools.builtin.xss.fixture import xss_browser_fixture_tool
from base_harness.types import ToolCall, ToolContext, ToolStatus


@pytest.mark.parametrize("executed", [True, False])
def test_lookup_reads_only_the_registered_boolean(executed, monkeypatch):
    def unexpected_io(*args, **kwargs):
        pytest.fail("Offline fixture lookup attempted network or process I/O")

    monkeypatch.setattr(socket.socket, "connect", unexpected_io)
    monkeypatch.setattr(subprocess, "Popen", unexpected_io)
    fixture = {"probe_executed": executed, "note": "private fixture metadata"}
    fixtures = {"sample": fixture}
    spec = xss_browser_fixture_tool(fixtures)
    fixture["probe_executed"] = not executed
    fixtures.clear()

    registry = ToolRegistry()
    registry.register(spec)
    executor = DefaultToolExecutor(registry, DefaultPolicyGuard(PolicyConfig()), ToolLimits())
    context = ToolContext("run", "lookup")
    result = executor.execute(ToolCall("lookup", spec.name, {"fixture_id": "sample"}), context)
    assert result.ok and result.synthetic and result.findings == ()
    assert json.loads(result.content) == {
        "source_kind": "synthetic_browser_fixture",
        "observation_call_id": "lookup",
        "probe_executed": executed,
        "xss_verdict": "REVIEW",
    }


@pytest.mark.parametrize(
    "fixtures",
    [[], {"": {"probe_executed": True}}, {1: {"probe_executed": True}}, {"a": []}, {"a": {}}]
    + [{"a": {"probe_executed": value}} for value in (None, 0, 1, "false")],
)
def test_invalid_fixture_configuration_fails_at_registration(fixtures):
    with pytest.raises(ValueError):
        xss_browser_fixture_tool(fixtures)


@pytest.mark.parametrize(
    ("arguments", "status"),
    [
        ({}, ToolStatus.INVALID_ARGS),
        ({"fixture_id": ""}, ToolStatus.INVALID_ARGS),
        ({"fixture_id": 1}, ToolStatus.INVALID_ARGS),
        ({"fixture_id": "a", "probe_executed": True}, ToolStatus.INVALID_ARGS),
        ({"fixture_id": "a", "url": "https://example.invalid"}, ToolStatus.INVALID_ARGS),
        ({"fixture_id": "missing"}, ToolStatus.ERROR),
    ],
)
def test_only_configured_ids_can_be_looked_up(arguments, status):
    registry = ToolRegistry()
    spec = xss_browser_fixture_tool({"a": {"probe_executed": False}})
    registry.register(spec)
    executor = DefaultToolExecutor(registry, DefaultPolicyGuard(PolicyConfig()), ToolLimits())
    result = executor.execute(
        ToolCall("lookup", spec.name, arguments), ToolContext("run", "lookup")
    )
    assert result.status is status
    assert not result.findings


def test_wrapping_a_fixture_preserves_its_evidence_restriction():
    spec = xss_browser_fixture_tool({"sample": {"probe_executed": True}})
    finding = report_finding_tool()
    context = ToolContext("run", "pipeline")
    with SkillAdapter(
        SkillDefinition("fixture_test", "Offline lookup", "Read the fixture."),
        tools=[spec, finding],
    ) as adapter:
        wrapped, _ = adapter.wrapped_tool_specs()
        args = {"fixture_id": "sample"}
        assert wrapped.handler(args, context).synthetic
        handler = adapter.as_tool_spec().handler
        assert handler({"tool": spec.name, "arguments": args}, context).synthetic
        output = handler(
            {
                "mode": "pipeline",
                "steps": [
                    {"tool": spec.name, "arguments": args},
                    {
                        "tool": finding.name,
                        "arguments": {
                            "check": "XSS",
                            "verdict": "FAIL",
                            "title": "test",
                            "target": "sample",
                            "rationale": "test",
                            "evidence": [{"call_id": "pipeline.step.1"}],
                        },
                    },
                ],
            },
            context,
        )
        assert output.is_error and not output.findings
        steps = json.loads(output.content)["steps"]
        assert [step["status"] for step in steps] == ["ok", "error"]
        assert "unknown evidence call_id" in steps[-1]["content"]
