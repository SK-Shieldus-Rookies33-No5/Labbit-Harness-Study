"""RFC 2.1. The final public text must remain masked, valid and within its byte budget."""

import ast
import inspect
import json
from dataclasses import replace
from textwrap import dedent
from threading import Event

import pytest

from base_harness.config import PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.text_tools import PRIMITIVES, PrivateTextCatalog, TextTool
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.types import (
    PublicBound,
    ToolCall,
    ToolContext,
    ToolOutput,
    ToolSpec,
    ToolStatus,
    to_jsonable,
)


def emit(output, bound=None, *, cap=None, secrets=(), name="sample", timeout=5):
    spec = ToolSpec(
        name, "sample", {"type": "object"}, output if callable(output) else lambda *_: output,
        public_bound=bound, self_authorizing=True,
    )
    registry = ToolRegistry()
    registry.register(spec)
    assert "public_bound" not in to_jsonable(spec)
    assert "public_bound" not in spec.function_schema()["function"]
    executor = DefaultToolExecutor(
        registry, DefaultPolicyGuard(PolicyConfig()),
        ToolLimits(timeout_s=timeout, max_output_chars=cap), extra_secrets=lambda: secrets,
    )
    return executor.execute(ToolCall("one", name, {}), ToolContext("worker", "one"))


def test_project_sees_masked_copy_and_only_changes_public_text():
    seen = []

    def project(text):
        seen.append(text)
        return text[:8]

    result = emit(
        "hidden body", PublicBound(8, "overflow", project), secrets=("hidden",),
        name="api_inventory",
    )
    assert seen == ["[masked] body"]
    assert result.internal_content == "[masked] body"
    assert result.content == "[masked]" and not result.truncated
    assert "public_bound" not in to_jsonable(result)


def fail(*_):
    raise ValueError("private text")


@pytest.mark.parametrize(("text", "bound", "secrets"), [
    ("text", PublicBound(10, "overflow", fail), ()),
    ("text", PublicBound(10, "overflow", lambda _: "a" * 11), ()),
    ("x" * 100, PublicBound(100, "overflow"), ("x",)),
    ("é" * 3000, PublicBound(4000, "overflow"), ()),
    ("a b", PublicBound(10, "overflow", lambda t: t.replace(" ", "")), ("ab",)),
    ("x", PublicBound(20, "overflow"), ("masked", "x")),
    ("text", PublicBound(10, "overflow", validate=lambda t: t == "overflow"), ()),
    ("text", PublicBound(10, "overflow", validate=lambda t: t == "overflow" or fail()), ()),
    ("\ud800", PublicBound(10, "overflow"), ()),
])
def test_invalid_final_text_falls_back_without_cut(text, bound, secrets):
    result = emit(text, bound, secrets=secrets)
    assert result.ok and result.content == "overflow" and not result.truncated


def test_byte_cap_and_legacy_cut():
    bound = PublicBound(4000, "overflow", lambda _: "é" * 1500)
    assert emit("a", bound, cap=3000).content == "é" * 1500
    result = emit("a", bound, cap=2000)
    assert result.content == "overflow" and not result.truncated
    tiny = emit("a", replace(bound, overflow="o" * 120), cap=100)
    assert tiny.truncated and tiny.content == "o" * 100 + "\n[truncated: 20 chars dropped]"
    legacy = emit("é" * 1500, cap=1000)
    assert legacy.truncated and legacy.content == "é" * 1000 + "\n[truncated: 500 chars dropped]"


def test_overflow_is_checked_before_registration_or_use():
    with pytest.raises(ValueError, match="512"):
        emit("ok", PublicBound(1000, "é" * 257))
    with pytest.raises(ValueError, match="validation"):
        ToolOutput("ok", public_bound=PublicBound(20, "bad", validate=lambda _: False))
    assert emit("a", PublicBound(1, "é" * 256)).content == "a"


@pytest.mark.parametrize(("flags", "status"), [
    ({}, ToolStatus.OK),
    ({"is_error": True}, ToolStatus.ERROR),
    ({"policy_blocked": True}, ToolStatus.BLOCKED),
    ({"approval_ref": "grant", "approval_remaining": 0}, ToolStatus.OK),
])
def test_per_output_bound_survives_normalisation_and_overrides_spec(flags, status):
    output = ToolOutput("x" * 1000, public_bound=PublicBound(100, "own"), **flags)
    assert "public_bound" not in to_jsonable(output)
    result = emit(output, PublicBound(5, "spec"), cap=512)
    assert result.status is status and result.content == "own" and not result.truncated
    assert result.approval_ref == flags.get("approval_ref", "")


def test_no_spec_policy_for_errors_synthetic_or_executor_responses():
    bound = PublicBound(1, "overflow")
    assert emit(ToolOutput("error", is_error=True), bound).content == "error"
    assert emit(ToolOutput("blocked", policy_blocked=True), bound).content == "blocked"
    synthetic = ToolOutput("fake", synthetic=True, public_bound=bound)
    assert emit(synthetic, bound).content == "fake"
    assert emit(fail, bound).content == "ValueError: private text"
    assert emit(123, bound).content == "invalid handler return type: int"
    release = Event()
    try:
        result = emit(lambda *_: release.wait(), bound, timeout=0.05)
        assert result.status is ToolStatus.TIMEOUT
        assert result.content == "tool timed out after 0.05s"
    finally:
        release.set()


def test_private_catalog_does_not_bypass_the_bound():
    class BoundedText(TextTool):
        def spec(self):
            return replace(super().spec(), public_bound=PublicBound(1, "overflow"))

    tool = BoundedText(
        "text_sample", "sample", PRIMITIVES["line_diff"], {"context_lines": 1}, 50, ()
    )
    executor = DefaultToolExecutor(
        PrivateTextCatalog((tool,)), DefaultPolicyGuard(PolicyConfig()), ToolLimits()
    )
    result = executor.execute(
        ToolCall("one", tool.id, {"before": "a", "after": "b"}), ToolContext("worker", "one")
    )
    assert result.ok and result.content == "overflow" and not result.truncated


@pytest.mark.parametrize("secret", [
    "200", "endpoints", "endpoint", "page", "next", "summary", "method", "hidden", "absent",
])
def test_validator_gets_final_json_including_masked_keys_and_numbers(secret):
    # A-8 at the executor boundary. The tool's complete v2 schema belongs to slice A.
    page = (
        '{"endpoints":[{"method":"GET","path":"hidden","observed_statuses":[200,401]}],'
        '"page":{"next":null},"summary":{}}'
    )
    fallback = '{"overflow":true}'

    def valid(text):
        if text == fallback:
            return True
        obj = json.loads(text)
        return (
            set(obj) == {"endpoints", "page", "summary"}
            and set(obj["page"]) == {"next"}
            and set(obj["endpoints"][0]) == {"method", "path", "observed_statuses"}
        )

    result = emit(page, PublicBound(512, fallback, validate=valid), secrets=(secret,))
    expected = {"hidden": page.replace("hidden", "[masked]"), "absent": page}
    assert result.content == expected.get(secret, fallback)
    assert result.ok and not result.truncated


def test_every_normalised_output_keeps_its_bound_beside_the_result():
    tree = ast.parse(dedent(inspect.getsource(DefaultToolExecutor._normalise)))
    constructors = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call) and ast.unparse(node.func) == "ToolResult"
        and any(
            ast.unparse(arg) == "output.content"
            for arg in [*node.args, *(kw.value for kw in node.keywords)]
        )
    ]
    assert constructors
    for call in constructors:
        assert any(
            isinstance(node, ast.Tuple) and len(node.elts) == 2 and node.elts[0] is call
            and ast.unparse(node.elts[1]) == "output.public_bound"
            for node in ast.walk(tree)
        )


@pytest.mark.parametrize("outcome", [ToolStatus.OK, ToolStatus.BLOCKED, ToolStatus.TIMEOUT])
@pytest.mark.parametrize("fault", ["none", "callback", "iteration", "limit"])
def test_postprocessing_preserves_dispatch_and_audit(outcome, fault, monkeypatch):
    from base_harness.call_scope import (
        HostPolicyEvent,
        collect_host_policy_events,
        report_host_policy_event,
    )
    from base_harness.types import PolicyDecision

    allowed = outcome is not ToolStatus.BLOCKED
    released = Event()
    calls = []
    audit = HostPolicyEvent("inner", 0)

    class Guard:
        def check(self, *_):
            return PolicyDecision(allowed, "test", "private", "outer", approval_remaining=1)

    def handler(*_):
        calls.append("handler")
        report_host_policy_event(audit)
        if outcome is ToolStatus.TIMEOUT:
            released.wait(5)
        return "private data"

    def broken_iterator():
        yield "private"
        fail()

    def secrets():
        calls.append("callback")
        if fault == "callback":
            fail()
        return broken_iterator() if fault == "iteration" else ("private",)

    if fault == "limit":
        monkeypatch.setattr(ToolLimits, "public_output_chars", property(fail))
    registry = ToolRegistry()
    registry.register(ToolSpec("sample", "sample", {"type": "object"}, handler))
    executor = DefaultToolExecutor(registry, Guard(), ToolLimits(timeout_s=0.2),
                                   extra_secrets=secrets)
    try:
        with collect_host_policy_events([]) as events:
            result = executor.execute(ToolCall("one", "sample", {}), ToolContext("worker", "one"))
    finally:
        released.set()
    assert calls == (["handler", "callback"] if allowed else ["callback"])
    assert events == ([audit] if allowed else [])
    assert (result.call_id, result.name) == ("one", "sample")
    assert (result.approval_ref, result.approval_remaining) == (
        ("outer", 1) if allowed else ("", None)
    )
    assert result.duration_ms >= (150 if outcome is ToolStatus.TIMEOUT else 0)
    if fault == "none":
        assert result.status is outcome
        assert result.content == {
            ToolStatus.OK: "[masked] data",
            ToolStatus.BLOCKED: "blocked by policy [test]: [masked]",
            ToolStatus.TIMEOUT: "tool timed out after 0.2s",
        }[outcome]
    else:
        assert result.status is (ToolStatus.ERROR if outcome is ToolStatus.OK else outcome)
        assert result.content == "Tool output unavailable."
        assert not result.internal_content
