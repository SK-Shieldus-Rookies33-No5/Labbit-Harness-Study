"""ToolSpec.resolve_arguments runs before the policy guard: what it may and may not do."""

from base_harness.config import Approval, PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.types import ToolCall, ToolContext, ToolSpec, ToolStatus

URL = "http://127.0.0.1:9/items"
SCHEMA = {
    "type": "object",
    "properties": {
        "url": {"type": "string"},
        "method": {"type": "string", "enum": ["GET", "POST"]},
        "ref": {"type": "string"},
    },
    "required": ["ref"],
    "additionalProperties": False,
}


def kit(resolve):
    handled: list[dict] = []

    def handler(arguments, _context):
        handled.append(arguments)
        return "sent"

    spec = ToolSpec(
        name="resolving", description="test", parameters=SCHEMA, handler=handler,
        mutating=True, url_params=("url",), resolve_arguments=resolve,
    )
    registry = ToolRegistry()
    registry.register(spec)
    guard = DefaultPolicyGuard(PolicyConfig(approvals=(
        Approval("A-POST", "resolving", "POST", URL, 1),
        Approval("A-PUT", "resolving", "PUT", URL, 1),
    )))
    executor = DefaultToolExecutor(registry, guard, ToolLimits(timeout_s=5))

    def call(call_id: str, arguments: dict):
        tool_call = ToolCall(call_id, "resolving", arguments)
        return tool_call, executor.execute(tool_call, ToolContext("run", call_id, timeout_s=3))

    return call, handled


def test_the_guard_and_handler_see_the_resolution_and_the_call_stays_as_made():
    def resolve(arguments, _context):
        arguments["url"], arguments["method"] = URL, "POST"  # mutates what it was given
        return arguments

    call, handled = kit(resolve)
    made, outcome = call("one", {"ref": "r1"})
    assert outcome.status is ToolStatus.OK and outcome.approval_ref == "A-POST"
    assert handled == [{"ref": "r1", "url": URL, "method": "POST"}]
    # The audited call is the model's call, not the host's expansion of it.
    assert made.arguments == {"ref": "r1"}


def test_a_resolution_outside_the_schema_spends_nothing():
    call, handled = kit(lambda arguments, _context: {**arguments, "url": URL, "method": "PUT"})
    _, outcome = call("put", {"ref": "r1"})
    assert outcome.status is ToolStatus.INVALID_ARGS and outcome.approval_ref == ""
    assert outcome.content.startswith("invalid resolved arguments: method")
    assert handled == []


def test_a_resolution_that_returns_no_object_or_raises_spends_nothing():
    def boom(_arguments, _context):
        raise LookupError("no such record")

    for resolve, message in (
        (lambda _arguments, _context: None, "resolution returned no object"),
        (boom, "LookupError: no such record"),
    ):
        call, handled = kit(resolve)
        _, outcome = call("bad", {"ref": "r1"})
        assert outcome.status is ToolStatus.INVALID_ARGS and message in outcome.content
        assert outcome.approval_ref == "" and handled == []
    # Paired allow: the same kit accepts a well-formed resolution once.
    call, handled = kit(lambda arguments, _context: {**arguments, "url": URL, "method": "POST"})
    assert call("ok", {"ref": "r1"})[1].approval_ref == "A-POST" and len(handled) == 1
