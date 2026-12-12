"""record_discovery: a worker writes one discovered thing to the run record."""

from __future__ import annotations

from typing import TYPE_CHECKING

from base_harness.prompts import load_prompt
from base_harness.types import (
    DISCOVERY_KINDS,
    ToolContext,
    ToolOutput,
    ToolSpec,
    discovery_id,
)

if TYPE_CHECKING:
    from base_harness.discovery_release import DiscoveryLedger

MAX_DISCOVERY_VALUE_CHARS = 2000
MAX_DISCOVERY_NOTE_CHARS = 300


def discovery_arguments_problem(arguments: dict, evidence_ids: frozenset[str]) -> str:
    """Why these arguments cannot be recorded; empty when they can."""
    kind = arguments.get("kind")
    value = arguments.get("value")
    source = arguments.get("source_call_id")
    note = arguments.get("note", "")
    if kind not in DISCOVERY_KINDS:
        return f"kind must be one of: {', '.join(DISCOVERY_KINDS)}"
    if not isinstance(value, str) or not value.strip():
        return "value must be a nonempty string"
    if value != value.strip() or any(ord(ch) < 32 for ch in value):
        return "value must be one line without surrounding whitespace"
    if len(value) > MAX_DISCOVERY_VALUE_CHARS:
        return f"value exceeds {MAX_DISCOVERY_VALUE_CHARS} characters"
    if not isinstance(note, str) or len(note) > MAX_DISCOVERY_NOTE_CHARS:
        return f"note must be a string of at most {MAX_DISCOVERY_NOTE_CHARS} characters"
    if not isinstance(source, str) or source not in evidence_ids:
        return (
            "source_call_id must be the call_id of a successful tool call of this worker "
            "whose result showed the value"
        )
    return ""


def record_discovery_tool(ledger: DiscoveryLedger | None = None) -> ToolSpec:
    """The worker tool. With the run's ledger (Iter43 3.3) the reply is given exactly for the
    records the ledger holds; without one (a catalog or a direct test) it only validates."""

    def handler(arguments: dict, context: ToolContext) -> ToolOutput:
        if ledger is not None:
            return ledger.admit(arguments, context)
        problem = discovery_arguments_problem(arguments, context.evidence_ids)
        if problem:
            return ToolOutput(problem, is_error=True)
        identifier = discovery_id(arguments["kind"], arguments["value"])
        return ToolOutput(f"discovery recorded: {identifier}")

    return ToolSpec(
        name="record_discovery",
        description=load_prompt("tools/record_discovery/description.md"),
        parameters={
            "type": "object",
            "properties": {
                "kind": {"type": "string", "enum": list(DISCOVERY_KINDS)},
                "value": {"type": "string", "maxLength": MAX_DISCOVERY_VALUE_CHARS},
                "source_call_id": {"type": "string"},
                "note": {"type": "string", "maxLength": MAX_DISCOVERY_NOTE_CHARS},
            },
            "required": ["kind", "value", "source_call_id"],
            "additionalProperties": False,
        },
        handler=handler,
    )
