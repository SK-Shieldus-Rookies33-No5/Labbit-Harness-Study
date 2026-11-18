"""인증된 비공개 목록 응답에서 관찰한 객체 ID를 등록한다."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from copy import deepcopy
from typing import Any

from base_harness.prompts import load_prompt
from base_harness.redaction import harvest_record_secrets
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.transactions import REFERENCE_KEY, TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from .candidates import record_candidates


def _digest(record: dict) -> bytes:
    serialized = json.dumps(record, sort_keys=True, allow_nan=False)
    return hashlib.sha256(serialized.encode()).digest()


def bola_register_inventory_tool(
    transactions: TransactionStore,
    auth_contexts: AuthContextStore,
    *,
    confirmed_objects: Mapping[tuple[str, str, str], frozenset[str]] | None = None,
) -> ToolSpec:
    """Operator attests the principal and owned IDs of a reviewed private collection capture.

    Keys are (run ID, transaction ID, auth context ID). No model argument grants approval.
    """
    approvals = {}
    writers = {}
    for key, ids in (confirmed_objects or {}).items():
        run_id, call_id, principal = key
        record = transactions.get(run_id, call_id)
        if (
            not record
            or not isinstance(ids, frozenset)
            or not ids
            or not all(isinstance(v, str) and v for v in ids)
        ):
            raise ValueError("Expected reviewed capture and nonempty operator-confirmed IDs")
        writer = auth_contexts.inventory_writer(principal, record["request"]["url"])
        writers.setdefault(principal, writer)
        approvals[key] = (_digest(record), ids)

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        ctx = arguments.get("auth_context_id")
        calls = arguments.get("transaction_ids")
        if (
            set(arguments) != {"auth_context_id", "transaction_ids"}
            or not isinstance(ctx, str)
            or not isinstance(calls, list)
            or not 1 <= len(calls) <= 200
            or not all(isinstance(c, str) and c for c in calls)
            or len(set(calls)) != len(calls)
        ):
            return ToolOutput("Invalid inventory arguments", is_error=True)
        values: set[str] = set()
        secrets: set[str] = set()
        try:
            for call_id in calls:
                approval = approvals.get((context.run_id, call_id, ctx))
                r = deepcopy(transactions.get(context.run_id, call_id))
                if (
                    approval is None
                    or call_id not in context.evidence_ids
                    or not r
                    or r.get("run_id") != context.run_id
                    or r.get("transaction_id") != call_id
                    or REFERENCE_KEY in r
                    or _digest(r) != approval[0]
                ):
                    raise ValueError
                request, response = r["request"], r["response"]
                if (
                    request.get("method") != "GET"
                    or request.get("auth_context_id") != ctx
                    or response.get("status") != 200
                    or (request.get("body") or {}).get("text")
                    or response["body"].get("state") != "captured"
                    or response["body"].get("truncated") is not False
                ):
                    raise ValueError
                media = [
                    h["value"].split(";", 1)[0].strip().lower()
                    for h in response["headers"]
                    if h["name"].lower() == "content-type"
                ]
                if media != ["application/json"]:
                    raise ValueError
                secrets.update(harvest_record_secrets([r], min_length=4))
                observed = {
                    str(i["value"])
                    for i in record_candidates(r)
                    if i["location"] == "response_json"
                }
                if not approval[1] <= observed:
                    raise ValueError
                values.update(approval[1])
            if any(secret in value for value in values for secret in secrets):
                raise ValueError
            # All approvals for this context were bound at registration. Reject stale grants.
            writers[ctx](values)
        except (AuthContextError, KeyError, ValueError, TypeError, AttributeError, RecursionError):
            return ToolOutput(
                "Inventory requires operator-confirmed, complete authenticated evidence",
                is_error=True,
            )
        return ToolOutput(
            json.dumps({"count": len(values), "source_kind": "operator_confirmed_inventory"})
        )

    return ToolSpec(
        name="bola_register_inventory",
        description=load_prompt("tools/bola_register_inventory/description.md"),
        parameters={
            "type": "object",
            "properties": {
                "auth_context_id": {"type": "string", "minLength": 1},
                "transaction_ids": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 200,
                    "uniqueItems": True,
                    "items": {"type": "string", "minLength": 1},
                },
            },
            "required": ["auth_context_id", "transaction_ids"],
            "additionalProperties": False,
        },
        handler=handler,
    )
