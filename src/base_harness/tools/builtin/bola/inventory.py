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

# BUG-22: the default tool set registers this tool with no operator confirmations, so every
# call in a live run was refused with one generic sentence and workers retried it per account.
# The texts below name a stable code and the remedy; none echoes a model-supplied value.
INVENTORY_NOT_CONFIGURED = (
    "Inventory unavailable [inventory_not_configured]: no operator-confirmed object "
    "inventory is configured for this run, so this tool cannot register anything here. Do "
    "not retry with other transaction or context IDs. bola_verify_case does not need it: a "
    "GET read case derives ownership from host-published identities, two disjoint "
    "authenticated baselines and an anonymous control. Continue the case without an "
    "inventory."
)
_NOT_CONFIGURED_NOTE = (
    " Not available in this run: no operator-confirmed inventory was configured, so every "
    "call returns inventory_not_configured; bola_verify_case does not need it."
)
_REJECTED = "Inventory requires operator-confirmed, complete authenticated evidence"
_REMEDIES = {
    "invalid_arguments": (
        "pass exactly auth_context_id and transaction_ids (1 to 200 distinct IDs)."
    ),
    "not_operator_confirmed": (
        "has no operator confirmation for this auth_context_id. Only captures the operator "
        "reviewed before the run can be registered; do not retry with other IDs."
    ),
    "not_direct_capture": (
        "is not a successful direct HTTP capture of this worker (blocked, failed, a reference "
        "copy or another worker's ID)."
    ),
    "capture_changed": (
        "differs from the capture the operator reviewed; it cannot be registered."
    ),
    "not_complete_json_get": (
        "must be a complete, untruncated HTTP 200 application/json GET without a request "
        "body, sent with this auth_context_id."
    ),
    "confirmed_ids_not_observed": (
        "does not show every operator-confirmed object ID in its JSON response."
    ),
    "secret_overlap": (
        "the confirmed object IDs overlap a credential of the cited captures; nothing was "
        "registered."
    ),
    "context_unavailable": (
        "the auth context's registration changed since the operator review; nothing was "
        "registered."
    ),
}


class _Rejected(ValueError):
    def __init__(self, code: str, index: int | None = None) -> None:
        super().__init__(code)
        self.code, self.index = code, index


def _rejection(error: _Rejected) -> str:
    where = f"transaction_ids[{error.index}] " if error.index is not None else ""
    return f"{_REJECTED} [{error.code}]: {where}{_REMEDIES[error.code]}"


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
        if not approvals:
            return ToolOutput(INVENTORY_NOT_CONFIGURED, is_error=True)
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
            return ToolOutput(_rejection(_Rejected("invalid_arguments")), is_error=True)
        values: set[str] = set()
        secrets: set[str] = set()
        try:
            for index, call_id in enumerate(calls):
                approval = approvals.get((context.run_id, call_id, ctx))
                if approval is None:
                    raise _Rejected("not_operator_confirmed", index)
                r = deepcopy(transactions.get(context.run_id, call_id))
                if (
                    call_id not in context.evidence_ids
                    or not r
                    or r.get("run_id") != context.run_id
                    or r.get("transaction_id") != call_id
                    or REFERENCE_KEY in r
                ):
                    raise _Rejected("not_direct_capture", index)
                if _digest(r) != approval[0]:
                    raise _Rejected("capture_changed", index)
                try:
                    request, response = r["request"], r["response"]
                    complete = not (
                        request.get("method") != "GET"
                        or request.get("auth_context_id") != ctx
                        or response.get("status") != 200
                        or (request.get("body") or {}).get("text")
                        or response["body"].get("state") != "captured"
                        or response["body"].get("truncated") is not False
                    )
                    media = [
                        h["value"].split(";", 1)[0].strip().lower()
                        for h in response["headers"]
                        if h["name"].lower() == "content-type"
                    ]
                except (KeyError, TypeError, AttributeError) as exc:
                    raise _Rejected("not_complete_json_get", index) from exc
                if not complete or media != ["application/json"]:
                    raise _Rejected("not_complete_json_get", index)
                try:
                    secrets.update(harvest_record_secrets([r], min_length=4))
                    observed = {
                        str(i["value"])
                        for i in record_candidates(r)
                        if i["location"] == "response_json"
                    }
                except (KeyError, TypeError, ValueError, AttributeError, RecursionError) as exc:
                    raise _Rejected("not_complete_json_get", index) from exc
                if not approval[1] <= observed:
                    raise _Rejected("confirmed_ids_not_observed", index)
                values.update(approval[1])
            if any(secret in value for value in values for secret in secrets):
                raise _Rejected("secret_overlap")
            # All approvals for this context were bound at registration. Reject stale grants.
            try:
                writers[ctx](values)
            except (AuthContextError, KeyError, ValueError, TypeError, AttributeError) as exc:
                raise _Rejected("context_unavailable") from exc
        except _Rejected as error:
            return ToolOutput(_rejection(error), is_error=True)
        return ToolOutput(
            json.dumps({"count": len(values), "source_kind": "operator_confirmed_inventory"})
        )

    return ToolSpec(
        name="bola_register_inventory",
        description=load_prompt("tools/bola_register_inventory/description.md")
        + ("" if approvals else _NOT_CONFIGURED_NOTE),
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
