"""ENH-05 `file_download_verify_flow`: plan, send and verify one observed download in one call.

A facade over the existing three-step chain, not a second verifier. One call:

1. validates the selector exactly as `file_download_plan` does (`select_observed_case`: the
   observed GET must be a successful download this worker recorded and may cite; the same
   allow-listed error texts and selector hints; the same equivalent-surface coverage rule);
2. refuses, before anything is spent or sent, when the run already recorded a download finding,
   holds a different plan, or already holds any other attempt on the plan's endpoint URLs
   (the chain verifier would reject such a history as an incomplete or broken sequence);
3. prechecks every planned GET through the run's `HostGetSender` (the gates of this worker's
   own `http_request` GET that spend nothing), then registers the plan in the shared
   `DownloadPlans` and sends the planned GETs in order through `HostGetSender.get`: each GET
   passes the worker's `http_request` schema and narrowing, the exact-GET scope check, the BOLA
   read gate and the policy guard, and spends one call of the worker's own `http_request`
   grant. The observed request's `auth_context_id` is reused as the worker would pass it, so
   auth injection, leases and the identity attempt budget stay in `send_recorded`; an observed
   GET sent without one but with the worker's own Authorization / Cookie header gets that
   header again on every planned GET, as the worker's `http_request` `headers` argument (never
   shown in the output; an ambiguous or masked one refuses with nothing sent). No retry, no
   redirect, no other URL, method or header the plan does not name;
4. collects the endpoint records with the chain verifier's own reader (`endpoint_records`) and
   grades them with the same `evaluate_observed`; the only difference is which records count
   as evidence: a worker-cited capture, or a capture this very call produced
   (`producer_call_id`);
5. records the run's one finding through the shared `DownloadPlans` and marks coverage as
   `file_download_verify` does.

The model supplies no verdict, URL or transaction ID of a probe. A refusal mid-sequence (by a
gate before the send, or inside it: the network budget, the auth context, a transport failure
that leaves the stored capture without a response) returns `incomplete_download_plan` at once:
no later GET is sent or spends the approval, and no finding is recorded (a partial sequence is
never graded). Its `failed_transaction_id` names the record stored for the stopped GET, or is
null with `refused_before_send: true` when a gate or the policy guard (an exhausted approval
included) refused it before anything was stored. The
captures it sent are stored under `<call_id>.fd<n>` with `producer_call_id` = this call, which
is what the loop's attestation (`AgentLoop._verified_file_download_flow_execution`) and
settlement (`settlement._file_download_proofs`) check before a PASS/FAIL counts.
"""

from __future__ import annotations

import json
from dataclasses import asdict
from typing import Any

from base_harness.prompts import load_prompt
from base_harness.redaction import MASK
from base_harness.tools.builtin.common.auth_handoff import HostGet, HostGetSender
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec
from base_harness.worker_profiles import FILE_DOWNLOAD_FLOW_TOOL

from .case import url_key
from .coverage import VerifiedDownloadSurfaces, surface_keys
from .observed import ObservedDownloadCase, TraversalProfile, evaluate_observed
from .plan import DownloadPlans, observed_selector_schema, select_observed_case
from .verify import endpoint_records, incomplete_observed_plan

FILE_DOWNLOAD_VERIFY_FLOW_TOOL = FILE_DOWNLOAD_FLOW_TOOL
# Suffix of the transaction ID of the n-th host-sent GET of one call (1-based).
TRANSACTION_SUFFIX = ".fd"

RECORDED = "A finding is already recorded for this run"
ALREADY_RECORDED = RECORDED + "; nothing was sent"
DIFFERENT_PLAN = "This run already has a different download plan; nothing was sent"
SEND_FAILED = "the host GET could not be sent"
INVALID_EVIDENCE = "Invalid stored HTTP evidence"
CREDENTIAL_NOT_REPLAYABLE = (
    "The observed GET carries a credential header the host cannot replay exactly; nothing was "
    "sent. Record the observed download once with auth_context_id (or one Authorization / "
    "Cookie header) and call file_download_verify_flow again"
)
# Credential headers a worker may send on its own http_request GET without an auth context.
# The flow replays exactly these from the observed request, so every planned GET carries the
# same credential as the observed one (an auth context is reused by ID instead).
REPLAYED_CREDENTIAL_HEADERS = frozenset({"authorization", "cookie"})
_RETRY = (
    "No finding was recorded. Start a fresh proof worker whose http_request approval covers "
    "planned_send_count GET calls on this endpoint and call file_download_verify_flow once."
)


def flow_transaction_id(call_id: str, index: int) -> str:
    """The transaction ID of the `index`-th (1-based) GET a flow call sends."""
    return f"{call_id}{TRANSACTION_SUFFIX}{index}"


def _profile_description(profile: TraversalProfile) -> str:
    size = profile.plan_size()
    return (
        " A configured traversal target generates the bounded probes; supply only the "
        "observed transaction ID and one candidate selector, never probe_values. "
        f"This call sends {size['planned_send_count']} GET requests itself (baseline, "
        f"{size['probe_count']} probes, restoration), each spending one call of your "
        "http_request approval for the download endpoint, so that approval must cover all of "
        "them. When a directory-shaped query selector has exactly one filename-shaped "
        "sibling, the probes also set that sibling to the target file name."
    )


def observed_credential_headers(record: dict[str, Any]) -> dict[str, str] | None:
    """The credential headers of the observed GET to send again on every planned GET, or None
    when they cannot be replayed exactly (a repeated or malformed one, a masked value).

    With an auth context the context injects its own credential on each GET, so nothing is
    copied. The values stay in the host: they are passed as the worker's own http_request
    `headers` argument and never written to the tool output."""
    request = record["request"]
    if request.get("auth_context_id") is not None:
        return {}
    found: dict[str, str] = {}
    for item in request.get("headers") or ():
        if not isinstance(item, dict):
            return None
        name, value = item.get("name"), item.get("value")
        if not isinstance(name, str) or not isinstance(value, str):
            return None
        if name.lower() not in REPLAYED_CREDENTIAL_HEADERS:
            continue
        if any(seen.lower() == name.lower() for seen in found) or MASK in value:
            return None
        found[name] = value
    return found


def _send_failure(record: dict[str, Any]) -> str:
    """Why a stored host GET is no usable capture ("" when it is one): the network budget,
    a gate inside the send, an auth context refusal or a transport failure left it without a
    response. Execution errors are fixed texts or class names, never request text."""
    execution = record.get("execution")
    execution = execution if isinstance(execution, dict) else {}
    error = execution.get("error")
    if error:
        return str(error)
    if execution.get("timeout"):
        return "timeout"
    if not isinstance(record.get("response"), dict):
        return "no response"
    return ""


def _stored_by_this_call(
    store: TransactionStore, run_id: str, transaction_id: str,
) -> bool:
    """Whether a record of this call's GET is stored although the sender returned none (an
    exception raised after `send_recorded` stored it). Unreadable evidence counts as stored,
    so the diagnostic never claims a clean pre-send refusal it cannot confirm."""
    try:
        record = store.get(run_id, transaction_id)
    except (KeyError, TypeError, ValueError, AttributeError):
        return True
    # `<call_id>.fd<n>` names only this call's GET, so any record under it is that GET's.
    return record is not None


def _error(document: dict[str, Any], **fields: Any) -> ToolOutput:
    return ToolOutput(json.dumps(document, ensure_ascii=False), is_error=True, **fields)


def file_download_verify_flow_tool(
    store: TransactionStore,
    sender: HostGetSender,
    *,
    plans: DownloadPlans,
    profile: TraversalProfile | None = None,
    coverage: VerifiedDownloadSurfaces | None = None,
) -> ToolSpec:
    """The one-call observed-download verifier over the run's shared plan and coverage state.

    `plans` and `coverage` must be the objects `file_download_plan` / `file_download_verify` of
    the same registry use, so one run never holds two plans or two download findings."""

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        chosen = select_observed_case(arguments, context, store, profile, coverage)
        if isinstance(chosen, ToolOutput):
            return chosen
        selected: ObservedDownloadCase = chosen
        run_id = context.run_id
        if plans.recorded(run_id):
            return ToolOutput(ALREADY_RECORDED, is_error=True)
        existing = plans.get(run_id)
        if existing is not None and existing != selected:
            return ToolOutput(DIFFERENT_PLAN, is_error=True)
        planned = selected.plan()
        # The chain verifier needs exactly the observed GET followed by the plan on these
        # URLs; any other attempt already stored would make the sequence unverifiable.
        allowed_keys = {url_key(url) for url in selected.allowed_urls}
        try:
            history = [
                cid for cid in store.ids(run_id)
                if (record := store.get(run_id, cid)) is not None
                and url_key(record["request"]["url"]) in allowed_keys
            ]
        except (KeyError, TypeError, ValueError, AttributeError):
            return ToolOutput(INVALID_EVIDENCE, is_error=True)
        if history != [selected.baseline_transaction_id]:
            return _error({
                "error": "download_endpoint_history_not_clean",
                "endpoint_attempt_count": len(history),
                "baseline_transaction_id": selected.baseline_transaction_id,
                "next_action": (
                    "Nothing was sent. This worker already holds other attempts on the "
                    "download endpoint, so a verifiable sequence (the observed GET followed by "
                    "every planned GET) cannot be built here. Start a fresh proof worker that "
                    "records the observed download once and then calls "
                    "file_download_verify_flow."
                ),
            })
        try:
            credentials = observed_credential_headers(
                store.get(run_id, selected.baseline_transaction_id) or {},
            )
        except (KeyError, TypeError, ValueError, AttributeError):
            return ToolOutput(INVALID_EVIDENCE, is_error=True)
        if credentials is None:
            return ToolOutput(CREDENTIAL_NOT_REPLAYABLE, is_error=True)
        # Passed only when present, so a GET without one is exactly the call made before.
        auth: dict[str, Any] = {"auth_context_id": selected.auth_context_id}
        if credentials:
            auth["headers"] = credentials
        # Every gate that spends nothing, for every planned GET, before the first one spends.
        for request in planned:
            blocked = sender.precheck(request["url"], context, **auth)
            if blocked is not None:
                return ToolOutput(
                    f"{blocked.refusal}; nothing was sent",
                    is_error=True,
                    policy_blocked=blocked.policy_blocked,
                )
        if not plans.put(run_id, selected):
            return ToolOutput(DIFFERENT_PLAN, is_error=True)

        sent_ids: list[str] = []
        spent: dict[str, Any] = {"approval_ref": "", "approval_remaining": None}
        for index, request in enumerate(planned, start=1):
            transaction_id = flow_transaction_id(context.call_id, index)
            try:
                got = sender.get(
                    request["url"], context, transaction_id=transaction_id, **auth,
                )
            except Exception as exc:  # never echo the exception text (it may quote a URL)
                got = HostGet(refusal=f"{SEND_FAILED} ({type(exc).__name__})")
            if got.approval_ref:
                spent = {
                    "approval_ref": got.approval_ref,
                    "approval_remaining": got.approval_remaining,
                }
            # A refusal inside the send (the network budget, a gate, the auth context) or a
            # transport failure stores a record without a usable response: the sequence is
            # incomplete either way, so nothing more is sent or spent and nothing is graded.
            failure = _send_failure(got.record) if got.record is not None else ""
            if got.record is None or failure:
                stored = got.record is not None or _stored_by_this_call(
                    store, run_id, transaction_id,
                )
                return _error(
                    {
                        "error": "incomplete_download_plan",
                        "stopped_at_planned_request": index,
                        "planned_send_count": len(planned),
                        "sent_transaction_ids": sent_ids,
                        # Always present: the ID of the record stored for the stopped GET,
                        # or null when the refusal came before anything was stored (a gate
                        # or the policy guard, e.g. an exhausted approval, refused it).
                        "failed_transaction_id": transaction_id if stored else None,
                        "refused_before_send": not stored,
                        "refusal": got.refusal if got.record is None
                        else f"{SEND_FAILED} ({failure})",
                        "next_action": _RETRY,
                    },
                    # A BLOCKED result means nothing ran; after a sent GET it is an error.
                    policy_blocked=got.policy_blocked and not sent_ids,
                    **spent,
                )
            sent_ids.append(transaction_id)

        produced = set(sent_ids)

        def admitted(cid: str, record: dict[str, Any]) -> bool:
            return cid in context.evidence_ids or (
                cid in produced and record.get("producer_call_id") == context.call_id
            )

        try:
            collected = endpoint_records(store, run_id, selected, admitted)
            if isinstance(collected, str):
                return ToolOutput(collected, is_error=True, **spent)
            records, failed = collected
            if failed == 0:
                incomplete = incomplete_observed_plan(selected, records, retry=_RETRY)
                if incomplete is not None:
                    return _error(incomplete, **spent)
            finding = evaluate_observed(selected, records, failed)
        except (KeyError, TypeError, ValueError, AttributeError):
            return ToolOutput(INVALID_EVIDENCE, is_error=True, **spent)
        if not plans.record(run_id):
            return ToolOutput(RECORDED, is_error=True, **spent)
        if coverage is not None:
            baseline = store.get(run_id, selected.baseline_transaction_id)
            if baseline is not None:
                coverage.mark(
                    store, run_id,
                    *surface_keys(baseline, selected.mutation_location, selected.parameter),
                    finding.verdict.value,
                )
        return ToolOutput(
            json.dumps(asdict(finding), ensure_ascii=False), findings=(finding,), **spent,
        )

    return ToolSpec(
        name=FILE_DOWNLOAD_VERIFY_FLOW_TOOL,
        description=load_prompt("tools/file_download_verify_flow/description.md")
        + (_profile_description(profile) if profile else ""),
        parameters=observed_selector_schema(profile),
        handler=handler,
        # The host asks the guard itself for each planned GET (HostGetSender).
        self_authorizing=True,
        timeout_s=180,
    )


__all__ = [
    "CREDENTIAL_NOT_REPLAYABLE",
    "FILE_DOWNLOAD_VERIFY_FLOW_TOOL",
    "REPLAYED_CREDENTIAL_HEADERS",
    "TRANSACTION_SUFFIX",
    "file_download_verify_flow_tool",
    "flow_transaction_id",
    "observed_credential_headers",
]
