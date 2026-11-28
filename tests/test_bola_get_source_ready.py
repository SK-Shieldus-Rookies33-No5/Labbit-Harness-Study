"""An observed normal GET is different from a JavaScript route lead."""

from dataclasses import replace

from base_harness.bola_coverage import (
    candidate_attempts,
    get_read_investigated,
    observed_get_candidate_id,
    observed_get_source_ready,
)
from base_harness.types import (
    BolaApiCandidate,
    ExplorationState,
    IntentExecutionSummary,
    IntentTask,
    PlannerAction,
    PlannerDecision,
    StopReason,
    ToolActivitySummary,
    ToolStatus,
)


def test_observed_get_source_requires_bound_saved_request():
    url = "https://bank.example/api/accounts/{object}"
    request_hash = "a" * 64
    selector = '{"path_index": 2}'
    candidate = BolaApiCandidate(
        candidate_id=observed_get_candidate_id(
            url, "tx-owner", request_hash, "path", selector, "acct-owner"
        ),
        method="GET",
        url=url,
        source_kind="observed_get",
        source_intent_id="normal-owner",
        source_worker_run_id="worker-owner",
        source_call_id="http-owner",
        source_transaction_id="tx-owner",
        location="path",
        selector_json=selector,
        original_id="acct-owner",
        source_request_sha256=request_hash,
    )
    assert observed_get_source_ready(candidate)
    assert not observed_get_source_ready(replace(candidate, source_kind="javascript"))
    assert not observed_get_source_ready(replace(candidate, source_kind="browser_request_lead"))
    assert not observed_get_source_ready(replace(candidate, source_transaction_id=""))
    assert not observed_get_source_ready(replace(candidate, source_request_sha256=""))
    assert not observed_get_source_ready(replace(candidate, original_id="different"))


def test_only_bound_object_get_is_scheduling_investigation():
    candidate = BolaApiCandidate(
        "bola_aaaaaaaaaaaaaaaa", "GET", "https://bank.example/api/accounts/{object}",
        "javascript", "discover", "w-discover", "inventory", "js-tx",
    )
    case = IntentTask(
        "case", "read", "read", "read", ("http_request", "bola_verify_case"),
        8, 8, bola_candidate_id=candidate.candidate_id,
    )
    decision = PlannerDecision(1, PlannerAction.CONTINUE, "case", (case,))
    list_only = IntentExecutionSummary(
        "case", "w-case", 1, "read", "", StopReason.COMPLETED,
        "list id from model prose", 1, 1,
        transaction_ids=("tx-list",),
        tool_activities=(ToolActivitySummary(
            "tx-list", "http_request", ToolStatus.OK,
            "https://bank.example/api/accounts",
        ),),
    )
    base = ExplorationState("run", decisions=(decision,), summaries=(list_only,),
                            bola_candidates=(candidate,))
    assert not get_read_investigated(candidate, base)
    assert not candidate_attempts(base)

    object_baseline = replace(
        list_only,
        transaction_ids=("tx-object",),
        tool_activities=(ToolActivitySummary(
            "tx-object", "http_request", ToolStatus.OK,
            "https://bank.example/api/accounts/owner-id",
        ),),
    )
    attempted = replace(base, summaries=(object_baseline,))
    assert get_read_investigated(candidate, attempted)
    assert not candidate_attempts(attempted)
    assert not get_read_investigated(candidate, replace(attempted, summaries=(
        replace(object_baseline, transaction_ids=()),
    )))
