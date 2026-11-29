"""Distinct BOLA candidates retain separate verifier and route evidence."""

from dataclasses import replace

from base_harness.bola_coverage import (
    candidate_attempts,
    get_lead_matches_source,
    observed_get_candidate_id,
)
from base_harness.types import (
    BolaApiCandidate,
    BolaReadVerification,
    ExplorationState,
    IntentExecutionSummary,
    IntentTask,
    PlannerAction,
    PlannerDecision,
    StopReason,
)

BASE = "https://bank.example/api/accounts"


def _source(object_id: str, source_tx: str, *, suffix: str = "") -> BolaApiCandidate:
    url = f"{BASE}/{{object}}{suffix}"
    digest = "a" * 64 if object_id == "a-1" else "b" * 64
    selector = '{"path_index": 2}'
    return BolaApiCandidate(
        observed_get_candidate_id(url, source_tx, digest, "path", selector, object_id),
        "GET", url, "observed_get", "discover", "source-worker", source_tx,
        source_tx, "path", selector, object_id, digest,
    )


def _verified(candidate: BolaApiCandidate, owner: str, requester: str) -> IntentExecutionSummary:
    suffix = candidate.url.split("{object}", 1)[1]
    owner_url = f"{BASE}/{owner}{suffix}"
    requester_url = f"{BASE}/{requester}{suffix}"
    ids = ("owner", "requester", "cross")
    return IntentExecutionSummary(
        "case", "case-worker", 2, "read", candidate.url, StopReason.COMPLETED,
        "REVIEW", 4, 4, transaction_ids=ids,
        bola_read_verifications=(BolaReadVerification(
            "verify", ids, (owner_url, requester_url, owner_url),
            candidate.candidate_id,
        ),),
    )


def _state(candidate: BolaApiCandidate, summary: IntentExecutionSummary,
           *more: BolaApiCandidate) -> ExplorationState:
    selected = IntentTask(
        "case", "case", "case", "case", ("http_request", "bola_verify_case"),
        8, 8, bola_candidate_id=candidate.candidate_id,
    )
    return ExplorationState(
        "run", decisions=(PlannerDecision(
            2, PlannerAction.CONTINUE, "case", (selected,),
        ),), summaries=(summary,), bola_candidates=(candidate, *more),
    )


def test_same_route_different_source_object_does_not_complete_other_candidate():
    first = _source("a-1", "source-a")
    second = _source("a-2", "source-b")
    summary = _verified(first, "a-1", "b-1")
    state = _state(first, summary, second)
    assert candidate_attempts(state) == {first.candidate_id: summary}

    # A model-selected second case cannot reuse the first verifier output.
    second_intent = replace(state.decisions[0].intents[0],
                            bola_candidate_id=second.candidate_id)
    selected_second = replace(state.decisions[0], intents=(second_intent,))
    assert candidate_attempts(replace(state, decisions=(selected_second,))) == {}


def test_requester_sourced_observed_get_can_verify_owner_object():
    source = _source("b-1", "source-requester")
    summary = _verified(source, "a-1", "b-1")
    assert candidate_attempts(_state(source, summary)) == {
        source.candidate_id: summary,
    }


def test_matching_case_id_cannot_substitute_another_source_object():
    source = _source("a-1", "source-a")
    wrong_objects = _verified(source, "a-2", "b-2")
    assert candidate_attempts(_state(source, wrong_objects)) == {}


def test_cross_worker_transactions_and_wrong_query_do_not_complete_case():
    candidate = _source("a-1", "source-a", suffix="/transactions?mode=recent")
    summary = _verified(candidate, "a-1", "b-1")
    state = _state(candidate, summary)
    assert candidate_attempts(state) == {candidate.candidate_id: summary}
    assert candidate_attempts(replace(state, summaries=(
        replace(summary, transaction_ids=("owner", "requester")),
    ))) == {}
    wrong_query = replace(summary.bola_read_verifications[0],
        request_urls=tuple(url.replace("recent", "all")
                           for url in summary.bola_read_verifications[0].request_urls))
    assert candidate_attempts(replace(state, summaries=(replace(
        summary, bola_read_verifications=(wrong_query,),
    ),))) == {}


def test_review_verifier_attributed_to_one_candidate_and_script_derivative():
    source = _source("a-1", "source-a", suffix="/transactions")
    script = BolaApiCandidate(
        "script-transactions", "GET", source.url, "javascript", "discover",
        "script-worker", "inventory", "bundle",
    )
    unrelated = BolaApiCandidate(
        "script-limit", "GET", f"{BASE}/{{object}}/limit", "javascript",
        "discover", "script-worker", "inventory", "bundle",
    )
    summary = _verified(source, "a-1", "b-1")
    attempts = candidate_attempts(_state(source, summary, script, unrelated))
    assert attempts == {
        source.candidate_id: summary,
        script.candidate_id: summary,
    }


def test_multi_placeholder_script_lead_is_not_equivalent_to_one_id_source():
    source = _source("a-1", "source-a", suffix="?view=recent")
    ambiguous = BolaApiCandidate(
        "script-ambiguous", "GET",
        f"{BASE}/{{object}}?view={{object}}", "javascript", "discover",
        "script-worker", "inventory", "bundle",
    )
    assert not get_lead_matches_source(ambiguous, source)
    summary = _verified(source, "a-1", "b-1")
    assert candidate_attempts(_state(source, summary, ambiguous)) == {
        source.candidate_id: summary,
    }
