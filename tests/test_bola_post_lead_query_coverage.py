"""A verified POST source completes only its exact JavaScript route lead."""

from dataclasses import replace

from base_harness.bola_coverage import (
    candidate_attempts,
    observed_post_candidate_id,
    post_lead_matches_source,
)
from base_harness.types import (
    BolaApiCandidate,
    BolaPostVerification,
    ExplorationState,
    IntentExecutionSummary,
    StopReason,
    Verdict,
)


def _source(url: str) -> BolaApiCandidate:
    request_hash = "a" * 64
    return BolaApiCandidate(
        observed_post_candidate_id(url, "source-tx", request_hash, "json", '"/id"', "b-1"),
        "POST", url, "observed_post", "normal", "source-worker", "post", "source-tx",
        "json", '"/id"', "b-1", request_hash,
    )


def _lead(url: str) -> BolaApiCandidate:
    return BolaApiCandidate(
        "lead-" + url, "POST", url, "javascript", "inventory", "js-worker", "js", "js-tx",
    )


def _verified_summary(source: BolaApiCandidate) -> IntentExecutionSummary:
    tx_ids = ("owner-before", "requester-before", "cross", "owner-after",
              "restore", "owner-final", "requester-final")
    verification = BolaPostVerification(
        "verify", source.candidate_id, source.source_transaction_id, "cross", tx_ids,
        Verdict.REVIEW, source.source_worker_run_id, source.source_request_sha256,
        source.url, True,
    )
    return IntentExecutionSummary(
        "case", "case-worker", 1, "verify POST", "", StopReason.COMPLETED,
        "REVIEW", 7, 7, transaction_ids=tx_ids,
        bola_post_verifications=(verification,),
    )


def test_same_path_different_query_action_is_not_completed():
    source = _source("https://bank.test/api/accounts/b-1?action=alias")
    alias = _lead("https://bank.test/api/accounts/{object}?action=alias")
    delete = _lead("https://bank.test/api/accounts/{object}?action=delete")
    state = ExplorationState(
        "run", summaries=(_verified_summary(source),),
        bola_candidates=(alias, delete, source),
    )
    attempts = candidate_attempts(state)
    assert source.candidate_id in attempts
    assert alias.candidate_id in attempts
    assert delete.candidate_id not in attempts


def test_post_query_order_and_encoding_are_preserved_in_route_match():
    source = _source("https://bank.test/api/accounts/b-1?action=alias&mode=a%20b")
    exact = _lead("https://bank.test/api/accounts/{object}?action=alias&mode=a%20b")
    reordered = _lead("https://bank.test/api/accounts/{object}?mode=a%20b&action=alias")
    reencoded = _lead("https://bank.test/api/accounts/{object}?action=alias&mode=a+b")
    no_query = _lead("https://bank.test/api/accounts/{object}")
    assert post_lead_matches_source(exact, source)
    assert not post_lead_matches_source(reordered, source)
    assert not post_lead_matches_source(reencoded, source)
    assert not post_lead_matches_source(no_query, source)


def test_only_explicit_query_object_placeholder_can_vary():
    source = _source("https://bank.test/api/accounts?action=alias&id=b-1")
    template = _lead("https://bank.test/api/accounts?action=alias&id={object}")
    assert post_lead_matches_source(template, source)
    assert not post_lead_matches_source(
        replace(template, url="https://bank.test/api/accounts?action=delete&id={object}"),
        source,
    )
    assert not post_lead_matches_source(
        template,
        replace(source, url="https://bank.test/api/accounts?action=alias&id=b-1&admin=1"),
    )
