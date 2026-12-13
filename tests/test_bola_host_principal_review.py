"""BUG-30: a read REVIEW of two host-verified principals says what a retry can and cannot change.

Contract owner: tools/builtin/bola/case.py (`bola_verify_case`: the relation rewrite of an
`AUTHORIZATION_UNKNOWN` public verdict, `_retry_hints`, `TERMINAL_ATTESTATION_REASONS`), over
the trust boundary of tools/auth.py (`credential_relation` and `principal_id` stay
operator-roster only; `host_verified_principal` is the host-published login identity).

Live run 8edbb858 R17-R27: two `browser_login` + `auth_context_handoff`-published accounts with
distinct principals got REVIEW "서로 다른 등록 자격 증명이 실제로 서로 다른 사용자인지 확인할
수 없음", and the planner re-collected the same GET case for nine rounds. The verdict and the
reason code are a contract and stay; what changes is that the finding no longer claims the users
are unknown, and a reason the target's own answer decided is named as not retryable.

The evidence is produced by the real `http_request` and `auth_context_handoff` tools (the
`Case` kit of test_bola_read_attestation), so principals and snapshots are the host's own.
"""

from __future__ import annotations

import json

import pytest
from test_bola_read_attestation import ATTESTATION, Bank, Case, not_attested, outcome

from base_harness.tools.builtin.bola.case import (
    HOST_DISTINCT_HINT,
    HOST_DISTINCT_RATIONALE,
    TERMINAL_RETRY_HINT,
)
from base_harness.types import Verdict

LEGACY_RATIONALE = "서로 다른 등록 자격 증명이 실제로 서로 다른 사용자인지 확인할 수 없음"
TERMINAL_LEAD = TERMINAL_RETRY_HINT.split("{reason}", 1)[0]


def terminal_hints(finding) -> list[str]:
    return [hint for hint in finding.next_checks if hint.startswith(TERMINAL_LEAD)]


def own_object_answer(case: Case) -> None:
    """The requester's cross GET answered 200 with the requester's own object, not the
    owner's: the target neither disclosed nor denied the owner's object."""
    case.record("cross")["response"]["body"].update(
        text=json.dumps({"id": "acct-b", "balance": 600, "owner": "b"})
    )


def test_trust_boundary_is_unchanged_host_identity_is_no_operator_roster():
    """Both contexts are host-published and distinct, yet the operator-roster predicates stay
    unverified: no ownership claim or trusted principal is derived from a login identity."""
    case = Case(Bank(200), attestation=True)
    assert case.published == {"a": True, "b": True}
    assert case.auth.credential_relation("ctx-a", "ctx-b") == "unverified"
    assert not case.auth.distinct("ctx-a", "ctx-b")
    assert case.auth.principal_id("ctx-a") == case.auth.principal_id("ctx-b") == ""
    assert case.auth.trusted_principal_for("ctx-a", "run", "a", "https://bank.example") == ""
    host = {case.auth.host_verified_principal(c) for c in ("ctx-a", "ctx-b")}
    assert len(host) == 2 and "" not in host


def test_terminal_review_of_distinct_host_principals_names_no_retry_and_stays_review():
    case = Case(Bank(200), attestation=True)
    own_object_answer(case)
    finding = case.finding()
    # The public verdict and code are the contract: unchanged.
    assert outcome(finding) == ("REVIEW", "AUTHENTICATION_UNVERIFIED")
    assert not_attested(finding) == "SUSPECTED_UNCONFIRMED"
    # It no longer says the two users are unknown: only the operator roster is missing.
    assert finding.rationale == HOST_DISTINCT_RATIONALE
    assert LEGACY_RATIONALE not in json.dumps(finding.rationale, ensure_ascii=False)
    assert finding.missing_evidence[0] == (
        "운영자 계정 명부와 대조한 두 인증 문맥의 사용자 식별 근거"
    )
    assert HOST_DISTINCT_HINT in finding.next_checks
    assert terminal_hints(finding) == [TERMINAL_RETRY_HINT.format(reason="SUSPECTED_UNCONFIRMED")]
    # The hint is true: the same case verified again decides the same REVIEW.
    again = case.finding()
    assert outcome(again) == outcome(finding) and again.next_checks == finding.next_checks


def test_public_resource_is_terminal():
    finding = Case(Bank(200, anonymous=200), attestation=True).finding()
    assert not_attested(finding) == "PUBLIC_OR_SHARED_RESOURCE"
    assert terminal_hints(finding) == [
        TERMINAL_RETRY_HINT.format(reason="PUBLIC_OR_SHARED_RESOURCE")
    ]


def test_a_requester_401_is_not_terminal_and_does_not_discourage_a_new_login():
    """Review P1 on 989e962: a 401 cross answer may be an expired requester token, which a new
    login does fix, so neither 'do not retry' nor 'do not log in again' is said."""
    finding = Case(Bank(401), attestation=True).finding()
    assert not_attested(finding) == "SUSPECTED_UNCONFIRMED"
    assert terminal_hints(finding) == []
    assert HOST_DISTINCT_HINT not in finding.next_checks


@pytest.mark.parametrize("status", [202, 429, 500, 503])
def test_a_pending_or_transient_cross_answer_is_never_terminal(status):
    """Review P1 on 989e962: a mocked 202 pending answer got 'do not retry'. A pending,
    throttled or failed answer can change on fresh requests, whatever reason it yields."""
    case = Case(Bank(200), attestation=True)
    case.record("cross")["response"]["status"] = status
    case.record("cross")["response"]["body"].update(text=json.dumps({"state": "pending"}))
    finding = case.finding()
    assert finding.verdict is Verdict.REVIEW
    assert finding.collection[ATTESTATION]["status"] == "not_attested"
    assert terminal_hints(finding) == []


def test_a_transient_baseline_answer_suppresses_every_retry_hint():
    case = Case(Bank(200, anonymous=200), attestation=True)
    assert terminal_hints(case.finding())  # final answers: terminal (public resource)
    case.record("own")["response"]["status"] = 202
    finding = case.finding()
    assert terminal_hints(finding) == []
    assert HOST_DISTINCT_HINT not in finding.next_checks


def test_a_missing_anonymous_control_stays_actionable():
    """Paired: the worker can still send the control, so only that remedy is named."""
    case = Case(Bank(200), attestation=True, control=False)
    finding = case.finding()
    assert not_attested(finding) == "ANONYMOUS_CONTROL_MISSING"
    assert terminal_hints(finding) == []
    assert any("auth_context_id 없이" in hint for hint in finding.next_checks)
    assert HOST_DISTINCT_HINT in finding.next_checks
    case.get("https://bank.example/api/accounts/acct-a", "late-anon")
    decided = case.finding()
    assert outcome(decided) == ("FAIL", "BOLA_CASE_READ_CONFIRMED")
    assert decided.next_checks == ()


def test_an_unpublished_requester_keeps_the_legacy_text_and_publication_remedy():
    """Paired: without two host-verified principals the users really are unknown."""
    finding = Case(Bank(200), attestation=True, login=("a",)).finding()
    assert not_attested(finding) == "PRINCIPAL_UNVERIFIED"
    assert finding.rationale == LEGACY_RATIONALE
    assert finding.missing_evidence[0] == "두 등록 인증 문맥의 신뢰된 사용자 식별 근거"
    assert HOST_DISTINCT_HINT not in finding.next_checks
    assert terminal_hints(finding) == []


def test_legacy_mode_is_untouched():
    finding = Case(Bank(200), attestation=False).finding()
    assert outcome(finding) == ("REVIEW", "AUTHENTICATION_UNVERIFIED")
    assert finding.rationale == LEGACY_RATIONALE
    assert finding.next_checks == ()
    assert ATTESTATION not in (finding.collection or {})


def test_attested_outcomes_carry_no_retry_hint():
    for cross, verdict in ((200, Verdict.FAIL), (403, Verdict.PASS)):
        finding = Case(Bank(cross), attestation=True).finding()
        assert finding.verdict is verdict and finding.next_checks == ()


def test_hints_name_no_principal_or_context():
    case = Case(Bank(200), attestation=True)
    own_object_answer(case)
    text = json.dumps(list(case.finding().next_checks), ensure_ascii=False)
    for context in ("ctx-a", "ctx-b"):
        assert case.auth.host_verified_principal(context) not in text
        assert context not in text


@pytest.mark.parametrize("anonymous", [202, 203])
def test_a_non_200_anonymous_control_is_public_but_not_terminal(anonymous):
    """Review round 2 P1: a pending 202 anonymous control with three cited 200 answers decided
    PUBLIC_OR_SHARED_RESOURCE with 'do not retry'. The reason stands; the advice does not."""
    case = Case(Bank(200, anonymous=anonymous), attestation=True)
    assert case.record("anon")["response"]["status"] == anonymous
    assert [case.record(i)["response"]["status"] for i in ("owner", "own", "cross")] == [
        200, 200, 200,
    ]
    finding = case.finding()
    assert not_attested(finding) == "PUBLIC_OR_SHARED_RESOURCE"
    assert terminal_hints(finding) == []
    # Paired: once the anonymous GET reads the object with a 200, it is terminal.
    case.record("anon")["response"]["status"] = 200
    assert terminal_hints(case.finding()) == [
        TERMINAL_RETRY_HINT.format(reason="PUBLIC_OR_SHARED_RESOURCE")
    ]
