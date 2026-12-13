"""fddd2eb6: two BOLA read cases on GET /api/transfers/limits that ended REVIEW, replayed offline.

Contract owner: tools/builtin/bola/case.py (`bola_verify_case` read citation gate and the
read REVIEW hints). If this breaks, a reader sees one of two live failures return:

- bola_limits_cross_r20 collected A->A, B->B, A->B (both own baselines, then A reads B's
  object). Cited with A as owner the verifier said CONFLICTING_CONTEXT ("the cross request did
  not use a non-owner context") and gave no remedy; cited with the correct roles (B owner, A
  requester) it refused the captures as out of collection order, although they were
  back-to-back with the cross read last. The worker had no approval left to collect again.
- bola_limits_order_r21 collected in the role order, but both accounts' limits answer the same
  constant body, so body_digest cannot show two distinct objects. The attestation stays
  not_attested CONFLICTING_CONTEXT (fail closed, unchanged), and the worker is now told that
  re-collecting cannot change it, instead of the planner dispatching another ordering round.

Expected verdicts come from the attested-read contract (`_attested_read` docstring): a
vulnerable route under host-published principals is FAIL, a 404 with distinct baselines is
PASS, and nothing about collection order or a hint may turn a REVIEW into PASS/FAIL. Evidence
is produced by the real `http_request` and `auth_context_handoff` over a mock transport.
"""

from __future__ import annotations

import httpx
import pytest

from base_harness.config import LoopLimits
from base_harness.loop import AgentLoop
from base_harness.types import ToolCall, ToolContext, Verdict
from tests.test_auth_ensure import ORIGIN, TOKEN
from tests.test_bola_live_failure_regressions import (
    LIST_URL,
    OWN_URL,
    OWNER_URL,
    WORKER,
    Case,
    _quiet,
)
from tests.test_loop import ScriptedModel, Sink, response

LIMITS = ORIGIN + "/api/transfers/limits"
ACCOUNTS = {"alice": "acc-a", "bob": "acc-b"}
SAME_LIMITS = {"perTransaction": 1000000, "daily": 5000000, "dailyRemaining": 5000000, "fee": 0}
SWAP_HINT = "owner_context_id와 requester_context_id를 맞바꾸고"
SAME_BODY_HINT = "두 기준 응답 본문이 같아 body_digest로는"


def _caller(request: httpx.Request) -> str:
    return request.headers.get("Authorization", "").removeprefix(f"Bearer {TOKEN}-")


def _limits(distinct: bool):
    """The live limits route: 401 anonymous, 200 for the caller's own account, 404 otherwise.
    `distinct=False` is the live target (one constant body for every account)."""

    def respond(request: httpx.Request) -> httpx.Response:
        headers = {"Cache-Control": "no-store"}
        if not request.headers.get("Authorization"):
            return httpx.Response(401, json={"code": "UNAUTHORIZED"}, headers=headers)
        account = request.url.params.get("accountId")
        if ACCOUNTS.get(_caller(request)) != account:
            return httpx.Response(404, json={"code": "NOT_FOUND"}, headers=headers)
        body = dict(SAME_LIMITS)
        if distinct:
            body["dailyRemaining"] = 4000000 if account == "acc-a" else 3000000
        return httpx.Response(200, json=body, headers=headers)

    return respond


def _limits_url(account: str) -> str:
    return f"{LIMITS}?accountId={ACCOUNTS[account]}"


def _limits_case(distinct: bool) -> Case:
    case = Case()
    case.kit.target.paths["/api/transfers/limits"] = _limits(distinct)
    case.ensure("alice", "ensure-alice")
    case.ensure("bob", "ensure-bob")
    return case


def _verify_limits(case: Case, ids: list[str], owner: str, requester: str):
    """A body_digest query case, as the live workers sent it."""
    args = {
        "operation": "read", "transaction_ids": ids,
        "owner_context_id": f"ctx-{owner}", "requester_context_id": f"ctx-{requester}",
        "location": "query", "name": "accountId", "evidence_mode": "body_digest",
    }
    tool = case.kit.registry.get("bola_verify_case")
    return tool.handler(args, ToolContext(WORKER, "verify", frozenset(case.ok)))


def _r20_captures(case: Case) -> None:
    """bola_limits_cross_r20 on the vulnerable inquiry route: A own, B own, A reads B's."""
    case.ensure("alice", "ensure-alice")
    case.ensure("bob", "ensure-bob")
    case.get(OWNER_URL, "alice-own", "ctx-alice")
    case.get(OWN_URL, "bob-own", "ctx-bob")
    case.get(OWN_URL, "alice-cross", "ctx-alice")
    case.get(OWN_URL, "anon")


# ------------------------------------------------------------------ r20: role order accepted


def test_r20_first_call_names_the_role_swap_remedy_without_deciding():
    case = Case()
    _r20_captures(case)
    output = case.verify(["alice-own", "bob-own", "alice-cross"])
    assert not output.is_error, output.content
    (finding,) = output.findings
    assert (finding.verdict, finding.reason_code) == (Verdict.REVIEW, "CONFLICTING_CONTEXT")
    assert finding.collection["read_attestation"]["status"] == "not_attested"
    assert any(SWAP_HINT in hint for hint in finding.next_checks)
    _quiet(output.content)


def test_r20_requester_first_baselines_cited_in_role_order_are_attested():
    """Before the fix this call failed [not_consecutive] and the case stayed REVIEW."""
    case = Case()
    _r20_captures(case)
    assert case.kit.traffic.ids(WORKER) == ["alice-own", "bob-own", "alice-cross", "anon"]
    output = case.verify(
        ["bob-own", "alice-own", "alice-cross"],
        owner_context_id="ctx-bob", requester_context_id="ctx-alice",
    )
    assert not output.is_error, output.content
    (finding,) = output.findings
    assert (finding.verdict, finding.reason_code) == (Verdict.FAIL, "BOLA_CASE_READ_CONFIRMED")
    assert [ref.call_id for ref in finding.evidence] == ["bob-own", "alice-own", "alice-cross"]
    assert finding.collection["read_attestation"]["status"] == "attested"
    assert finding.collection["read_attestation"]["anonymous_control_transaction_id"] == "anon"
    assert finding.next_checks == ()


def test_r20_role_order_case_is_recorded_as_a_verified_read_by_the_real_agent_loop():
    """The record settlement reads (`verified_bola_read_executions`) accepts it too."""
    case = Case()
    handoff = {"action": "ensure", "origin": ORIGIN}
    calls = [
        ToolCall("ensure-alice", "auth_context_handoff", {**handoff, "account_id": "alice"}),
        ToolCall("ensure-bob", "auth_context_handoff", {**handoff, "account_id": "bob"}),
        ToolCall("alice-own", "http_request", {"url": OWNER_URL, "auth_context_id": "ctx-alice"}),
        ToolCall("bob-own", "http_request", {"url": OWN_URL, "auth_context_id": "ctx-bob"}),
        ToolCall("alice-cross", "http_request", {"url": OWN_URL, "auth_context_id": "ctx-alice"}),
        ToolCall("anon", "http_request", {"url": OWN_URL}),
        ToolCall("verify", "bola_verify_case", {
            "operation": "read", "transaction_ids": ["bob-own", "alice-own", "alice-cross"],
            "owner_context_id": "ctx-bob", "requester_context_id": "ctx-alice",
            "object_pointer": "/id", "location": "path", "path_index": 2,
        }),
    ]
    case.kit.bind(WORKER)
    model = ScriptedModel([*(response(call) for call in calls), response(text="done")])
    result = AgentLoop(
        model, case.kit.registry, case.kit.executor, Sink(), LoopLimits(),
        trusted_bola_read_verifier=case.kit.registry.get("bola_verify_case"),
    ).run("task", run_id=WORKER)
    (finding,) = result.findings
    assert (finding.verdict, finding.reason_code) == (Verdict.FAIL, "BOLA_CASE_READ_CONFIRMED")
    (proof,) = result.verified_bola_read_executions
    assert proof.evidence_call_ids == ("bob-own", "alice-own", "alice-cross")


# ------------------------------------------------------------------ r20: still refused


def test_requester_first_baselines_with_the_cross_read_not_last_stay_refused():
    case = Case()
    case.ensure("alice", "ensure-alice")
    case.ensure("bob", "ensure-bob")
    case.get(OWN_URL, "own", "ctx-bob")
    case.get(OWNER_URL, "cross", "ctx-bob")
    case.get(OWNER_URL, "owner", "ctx-alice")
    case.get(OWNER_URL, "anon")
    output = case.verify(["owner", "own", "cross"])
    assert output.is_error and not output.findings
    assert "[not_consecutive]" in output.content
    _quiet(output.content)


def test_requester_first_baselines_with_an_object_request_between_stay_refused():
    case = Case()
    case.ensure("alice", "ensure-alice")
    case.ensure("bob", "ensure-bob")
    case.get(OWN_URL, "own", "ctx-bob")
    case.get(LIST_URL, "list", "ctx-bob")
    case.get(OWNER_URL, "owner", "ctx-alice")
    case.get(OWNER_URL, "cross", "ctx-bob")
    output = case.verify(["owner", "own", "cross"])
    assert output.is_error and not output.findings
    assert "[not_consecutive]" in output.content


def test_requester_first_order_needs_the_recorded_contexts_to_fit_the_cited_roles():
    """The swap is read from host-recorded contexts: when the cross read was sent by the
    cited owner, the out-of-order citation is refused as before."""
    case = Case()
    _r20_captures(case)
    output = case.verify(["bob-own", "alice-own", "alice-cross"])  # owner=alice, requester=bob
    assert output.is_error and not output.findings
    assert "[not_consecutive]" in output.content
    assert 'collection order, which is ["alice-own", "bob-own", "alice-cross"]' in output.content
    _quiet(output.content)


# ------------------------------------------------------------------ r21: one constant body


def test_r21_identical_limits_bodies_stay_review_and_say_recollection_cannot_help():
    case = _limits_case(distinct=False)
    case.get(_limits_url("bob"), "owner", "ctx-bob")
    case.get(_limits_url("alice"), "own", "ctx-alice")
    case.get(_limits_url("bob"), "cross", "ctx-alice")
    case.get(_limits_url("bob"), "anon")
    output = _verify_limits(case, ["owner", "own", "cross"], "bob", "alice")
    assert not output.is_error, output.content
    (finding,) = output.findings
    assert finding.verdict is Verdict.REVIEW
    assert finding.collection["read_attestation"] == {
        "status": "not_attested", "reason": "CONFLICTING_CONTEXT",
    }
    assert "chain_evaluation" not in finding.collection
    assert any(SAME_BODY_HINT in hint for hint in finding.next_checks)
    assert not any(SWAP_HINT in hint for hint in finding.next_checks)


def test_r21_distinct_limits_bodies_attest_the_denial_without_a_hint():
    """Paired acceptance: the same captures with two distinct baselines decide PASS."""
    case = _limits_case(distinct=True)
    case.get(_limits_url("bob"), "owner", "ctx-bob")
    case.get(_limits_url("alice"), "own", "ctx-alice")
    case.get(_limits_url("bob"), "cross", "ctx-alice")
    case.get(_limits_url("bob"), "anon")
    output = _verify_limits(case, ["owner", "own", "cross"], "bob", "alice")
    assert not output.is_error, output.content
    (finding,) = output.findings
    assert (finding.verdict, finding.reason_code) == (Verdict.PASS, "BOLA_CASE_DENIED_IN_SCOPE")
    assert finding.collection["read_attestation"]["status"] == "attested"
    assert finding.next_checks == ()


def test_r20_limits_order_with_identical_bodies_is_accepted_by_the_gate_and_stays_review():
    """The r20 collection order on the live limits route now reaches the verifier, which keeps
    the fail-closed REVIEW for one constant body instead of an ordering error."""
    case = _limits_case(distinct=False)
    case.get(_limits_url("alice"), "alice-own", "ctx-alice")
    case.get(_limits_url("bob"), "bob-own", "ctx-bob")
    case.get(_limits_url("bob"), "alice-cross", "ctx-alice")
    case.get(_limits_url("bob"), "anon")
    output = _verify_limits(case, ["bob-own", "alice-own", "alice-cross"], "bob", "alice")
    assert not output.is_error, output.content
    (finding,) = output.findings
    assert finding.verdict is Verdict.REVIEW
    assert finding.collection["read_attestation"]["reason"] == "CONFLICTING_CONTEXT"
    assert any(SAME_BODY_HINT in hint for hint in finding.next_checks)


# ------------------------------------------------------------------ partial inventory honored
#
# Review P1 on e906ef6: with host inventory access (unknown, owner, owner) the derived-ownership
# fallback attested BOLA_CASE_READ_CONFIRMED for a requester the inventory states OWNS the
# target, and settlement accepted it. A partial inventory is still the operator's word: what it
# states is honored before ownership is derived, under either baseline collection order.


def _owner_first_captures(case: Case) -> None:
    """The r20 objects in role order: B own, A own, A reads B's."""
    case.ensure("alice", "ensure-alice")
    case.ensure("bob", "ensure-bob")
    case.get(OWN_URL, "bob-own", "ctx-bob")
    case.get(OWNER_URL, "alice-own", "ctx-alice")
    case.get(OWN_URL, "alice-cross", "ctx-alice")
    case.get(OWN_URL, "anon")


ORDERINGS = {"requester_first": _r20_captures, "owner_first": _owner_first_captures}


def _verify_role_order(case: Case):
    return case.verify(
        ["bob-own", "alice-own", "alice-cross"],
        owner_context_id="ctx-bob", requester_context_id="ctx-alice",
    )


def _access(case: Case) -> tuple[str, str, str]:
    auth = case.kit.auth
    return (
        auth.object_access("ctx-bob", "inq-b"),
        auth.object_access("ctx-alice", "inq-a"),
        auth.object_access("ctx-alice", "inq-b"),
    )


@pytest.mark.parametrize("ordering", sorted(ORDERINGS))
def test_a_requester_the_inventory_names_as_owner_is_never_attested_unauthorized(ordering):
    case = Case()
    ORDERINGS[ordering](case)
    case.kit.auth.declare_owned_objects("ctx-alice", {"inq-a", "inq-b"})
    assert _access(case) == ("unknown", "owner", "owner")
    output = _verify_role_order(case)
    assert not output.is_error, output.content
    (finding,) = output.findings
    assert finding.verdict is Verdict.REVIEW
    assert finding.reason_code != "BOLA_CASE_READ_CONFIRMED"
    assert finding.collection["read_attestation"] == {
        "status": "not_attested", "reason": "AUTHORIZED_ACCESS",
    }
    _quiet(output.content)


@pytest.mark.parametrize("ordering", sorted(ORDERINGS))
def test_a_requester_the_inventory_names_as_delegate_is_never_attested_unauthorized(ordering):
    case = Case()
    ORDERINGS[ordering](case)
    case.kit.auth.declare_owned_objects("ctx-alice", {"inq-a"})
    case.kit.auth._get("ctx-alice").delegated_object_ids = frozenset({"inq-b"})
    assert _access(case) == ("unknown", "owner", "delegated")
    (finding,) = _verify_role_order(case).findings
    assert finding.verdict is Verdict.REVIEW
    assert finding.collection["read_attestation"] == {
        "status": "not_attested", "reason": "AUTHORIZED_ACCESS",
    }


@pytest.mark.parametrize("ordering", sorted(ORDERINGS))
def test_an_owner_the_inventory_names_as_holding_the_requester_object_is_not_derived(ordering):
    """The derivation asserts two disjoint owners; a stated owner of both objects refutes it."""
    case = Case()
    ORDERINGS[ordering](case)
    case.kit.auth.declare_owned_objects("ctx-bob", {"inq-a"})
    assert case.kit.auth.object_access("ctx-bob", "inq-b") == "unknown"
    (finding,) = _verify_role_order(case).findings
    assert finding.verdict is Verdict.REVIEW
    assert finding.collection["read_attestation"] == {
        "status": "not_attested", "reason": "CONFLICTING_CONTEXT",
    }


@pytest.mark.parametrize("ordering", sorted(ORDERINGS))
def test_a_partial_inventory_that_states_nothing_against_the_case_still_derives_fail(ordering):
    """Paired acceptance: the requester owns only its own object, so the gap is derived and the
    vulnerable route is still attested FAIL (the fix does not refuse every partial inventory)."""
    case = Case()
    ORDERINGS[ordering](case)
    case.kit.auth.declare_owned_objects("ctx-alice", {"inq-a"})
    assert _access(case) == ("unknown", "owner", "unknown")
    (finding,) = _verify_role_order(case).findings
    assert (finding.verdict, finding.reason_code) == (Verdict.FAIL, "BOLA_CASE_READ_CONFIRMED")
    assert finding.collection["read_attestation"]["ownership_basis"] == (
        "disjoint_authenticated_baselines"
    )


def test_settlement_records_no_verified_read_for_a_requester_the_inventory_names_as_owner():
    """The P1 path end to end: the real AgentLoop offers settlement no verified read."""
    case = Case()
    case.kit.auth.declare_owned_objects("ctx-alice", {"inq-a", "inq-b"})
    handoff = {"action": "ensure", "origin": ORIGIN}
    calls = [
        ToolCall("ensure-alice", "auth_context_handoff", {**handoff, "account_id": "alice"}),
        ToolCall("ensure-bob", "auth_context_handoff", {**handoff, "account_id": "bob"}),
        ToolCall("alice-own", "http_request", {"url": OWNER_URL, "auth_context_id": "ctx-alice"}),
        ToolCall("bob-own", "http_request", {"url": OWN_URL, "auth_context_id": "ctx-bob"}),
        ToolCall("alice-cross", "http_request", {"url": OWN_URL, "auth_context_id": "ctx-alice"}),
        ToolCall("anon", "http_request", {"url": OWN_URL}),
        ToolCall("verify", "bola_verify_case", {
            "operation": "read", "transaction_ids": ["bob-own", "alice-own", "alice-cross"],
            "owner_context_id": "ctx-bob", "requester_context_id": "ctx-alice",
            "object_pointer": "/id", "location": "path", "path_index": 2,
        }),
    ]
    case.kit.bind(WORKER)
    model = ScriptedModel([*(response(call) for call in calls), response(text="done")])
    result = AgentLoop(
        model, case.kit.registry, case.kit.executor, Sink(), LoopLimits(),
        trusted_bola_read_verifier=case.kit.registry.get("bola_verify_case"),
    ).run("task", run_id=WORKER)
    (finding,) = result.findings
    assert finding.verdict is Verdict.REVIEW
    assert finding.collection["read_attestation"]["status"] == "not_attested"
    assert result.verified_bola_read_executions == ()
