"""Iter42 slice 2: auth_context_handoff action="ensure", login self-publication (A2) and the
exactly-one default (A3). Expected values come from RFC sections 2.2-2.3
(docs/engineering/iter42-architecture-rfc.md), not from the implementation.

All HTTP stays inside httpx.MockTransport; the auth and transaction stores are real. Tools are
built by the real default_tools wiring and run through the real executor and policy guard, so
the parity pairs compare ensure with the worker's own http_request under one guard.
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import replace
from datetime import datetime, timedelta
from typing import Any
from uuid import NAMESPACE_DNS, uuid5

import httpx
import pytest

from base_harness.call_scope import current_scope
from base_harness.config import Approval, LoopLimits, PolicyConfig, ToolLimits
from base_harness.loop import AgentLoop
from base_harness.planner import RestrictedCatalog, RestrictedExecutor
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools import auth as auth_module
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.common import auth_handoff, browser_login
from base_harness.tools.builtin.common.auth_handoff import (
    AWAITING_PUBLICATION_MESSAGE,
    CALL_TIME_EXHAUSTED,
    CONTEXT_ID_AS_ACCOUNT_MESSAGE,
    ENSURE_ACCOUNT_REQUIRED_MESSAGE,
    ENSURE_DESCRIPTION,
    ENSURE_UNAVAILABLE_MESSAGE,
    HTTP_REQUEST_SCOPE_BLOCK,
    HTTP_REQUEST_UNAVAILABLE_BLOCK,
    NO_CONTEXT_MESSAGE,
)
from base_harness.tools.builtin.common.browser_login import (
    LOGIN_PUBLISH_DESCRIPTION,
    LOGIN_PUBLISH_NO_TIME,
)
from base_harness.tools.builtin.common.request_budget import NetworkRequestBudget
from base_harness.tools.transactions import TransactionStore
from base_harness.types import EventType, ToolCall, ToolContext, ToolSpec, ToolStatus
from tests.test_loop import ScriptedModel, Sink, response

RUN = "run-iter42"
ORIGIN = "https://bank.test"
ME = ORIGIN + "/api/users/me"
TOKEN = "TOKEN-MARKER-7f3a"
BODY_MARKER = "BODY-MARKER-91c2"
COOKIE_MARKER = "COOKIE-MARKER-55e0"
LOGIN_WORKER = "login-worker"


def principal(account: str) -> str:
    return str(uuid5(NAMESPACE_DNS, "iter42-" + account))


class Target:
    """Mock target: counts requests; answers /api/users/me per account (from the bearer)."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.answers: dict[str, Any] = {}
        self.paths: dict[str, Any] = {}  # path -> responder, for non-identity requests
        self.delay_s = 0.0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.delay_s:
            time.sleep(self.delay_s)
        if request.url.path in self.paths:
            return self.paths[request.url.path](request)
        account = request.headers.get("Authorization", "").removeprefix(f"Bearer {TOKEN}-")
        answer = self.answers.get(account)
        if answer is not None:
            return answer(request)
        return httpx.Response(
            200, json={"id": principal(account), "note": BODY_MARKER},
            headers={"Set-Cookie": f"sid={COOKIE_MARKER}; Path=/"},
        )

    def identity_count(self) -> int:
        return sum(request.url.path == "/api/users/me" for request in self.requests)


class FakeReadGate:
    """Duck-typed BolaReadGate: an armed worker holds a claim whose grant covers nothing."""

    def __init__(self, armed: str) -> None:
        self.armed = armed

    def claim_for(self, worker_run_id: str) -> object | None:
        return object() if worker_run_id == self.armed else None

    def preflight(self, worker_run_id: str, *_args: Any) -> bool:
        return worker_run_id != self.armed

    def check_tool(self, worker_run_id: str, *_args: Any, **_kwargs: Any) -> bool:
        return worker_run_id != self.armed

    def bind_prepared(self, *_args: Any) -> None:
        return None

    def dispatched(self, *_args: Any) -> None:
        return None

    def cancel(self, *_args: Any) -> None:
        return None

    def proxy_attested(self, *_args: Any) -> bool:
        return False

    def was_dispatched(self, *_args: Any) -> bool:
        return True


class Kit:
    """One run: real stores, real default_tools wiring, real executor and guard."""

    def __init__(
        self, *, policy: PolicyConfig | None = None, require_permissions: bool = False,
        url_check: Any = None, bola_gate: Any = None, budget: NetworkRequestBudget | None = None,
        limits: ToolLimits | None = None, wired: bool = True, login_policy: bool = False,
    ) -> None:
        self.target = Target()
        self.auth, self.traffic = AuthContextStore(), TransactionStore()
        self.policy = policy or PolicyConfig(
            allowed_hosts=("bank.test",),
            approvals=(Approval("APR-login", "browser_login", "POST", ORIGIN + "/login", 9),),
        )
        self.guard = DefaultPolicyGuard(self.policy, require_http_permissions=require_permissions)
        self.limits = limits or ToolLimits()
        guard = self.guard

        def authorize_for(spec: Any) -> Any:
            return lambda method, url, worker: guard.check(
                spec, {"method": method, "url": url}, worker_run_id=worker,
            )

        self.registry = ToolRegistry()
        self.registry.register_all(default_tools(
            self.traffic, self.limits, auth_store=self.auth,
            transport=httpx.MockTransport(self.target), xss_network_budget=budget,
            bola_read_gate=bola_gate,
            browser_login_policy=self.policy if login_policy else None,
            param_discover_authorize_for=authorize_for if wired else None,
            param_discover_url_check=url_check,
        ))
        self.executor = DefaultToolExecutor(
            self.registry, self.guard, self.limits, bola_read_gate=bola_gate,
            http_request_url_check=url_check,
        )
        self._bound: set[str] = set()
        self._calls = 0

    def bind(self, worker: str) -> None:
        if worker not in self._bound:
            self.traffic.bind_worker(worker, RUN)
            self._bound.add(worker)

    def call(
        self, worker: str, name: str, arguments: dict[str, Any], call_id: str = "",
        executor: Any = None,
    ):
        self.bind(worker)
        self._calls += 1
        call_id = call_id or f"{name}-{self._calls}"
        return (executor or self.executor).execute(
            ToolCall(call_id, name, arguments), ToolContext(worker, call_id),
        )

    def restricted(self, *names: str) -> RestrictedExecutor:
        """A planned task's executor: the run executor narrowed to these tool names."""
        return RestrictedExecutor(self.executor, RestrictedCatalog(self.registry, names))

    def worker(self, *names: str, extra: tuple[ToolSpec, ...] = ()) -> DefaultToolExecutor:
        """A worker's own catalog (as app.py builds one): these registry tools plus extra
        specs, such as a narrowed http_request or private host verifiers."""
        catalog = ToolRegistry()
        catalog.register_all([*(self.registry.get(name) for name in names), *extra])
        return self.executor.with_catalog(catalog)

    def loop(self, worker: str, *calls: ToolCall) -> Sink:
        """Run these calls as `worker` through the real AgentLoop over this kit's executor;
        the sink holds the audit events the loop wrote."""
        self.bind(worker)
        sink = Sink()
        model = ScriptedModel([response(*calls), response(text="done")])
        AgentLoop(model, self.registry, self.executor, sink, LoopLimits()).run(
            "task", run_id=worker,
        )
        return sink

    def login(self, account: str, worker: str = LOGIN_WORKER) -> str:
        """A finished browser login of this worker (unpublished), as browser_login leaves it."""
        self.bind(worker)
        context_id = f"ctx-{account}"
        self.auth.begin_account_login(RUN, ORIGIN, account)
        self.auth.register(
            context_id, origin=ORIGIN, headers={"Authorization": f"Bearer {TOKEN}-{account}"},
        )
        self.auth.finish_account_login(RUN, ORIGIN, account, context_id, worker_run_id=worker)
        return context_id

    def ensure(self, worker: str, account: str | None, call_id: str = ""):
        arguments: dict[str, Any] = {"action": "ensure", "origin": ORIGIN}
        if account is not None:
            arguments["account_id"] = account
        return self.call(worker, "auth_context_handoff", arguments, call_id)

    def state(self, account: str) -> str:
        return self.auth.account_context_state(RUN, ORIGIN, account)


@pytest.fixture
def clock(monkeypatch):
    now = [auth_module.time.monotonic()]
    monkeypatch.setattr(auth_module.time, "monotonic", lambda: now[0])

    def advance(seconds: float) -> None:
        now[0] += seconds

    return advance


def _ok(result) -> dict[str, Any]:
    assert result.status is ToolStatus.OK, result.content
    return json.loads(result.content)


def _no_secret(text: str, *accounts: str) -> None:
    for value in (TOKEN, BODY_MARKER, COOKIE_MARKER, *map(principal, accounts)):
        assert value not in text


def _json(text: str, status: int = 200):
    return lambda request: httpx.Response(
        status, content=text.encode(), headers={"Content-Type": "application/json"},
    )


def _duplicate_id(first: str, second: str, marker: str) -> str:
    """A JSON object with the id key twice (json.dumps cannot write one)."""
    return '{"id": ' + json.dumps(first) + ', "id": ' + json.dumps(second) + (
        ', "m": ' + json.dumps(marker) + "}"
    )


# --------------------------------------------------------------------------- state table


def test_own_unpublished_login_is_published_with_one_identity_get_then_fresh():
    kit = Kit()
    context_id = kit.login("alice")
    first = _ok(kit.ensure(LOGIN_WORKER, "alice", "ens-1"))
    assert first == {
        "auth_context_id": context_id, "account_id": "alice", "state": "published",
        "identity_transaction_id": "ens-1",
    }
    assert kit.target.identity_count() == 1
    assert kit.state("alice") == "lease_fresh"
    record = kit.traffic.get(LOGIN_WORKER, "ens-1")
    assert record["request"]["url"] == ME and record["request"]["auth_context_id"] == context_id
    # A later worker: fresh lease, nothing sent.
    second = _ok(kit.ensure("other-worker", "alice"))
    assert second == {"auth_context_id": context_id, "account_id": "alice", "state": "fresh"}
    assert kit.target.identity_count() == 1


def test_expired_lease_is_revalidated_with_one_identity_get(clock):
    kit = Kit()
    context_id = kit.login("alice")
    _ok(kit.ensure(LOGIN_WORKER, "alice"))
    clock(301)
    assert kit.state("alice") == "needs_revalidate"
    revalidated = _ok(kit.ensure("later-worker", "alice", "ens-2"))
    assert revalidated["state"] == "revalidated"
    assert revalidated["auth_context_id"] == context_id
    assert revalidated["identity_transaction_id"] == "ens-2"
    assert kit.target.identity_count() == 2
    assert kit.state("alice") == "lease_fresh"
    assert kit.traffic.get("later-worker", "ens-2") is not None


def test_pending_revalidation_is_finished_by_ensure(clock):
    kit = Kit()
    kit.login("alice")
    _ok(kit.ensure(LOGIN_WORKER, "alice"))
    clock(301)
    assert kit.call("w2", "auth_context_handoff",
                    {"action": "revalidate", "origin": ORIGIN, "account_id": "alice"}).ok
    assert kit.state("alice") == "revalidation_pending"
    assert _ok(kit.ensure("w2", "alice"))["state"] == "revalidated"
    assert kit.state("alice") == "lease_fresh"


@pytest.mark.parametrize("setup, expected, state", [
    ("other_worker", AWAITING_PUBLICATION_MESSAGE, "unpublished"),
    ("in_progress", AWAITING_PUBLICATION_MESSAGE, "login_in_progress"),
    ("missing", NO_CONTEXT_MESSAGE + ": no login or published context exists", "missing"),
    ("invalidated", NO_CONTEXT_MESSAGE + ": the account context was invalidated", "invalidated"),
    ("unpublished_expired", NO_CONTEXT_MESSAGE + ": the account's login was never published",
     "unpublished_expired"),
])
def test_states_ensure_refuses_send_nothing(clock, setup, expected, state):
    kit = Kit()
    if setup == "other_worker":
        kit.login("alice", worker="someone-else")
    elif setup == "in_progress":
        kit.auth.begin_account_login(RUN, ORIGIN, "alice")
    elif setup == "invalidated":
        kit.auth.invalidate(kit.login("alice"))
    elif setup == "unpublished_expired":
        kit.login("alice")
        clock(301)
    result = kit.ensure(LOGIN_WORKER, "alice")
    assert result.status is ToolStatus.ERROR
    assert result.content.startswith(expected)
    assert kit.target.requests == []
    assert kit.state("alice") == state
    # Twin: the same worker's own fresh login is published (the refusals are not blanket).
    twin = Kit()
    twin.login("alice")
    assert _ok(twin.ensure(LOGIN_WORKER, "alice"))["state"] == "published"


def test_context_id_passed_as_account_is_refused_without_naming_the_account():
    kit = Kit()
    context_id = kit.login("alice")
    result = kit.ensure(LOGIN_WORKER, context_id)
    assert result.content == CONTEXT_ID_AS_ACCOUNT_MESSAGE
    assert kit.target.requests == []


# --------------------------------------------------------------------------- equivalence


def _store_fields(kit: Kit, context_id: str) -> dict[str, Any]:
    context = kit.auth._contexts[context_id]
    return {
        "principal": context.observed_principal_id,
        "verified_until": context.verified_until,
        "pending": context.revalidation_pending,
        "attempts": context.identity_attempts,
        "proof": context.identity_proof_id,
        "ready": context.identity_ready,
        "verified_proof": context.verified_identity_proof_id,
        "proofs": set(kit.auth._identity_proofs),
        "principal_accounts": dict(kit.auth._principal_accounts),
    }


def _three_call_publish(kit: Kit, worker: str, context_id: str, account: str) -> None:
    assert kit.call(worker, "http_request", {"url": ME, "auth_context_id": context_id},
                    "identity").ok
    assert kit.call(worker, "auth_context_handoff", {
        "action": "publish", "origin": ORIGIN, "account_id": account,
        "auth_context_id": context_id, "transaction_id": "identity", "identity_field": "id",
    }, "publish").ok


def test_ensure_publication_leaves_the_store_as_the_three_call_sequence(clock):
    sequence, ensured = Kit(), Kit()
    for kit in (sequence, ensured):
        kit.login("alice")
    _three_call_publish(sequence, LOGIN_WORKER, "ctx-alice", "alice")
    _ok(ensured.ensure(LOGIN_WORKER, "alice", "identity"))
    assert _store_fields(sequence, "ctx-alice") == _store_fields(ensured, "ctx-alice")
    assert sequence.target.identity_count() == ensured.target.identity_count() == 1


def test_ensure_revalidation_leaves_the_store_as_the_three_call_sequence(clock):
    sequence, ensured = Kit(), Kit()
    for kit in (sequence, ensured):
        kit.login("alice")
        _three_call_publish(kit, LOGIN_WORKER, "ctx-alice", "alice")
    clock(301)
    assert sequence.call("w2", "auth_context_handoff",
                         {"action": "revalidate", "origin": ORIGIN, "account_id": "alice"}).ok
    _three_call_publish(sequence, "w2", "ctx-alice", "alice")
    _ok(ensured.ensure("w2", "alice", "identity"))
    assert _store_fields(sequence, "ctx-alice") == _store_fields(ensured, "ctx-alice")


# --------------------------------------------------------------------------- deny / allow


@pytest.mark.parametrize("answer, reason", [
    (None, ""),  # the allowed twin: a complete 200 with a canonical UUID id
    (_json(json.dumps({"id": principal("alice")}), 403),
     "identity response does not match context"),
    (_json(_duplicate_id(principal("alice"), principal("alice"), BODY_MARKER)),
     "ambiguous identity response"),
    (_json(json.dumps({"id": "alice-" + BODY_MARKER})), "identity principal mismatch"),
    (_json(json.dumps({"id": principal("alice").upper()})), "identity principal mismatch"),
    (_json("not json " + BODY_MARKER), "identity response is not JSON"),
    (lambda request: httpx.Response(302, headers={"Location": ORIGIN + "/login"}),
     "identity response does not match context"),
])
def test_identity_answers_are_validated_like_publish(answer, reason):
    kit = Kit()
    context_id = kit.login("alice")
    if answer is not None:
        kit.target.answers["alice"] = answer
    result = kit.ensure(LOGIN_WORKER, "alice")
    assert kit.target.identity_count() == 1  # one request, no retry, no redirect followed
    _no_secret(result.content, "alice")
    if not reason:
        assert _ok(result)["state"] == "published"
        return
    assert result.status is ToolStatus.ERROR
    assert result.content == f"{NO_CONTEXT_MESSAGE}: {reason}"
    assert kit.state("alice") == "unpublished"  # no lease granted
    context = kit.auth._contexts[context_id]
    assert context.identity_proof_id == "" and not context.identity_ready  # attempt released
    # The released slot lets a corrected answer publish.
    kit.target.answers.clear()
    assert _ok(kit.ensure(LOGIN_WORKER, "alice"))["state"] == "published"


def test_identity_401_invalidates_the_context():
    kit = Kit()
    kit.login("alice")
    kit.target.answers["alice"] = lambda request: httpx.Response(401)
    result = kit.ensure(LOGIN_WORKER, "alice")
    assert result.content == f"{NO_CONTEXT_MESSAGE}: auth context was invalidated"
    assert kit.state("alice") == "invalidated"
    assert kit.target.identity_count() == 1


def test_truncated_identity_body_is_incomplete():
    small = ToolLimits(max_response_bytes=80)
    kit, twin = Kit(limits=small), Kit(limits=small)
    for each in (kit, twin):
        each.login("alice")
    kit.target.answers["alice"] = _json(json.dumps({"id": principal("alice"), "pad": "x" * 200}))
    twin.target.answers["alice"] = _json(json.dumps({"id": principal("alice")}))
    result = kit.ensure(LOGIN_WORKER, "alice")
    assert result.content == f"{NO_CONTEXT_MESSAGE}: identity response was incomplete"
    assert kit.state("alice") == "unpublished"
    assert _ok(twin.ensure(LOGIN_WORKER, "alice"))["state"] == "published"


def test_stale_identity_response_is_refused(monkeypatch):
    class Later(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(tz) + timedelta(minutes=2)

    kit = Kit()
    kit.login("alice")
    monkeypatch.setattr(auth_handoff, "datetime", Later)
    result = kit.ensure(LOGIN_WORKER, "alice")
    assert result.content == f"{NO_CONTEXT_MESSAGE}: identity response is stale"
    assert kit.state("alice") == "unpublished"
    monkeypatch.undo()
    assert _ok(kit.ensure(LOGIN_WORKER, "alice"))["state"] == "published"


def test_changed_principal_on_revalidation_is_refused(clock):
    kit = Kit()
    kit.login("alice")
    _ok(kit.ensure(LOGIN_WORKER, "alice"))
    clock(301)
    kit.target.answers["alice"] = _json(json.dumps({"id": principal("mallory")}))
    result = kit.ensure("w2", "alice")
    assert result.content == f"{NO_CONTEXT_MESSAGE}: identity principal changed"
    assert kit.state("alice") == "revalidation_pending"
    kit.target.answers.clear()
    assert _ok(kit.ensure("w2", "alice"))["state"] == "revalidated"


def test_principal_bound_to_another_account_is_refused():
    kit = Kit()
    kit.login("alice")
    kit.login("bob")
    _ok(kit.ensure(LOGIN_WORKER, "alice"))
    kit.target.answers["bob"] = _json(json.dumps({"id": principal("alice")}))
    result = kit.ensure(LOGIN_WORKER, "bob")
    assert result.content == f"{NO_CONTEXT_MESSAGE}: principal is bound to another account"
    assert kit.state("bob") == "unpublished"
    _no_secret(result.content, "alice", "bob")


def test_fourth_identity_attempt_sends_nothing():
    kit = Kit()
    kit.login("alice")
    kit.target.answers["alice"] = _json("{}", 403)
    for _ in range(3):
        assert kit.ensure(LOGIN_WORKER, "alice").status is ToolStatus.ERROR
    assert kit.target.identity_count() == 3
    fourth = kit.ensure(LOGIN_WORKER, "alice")
    assert fourth.content.startswith(NO_CONTEXT_MESSAGE + ": the identity check retry limit")
    assert kit.target.identity_count() == 3
    # Twin: two failures leave a third attempt that publishes.
    twin = Kit()
    twin.login("alice")
    twin.target.answers["alice"] = _json("{}", 403)
    for _ in range(2):
        twin.ensure(LOGIN_WORKER, "alice")
    twin.target.answers.clear()
    assert _ok(twin.ensure(LOGIN_WORKER, "alice"))["state"] == "published"


# --------------------------------------------------------------------------- parity pairs


def _parity(make_kit, *, blocked: bool) -> None:
    """The worker's own http_request GET of the identity URL and ensure, on twin kits built
    with the same gate: both are refused with nothing sent, or both send one GET."""
    direct, host = make_kit(), make_kit()
    for kit in (direct, host):
        kit.login("alice")
    own = direct.call(LOGIN_WORKER, "http_request", {"url": ME, "auth_context_id": "ctx-alice"})
    ensured = host.ensure(LOGIN_WORKER, "alice", "ens")
    if blocked:
        assert own.status is not ToolStatus.OK
        assert ensured.status is not ToolStatus.OK
        assert direct.target.requests == host.target.requests == []
        assert host.state("alice") == "unpublished"
        assert host.auth._contexts["ctx-alice"].identity_proof_id == ""
        if own.status is ToolStatus.BLOCKED:
            assert ensured.status is ToolStatus.BLOCKED
            assert host.traffic.get(LOGIN_WORKER, "ens") is None
    else:
        assert own.status is ToolStatus.OK, own.content
        assert _ok(ensured)["state"] == "published"
        assert direct.target.identity_count() == host.target.identity_count() == 1


@pytest.mark.parametrize("blocked", [True, False])
def test_parity_scope(blocked):
    host = "other.test" if blocked else "bank.test"
    _parity(lambda: Kit(policy=PolicyConfig(allowed_hosts=(host,))), blocked=blocked)


@pytest.mark.parametrize("blocked", [True, False])
def test_parity_interactive_grant(blocked):
    def make() -> Kit:
        kit = Kit(require_permissions=True)
        if not blocked:
            kit.guard.grant_http_permission(Approval("APR-me", "http_request", "GET", ME, 1))
        return kit

    _parity(make, blocked=blocked)


def test_ensure_reports_the_identity_grant_it_spent():
    kit = Kit(require_permissions=True)
    kit.guard.grant_http_permission(Approval("APR-me", "http_request", "GET", ME, 2))
    kit.login("alice")
    result = kit.ensure(LOGIN_WORKER, "alice")
    assert result.status is ToolStatus.OK
    assert (result.approval_ref, result.approval_remaining) == ("APR-me", 1)


@pytest.mark.parametrize("blocked", [True, False])
def test_parity_xss_exact_get_scope(blocked):
    _parity(lambda: Kit(url_check=lambda url: not blocked), blocked=blocked)


@pytest.mark.parametrize("blocked", [True, False])
def test_parity_bola_read_claim(blocked):
    armed = LOGIN_WORKER if blocked else "another-worker"
    _parity(lambda: Kit(bola_gate=FakeReadGate(armed)), blocked=blocked)


@pytest.mark.parametrize("blocked", [True, False])
def test_parity_network_budget(blocked):
    _parity(lambda: Kit(budget=NetworkRequestBudget(0 if blocked else 5)), blocked=blocked)


def test_unwired_tool_offers_no_ensure_and_sends_nothing():
    kit = Kit(wired=False)
    kit.login("alice")
    spec = kit.registry.get("auth_context_handoff")
    assert spec.parameters["properties"]["action"]["enum"] == ["publish", "acquire", "revalidate"]
    assert ENSURE_DESCRIPTION not in spec.description and not spec.self_authorizing
    assert kit.registry.get("verifier_baseline") is None
    schema_refusal = kit.ensure(LOGIN_WORKER, "alice")
    assert schema_refusal.status is ToolStatus.INVALID_ARGS
    direct = spec.handler({"action": "ensure", "origin": ORIGIN, "account_id": "alice"},
                          ToolContext(LOGIN_WORKER, "direct"))
    assert direct.is_error and direct.content == ENSURE_UNAVAILABLE_MESSAGE
    assert kit.target.requests == []


# --------------------------------------------------------------------------- redaction


def test_no_token_cookie_body_or_principal_reaches_output_or_refusal():
    kit = Kit()
    kit.login("alice")
    ok = kit.ensure(LOGIN_WORKER, "alice")
    kit.login("bob")
    kit.target.answers["bob"] = _json(_duplicate_id(principal("bob"), "x", BODY_MARKER))
    refused = kit.ensure(LOGIN_WORKER, "bob")
    assert ok.status is ToolStatus.OK and refused.status is ToolStatus.ERROR
    for result in (ok, refused):
        _no_secret(result.content, "alice", "bob")


# --------------------------------------------------------------------------- concurrency


def test_two_concurrent_ensures_send_one_identity_get_and_one_proof():
    kit = Kit()
    kit.login("alice")
    kit.target.delay_s = 0.3
    results: list[Any] = []

    def run(call_id: str) -> None:
        results.append(kit.ensure(LOGIN_WORKER, "alice", call_id))

    threads = [threading.Thread(target=run, args=(call_id,)) for call_id in ("ens-a", "ens-b")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    states = sorted(_ok(result)["state"] for result in results)
    assert states == ["fresh", "published"]
    assert kit.target.identity_count() == 1
    assert len(kit.auth._identity_proofs) == 1


# --------------------------------------------------------------------------- A3


def test_account_may_be_omitted_only_when_exactly_one_account_logged_in():
    kit = Kit()
    none = kit.ensure(LOGIN_WORKER, None)
    assert none.content == ENSURE_ACCOUNT_REQUIRED_MESSAGE
    kit.login("alice")
    sole = _ok(kit.ensure(LOGIN_WORKER, None))
    assert sole["state"] == "published" and sole["account_id"] == "alice"
    kit.auth.begin_account_login(RUN, ORIGIN, "bob")  # a second account appears
    two = kit.ensure("w2", None)
    assert two.content == ENSURE_ACCOUNT_REQUIRED_MESSAGE
    assert "alice" not in two.content and "bob" not in two.content
    assert kit.target.identity_count() == 1


def test_original_actions_still_require_account_id_when_wired():
    kit = Kit()
    result = kit.call(LOGIN_WORKER, "auth_context_handoff", {"action": "acquire", "origin": ORIGIN})
    assert result.status is ToolStatus.ERROR
    assert result.content == "acquire requires account_id"


# --------------------------------------------------------------------------- A2


def _login_args(account: str) -> dict[str, Any]:
    return {"url": ORIGIN + "/login", "page_url": ORIGIN + "/", "context_id": account,
            "user_id": account, "password": "pw-" + account, "user_selector": "#user",
            "password_selector": "#password", "submit_selector": "#login",
            "storage_key": "session", "token_field": "token", "method": "POST"}


@pytest.fixture
def fake_browser(monkeypatch):
    monkeypatch.setattr(
        browser_login, "_browser_login",
        lambda args, *_a, **_k: f"{TOKEN}-{args['user_id']}",
    )


def _login_result(kit: Kit, executor: Any = None):
    """browser_login through the real executor and guard (the login POST approval)."""
    result = kit.call(LOGIN_WORKER, "browser_login", _login_args("alice"), "login-1", executor)
    _no_secret(result.content, "alice")
    return result


def _login_payload(kit: Kit, executor: Any = None) -> dict[str, Any]:
    result = _login_result(kit, executor)
    assert result.status in {ToolStatus.OK, ToolStatus.ERROR}, result.content
    return json.loads(result.content)


def test_browser_login_publishes_its_own_login(fake_browser):
    kit = Kit(login_policy=True)
    assert kit.registry.get("browser_login").description.endswith(LOGIN_PUBLISH_DESCRIPTION)
    payload = _login_payload(kit)
    assert payload["published"] is True
    assert payload["identity_transaction_id"] == "login-1.identity"
    assert kit.traffic.get(LOGIN_WORKER, "login-1.identity")["producer_call_id"] == "login-1"
    assert kit.target.identity_count() == 1
    assert _ok(kit.ensure("later", "alice"))["state"] == "fresh"


def test_unverified_self_publication_claims_no_authenticated_context(fake_browser):
    """Fix 5 (Astra 6.2): an identity GET answered without proving the account (403) must not
    leave a login result that claims an authenticated context. The unverified login stays in
    the store, so ensure can publish it once the endpoint answers correctly."""
    kit = Kit(login_policy=True)
    kit.target.answers["alice"] = _json("{}", 403)
    result = _login_result(kit)
    payload = json.loads(result.content)
    assert result.status is ToolStatus.ERROR
    assert payload["authenticated"] is False and payload["published"] is False
    assert payload["identity_check"] == "unverified"
    assert "auth_context_id" not in payload
    assert payload["publish_error"].startswith(NO_CONTEXT_MESSAGE)
    assert kit.state("alice") == "unpublished"
    kit.target.answers.clear()
    assert _ok(kit.ensure(LOGIN_WORKER, "alice"))["state"] == "published"


def test_identity_401_after_login_claims_no_authenticated_context(fake_browser):
    """Fix 5: a 401 on the login's own identity GET invalidates the context, so the result
    says not authenticated and hands out no context ID. Twin: a 200 publishes."""
    kit = Kit(login_policy=True)
    kit.target.answers["alice"] = lambda request: httpx.Response(401)
    result = _login_result(kit)
    payload = json.loads(result.content)
    assert result.status is ToolStatus.ERROR
    assert payload["authenticated"] is False and payload["published"] is False
    assert payload["identity_check"] == "invalidated"
    assert "auth_context_id" not in payload
    assert payload["publish_error"] == f"{NO_CONTEXT_MESSAGE}: auth context was invalidated"
    assert kit.state("alice") == "invalidated"
    assert kit.target.identity_count() == 1
    twin = Kit(login_policy=True)
    twin_payload = _login_payload(twin)
    assert twin_payload["authenticated"] is True and twin_payload["published"] is True
    assert "identity_check" not in twin_payload


def test_self_publication_needs_the_identity_grant(fake_browser):
    kit = Kit(login_policy=True, require_permissions=True)
    payload = _login_payload(kit)
    assert payload["published"] is False
    # Nothing was sent, so the login itself stays authenticated (not an identity failure).
    assert payload["authenticated"] is True and "identity_check" not in payload
    assert payload["publish_error"].startswith("blocked by policy")
    assert kit.target.identity_count() == 0
    granted = Kit(login_policy=True, require_permissions=True)
    granted.guard.grant_http_permission(Approval("APR-me", "http_request", "GET", ME, 1))
    payload = _login_payload(granted)
    assert payload["published"] is True and payload["identity_approval_ref"] == "APR-me"


def test_self_publication_is_skipped_without_time_left(fake_browser):
    kit = Kit(login_policy=True)
    kit.bind(LOGIN_WORKER)
    # A direct handler call with a 3 s budget (browser_login's own spec timeout is longer):
    # the time check comes before any host GET, so no executor scope is needed.
    payload = json.loads(kit.registry.get("browser_login").handler(
        _login_args("alice"), ToolContext(LOGIN_WORKER, "login-1", timeout_s=3)).content)
    assert payload["published"] is False
    assert payload["publish_error"] == LOGIN_PUBLISH_NO_TIME
    assert kit.target.requests == []


def test_unwired_login_result_is_unchanged(fake_browser):
    kit = Kit(login_policy=True, wired=False)
    assert LOGIN_PUBLISH_DESCRIPTION not in kit.registry.get("browser_login").description
    assert _login_payload(kit) == {
        "authenticated": True, "auth_context_id": f"{LOGIN_WORKER}-alice",
    }
    assert kit.target.requests == []


# --------------------------------------------------------------------------- Astra 6.2 review
# Paired regression tests for the review of 7b73a7a (each failed before its fix).


@pytest.mark.parametrize("holds_http_request", [False, True])
def test_ensure_needs_http_request_in_the_worker_tools(holds_http_request):
    """Fix 1: a task narrowed to auth_context_handoff without http_request gets no host GET
    (the run's global http_request spec is not borrowed). Twin: with it, ensure publishes."""
    kit = Kit()
    kit.login("alice")
    names = ("auth_context_handoff", "http_request") if holds_http_request else (
        "auth_context_handoff",
    )
    result = kit.call(LOGIN_WORKER, "auth_context_handoff",
                      {"action": "ensure", "origin": ORIGIN, "account_id": "alice"},
                      "ens", kit.restricted(*names))
    if holds_http_request:
        assert _ok(result)["state"] == "published"
        assert kit.target.identity_count() == 1
        return
    assert result.status is ToolStatus.BLOCKED
    assert result.content == HTTP_REQUEST_UNAVAILABLE_BLOCK
    assert kit.target.requests == []
    assert kit.state("alice") == "unpublished"
    assert kit.auth._contexts["ctx-alice"].identity_proof_id == ""


@pytest.mark.parametrize("allowed_path", ["/api/search", "/api/users/me"])
def test_ensure_is_held_to_the_worker_narrowed_http_request_spec(allowed_path):
    """Fix 1: a worker whose http_request spec only accepts some URLs gets no identity GET
    outside them. Twin: a narrowed spec that admits the identity URL publishes."""
    kit = Kit()
    kit.login("alice")
    base = kit.registry.get("http_request")
    narrowed_parameters = json.loads(json.dumps(base.parameters))
    narrowed_parameters["properties"]["url"] = {
        "type": "string", "pattern": "^" + (ORIGIN + allowed_path).replace(".", "\\.") + "$",
    }
    narrowed = replace(base, parameters=narrowed_parameters)
    executor = kit.worker("auth_context_handoff", extra=(narrowed,))
    result = kit.call(LOGIN_WORKER, "auth_context_handoff",
                      {"action": "ensure", "origin": ORIGIN, "account_id": "alice"},
                      "ens", executor)
    if allowed_path == "/api/users/me":
        assert _ok(result)["state"] == "published"
        return
    assert result.status is ToolStatus.BLOCKED
    assert result.content == HTTP_REQUEST_SCOPE_BLOCK
    assert kit.target.requests == []
    assert kit.state("alice") == "unpublished"


def test_host_get_outside_an_executor_sends_nothing():
    """Fix 1: a handler run with no executor serving it (no call scope, so no known worker
    tools) fails closed instead of using the run-wide spec."""
    kit = Kit()
    kit.login("alice")
    kit.bind(LOGIN_WORKER)
    direct = kit.registry.get("auth_context_handoff").handler(
        {"action": "ensure", "origin": ORIGIN, "account_id": "alice"},
        ToolContext(LOGIN_WORKER, "direct"),
    )
    assert direct.is_error and direct.policy_blocked
    assert direct.content == HTTP_REQUEST_UNAVAILABLE_BLOCK
    assert kit.target.requests == []


@pytest.mark.parametrize("holds_http_request", [False, True])
def test_self_publication_needs_http_request_in_the_login_worker_tools(
    fake_browser, holds_http_request,
):
    """Fix 1 (A2): browser_login's own identity GET is held to the login task's tools."""
    kit = Kit(login_policy=True)
    names = ("browser_login", "http_request") if holds_http_request else ("browser_login",)
    payload = _login_payload(kit, kit.restricted(*names))
    assert payload["authenticated"] is True
    if holds_http_request:
        assert payload["published"] is True
        assert kit.target.identity_count() == 1
        return
    assert payload["published"] is False
    assert payload["publish_error"] == HTTP_REQUEST_UNAVAILABLE_BLOCK
    assert kit.target.requests == []


def _audit(sink: Sink) -> tuple[list[str], list[str]]:
    """(approval refs of APPROVAL_USED, reasons of POLICY_BLOCK) the loop wrote."""
    return (
        [event["approval_ref"] for event in sink.data(EventType.APPROVAL_USED)],
        [event["reason"] for event in sink.data(EventType.POLICY_BLOCK)],
    )


def test_login_and_identity_grants_are_both_audited(fake_browser):
    """Fix 2 (A2): the login POST approval and the identity GET's http_request grant each get
    an APPROVAL_USED event (before: the identity grant appeared only in the result text)."""
    kit = Kit(login_policy=True, require_permissions=True)
    kit.guard.grant_http_permission(Approval("APR-me", "http_request", "GET", ME, 1))
    sink = kit.loop(LOGIN_WORKER, ToolCall("login-1", "browser_login", _login_args("alice")))
    approvals, blocks = _audit(sink)
    assert sorted(approvals) == ["APR-login", "APR-me"]
    assert blocks == []
    assert kit.state("alice") == "lease_fresh"


def test_identity_denial_inside_a_successful_login_is_audited(fake_browser):
    """Fix 2 (A2): a denied identity GET inside a login that still succeeded writes a
    POLICY_BLOCK event. Twin above: with the grant there is no block event."""
    kit = Kit(login_policy=True, require_permissions=True)
    sink = kit.loop(LOGIN_WORKER, ToolCall("login-1", "browser_login", _login_args("alice")))
    approvals, blocks = _audit(sink)
    assert approvals == ["APR-login"]
    assert len(blocks) == 1 and blocks[0].startswith("blocked by policy")
    [result] = sink.data(EventType.TOOL_RESULT)
    assert result["status"] is ToolStatus.OK
    assert kit.target.identity_count() == 0


def test_ensure_grant_is_audited_once():
    """Fix 2: a grant the ensure result already carries is not written twice."""
    kit = Kit(require_permissions=True)
    kit.guard.grant_http_permission(Approval("APR-me", "http_request", "GET", ME, 2))
    kit.login("alice")
    sink = kit.loop(LOGIN_WORKER, ToolCall("ens-1", "auth_context_handoff",
                                           {"action": "ensure", "origin": ORIGIN,
                                            "account_id": "alice"}))
    assert _audit(sink) == (["APR-me"], [])


@pytest.mark.parametrize("second_login", [True, False])
def test_sole_account_is_rechecked_where_it_is_used(monkeypatch, second_login):
    """Fix 6 (A3): an account that starts logging in between the choice of the sole account
    and its use makes the omission ambiguous again: refused, nothing sent. Twin: no second
    login, the sole account is published."""
    kit = Kit()
    kit.login("alice")
    resolve = kit.auth.resolve_account_id

    def interleaved(run_id: str, origin: str, account: str) -> str:
        if second_login:
            kit.auth.begin_account_login(RUN, ORIGIN, "bob")
        return resolve(run_id, origin, account)

    monkeypatch.setattr(kit.auth, "resolve_account_id", interleaved)
    result = kit.ensure(LOGIN_WORKER, None)
    if not second_login:
        assert _ok(result)["state"] == "published"
        return
    assert result.status is ToolStatus.ERROR
    assert result.content == ENSURE_ACCOUNT_REQUIRED_MESSAGE
    assert kit.target.requests == []
    assert kit.state("alice") == "unpublished"


# --------------------------------------------------------------------------- Astra 6.2 re-review
# Paired regression tests for the re-review of 7bcb388 (each deny case failed on 7bcb388; its
# allowed twin passes on both).


def _narrowed_http_request(kit: Kit, path_pattern: str) -> ToolSpec:
    """The registry's http_request with a url schema that admits only this path pattern."""
    base = kit.registry.get("http_request")
    parameters = json.loads(json.dumps(base.parameters))
    parameters["properties"]["url"] = {
        "type": "string", "pattern": "^" + ORIGIN.replace(".", "\\.") + path_pattern + "$",
    }
    return replace(base, parameters=parameters)


def _ensure_args() -> dict[str, Any]:
    return {"action": "ensure", "origin": ORIGIN, "account_id": "alice"}


@pytest.mark.parametrize("allowed_path", ["/api/search", "/api/users/me"])
def test_outer_narrowing_is_not_replaced_by_the_dispatching_catalog(allowed_path):
    """Item 1: a task restriction over a worker catalog whose http_request is narrowed, while
    the executor below dispatches the run's broad spec. The inner catalog must not overwrite
    the outer narrowing (7bcb388 checked only the dispatching spec and published). Twin: an
    outer narrowing that admits the identity URL publishes."""
    kit = Kit()
    kit.login("alice")
    outer = ToolRegistry()
    outer.register_all([
        kit.registry.get("auth_context_handoff"), _narrowed_http_request(kit, allowed_path),
    ])
    executor = RestrictedExecutor(
        kit.executor, RestrictedCatalog(outer, ("auth_context_handoff", "http_request")),
    )
    result = kit.call(LOGIN_WORKER, "auth_context_handoff", _ensure_args(), "ens", executor)
    if allowed_path == "/api/users/me":
        assert _ok(result)["state"] == "published"
        assert kit.target.identity_count() == 1
        return
    assert result.status is ToolStatus.BLOCKED
    assert result.content == HTTP_REQUEST_SCOPE_BLOCK
    assert kit.target.requests == []
    assert kit.state("alice") == "unpublished"


@pytest.mark.parametrize("resolver", ["refuses", "rewrites", "passes"])
def test_host_get_runs_the_worker_http_request_resolver(resolver):
    """Item 1: the worker's http_request resolve_arguments runs on the host GET as the
    executor runs it on a direct call (executor.py _execute). A resolver that refuses the
    identity GET, or resolves it to another URL, sends nothing; the worker's own direct GET
    is refused alike. Twin: a resolver that passes the call through publishes."""
    kit = Kit()
    kit.login("alice")
    seen: list[str] = []

    def resolve(arguments: dict[str, Any], context: ToolContext) -> dict[str, Any]:
        seen.append(arguments["url"])
        if resolver == "refuses":
            raise ValueError("refused by the worker's resolver")
        if resolver == "rewrites":
            return {**arguments, "url": ORIGIN + "/api/elsewhere"}
        return arguments

    narrowed = replace(kit.registry.get("http_request"), resolve_arguments=resolve)
    executor = kit.worker("auth_context_handoff", extra=(narrowed,))
    result = kit.call(LOGIN_WORKER, "auth_context_handoff", _ensure_args(), "ens", executor)
    if resolver == "passes":
        assert _ok(result)["state"] == "published"
        assert kit.target.identity_count() == 1
        return
    assert seen and seen[0] == ME
    assert result.status is ToolStatus.BLOCKED
    assert result.content == HTTP_REQUEST_SCOPE_BLOCK
    assert kit.target.requests == []
    assert kit.state("alice") == "unpublished"
    if resolver == "refuses":
        own = kit.call(LOGIN_WORKER, "http_request", {"url": ME, "auth_context_id": "ctx-alice"},
                       "own", executor)
        assert own.status is ToolStatus.INVALID_ARGS
        assert kit.target.requests == []


def _guard_answers_after_the_call_timed_out(kit: Kit) -> None:
    """The http_request guard check of a host GET returns only after the executor stopped
    waiting for the call (the call scope's time is up), as a slow guard would."""
    check = kit.guard.check

    def slow(spec: ToolSpec, arguments: dict[str, Any], **kwargs: Any):
        if spec.name == "http_request":
            scope = current_scope()
            assert scope is not None
            give_up = time.monotonic() + 5
            while scope.time_left() > 0 and time.monotonic() < give_up:
                time.sleep(0.01)
            time.sleep(0.3)  # past the executor's own wait, which ends just after the scope's
        return check(spec, arguments, **kwargs)

    kit.guard.check = slow  # type: ignore[method-assign]


@pytest.mark.parametrize("late_guard", [True, False])
def test_grant_spent_around_the_timeout_is_audited(late_guard):
    """Item 2: the identity grant is spent by a guard check that finishes after the executor
    timed the call out. On 7bcb388 the executor had already taken its audit snapshot, so the
    spent grant got no APPROVAL_USED event. Now the executor waits for the decision in
    progress, and no request starts after it (item 3). Twin: in time, one event as well."""
    kit = Kit(require_permissions=True, limits=ToolLimits(timeout_s=1.0))
    kit.guard.grant_http_permission(Approval("APR-me", "http_request", "GET", ME, 1))
    kit.login("alice")
    if late_guard:
        _guard_answers_after_the_call_timed_out(kit)
    sink = kit.loop(LOGIN_WORKER, ToolCall("ens-1", "auth_context_handoff", _ensure_args()))
    [result] = sink.data(EventType.TOOL_RESULT)
    approvals, blocks = _audit(sink)
    assert approvals == ["APR-me"] and blocks == []
    if not late_guard:
        assert result["status"] is ToolStatus.OK
        assert kit.state("alice") == "lease_fresh"
        return
    assert result["status"] is ToolStatus.TIMEOUT
    time.sleep(0.5)  # what the abandoned handler would do next
    assert kit.target.requests == []
    assert kit.state("alice") == "unpublished"


@pytest.mark.parametrize("slow_authorization", [True, False])
def test_no_request_starts_when_authorization_used_up_the_call(slow_authorization):
    """Item 3: the deadline is checked again after the guard answers. A guard check that
    leaves less than MIN_REQUEST_SECONDS of the call sends no identity GET (7bcb388 sent it).
    Twin: a prompt guard check publishes."""
    kit = Kit(limits=ToolLimits(timeout_s=1.0))
    kit.login("alice")
    check = kit.guard.check

    def slow(spec: ToolSpec, arguments: dict[str, Any], **kwargs: Any):
        if slow_authorization and spec.name == "http_request":
            time.sleep(0.7)  # leaves about 0.3 s of the 1 s call, under the 0.5 s minimum
        return check(spec, arguments, **kwargs)

    kit.guard.check = slow  # type: ignore[method-assign]
    result = kit.ensure(LOGIN_WORKER, "alice", "ens")
    if not slow_authorization:
        assert _ok(result)["state"] == "published"
        return
    assert result.status is ToolStatus.ERROR
    assert result.content == CALL_TIME_EXHAUSTED
    assert kit.target.requests == []
    assert kit.state("alice") == "unpublished"


class _UnreadableBody(httpx.SyncByteStream):
    """A response body whose read fails (a reset connection, after the status line)."""

    def __iter__(self):
        raise httpx.ReadError("connection reset while reading the body")
        yield b""  # pragma: no cover - makes this a generator


def _unreadable(status: int):
    return lambda request: httpx.Response(status, stream=_UnreadableBody())


@pytest.mark.parametrize("status", [401, 200])
def test_identity_401_with_an_unreadable_body_invalidates(status):
    """Item 5: a 401 invalidates the context on its status, before the body is read, so a
    failed body read cannot leave it usable (7bcb388: "not answered", context still usable).
    Twin: the same failed read on a 200 proves nothing either way and invalidates nothing."""
    kit = Kit()
    kit.login("alice")
    kit.target.answers["alice"] = _unreadable(status)
    result = kit.ensure(LOGIN_WORKER, "alice")
    assert result.status is ToolStatus.ERROR
    assert kit.target.identity_count() == 1
    if status == 401:
        assert result.content == f"{NO_CONTEXT_MESSAGE}: auth context was invalidated"
        assert kit.state("alice") == "invalidated"
        return
    assert result.content == f"{NO_CONTEXT_MESSAGE}: identity request was not answered"
    assert kit.state("alice") == "unpublished"


@pytest.mark.parametrize("status", [401, 200])
def test_login_identity_401_with_an_unreadable_body_claims_no_context(fake_browser, status):
    """Item 5 (A2): browser_login whose own identity GET gets a 401 with an unreadable body
    reports authenticated=false, identity_check=invalidated and no context ID (7bcb388
    returned an authenticated context). Twin: the failed read on a 200 leaves the login
    authenticated and unpublished, as any transport failure does."""
    kit = Kit(login_policy=True)
    kit.target.answers["alice"] = _unreadable(status)
    result = _login_result(kit)
    payload = json.loads(result.content)
    assert payload["published"] is False
    if status == 401:
        assert result.status is ToolStatus.ERROR
        assert payload["authenticated"] is False
        assert payload["identity_check"] == "invalidated"
        assert "auth_context_id" not in payload
        assert kit.state("alice") == "invalidated"
        return
    assert result.status is ToolStatus.OK
    assert payload["authenticated"] is True and "identity_check" not in payload
    assert kit.state("alice") == "unpublished"


# --------------------------------------------------------------------------- Astra 6.2 re-review
# Paired regression tests for the re-review of 4a9e0a7 (each deny case failed before its fix).


@pytest.mark.parametrize("resolver", ["adds_header", "passes"])
def test_host_get_sends_the_headers_the_worker_resolver_added(resolver):
    """BLOCK 1: the worker's http_request resolve_arguments adds a header. The executor hands
    a direct call's handler what the resolver returned, so the worker's own GET carries the
    header; the host identity GET must carry it as well (4a9e0a7 ran the resolver only as a
    check and sent the unresolved request). Twin: a pass-through resolver adds nothing."""
    kit = Kit()
    kit.login("alice")

    def resolve(arguments: dict[str, Any], context: ToolContext) -> dict[str, Any]:
        if resolver == "adds_header":
            return {**arguments, "headers": {"X-Worker-Tag": "tag-1"}}
        return arguments

    narrowed = replace(kit.registry.get("http_request"), resolve_arguments=resolve)
    executor = kit.worker("auth_context_handoff", extra=(narrowed,))
    assert _ok(kit.call(LOGIN_WORKER, "auth_context_handoff", _ensure_args(), "ens",
                        executor))["state"] == "published"
    own = kit.call(LOGIN_WORKER, "http_request", {"url": ORIGIN + "/api/own"}, "own", executor)
    assert own.status is ToolStatus.OK, own.content
    host, direct = kit.target.requests
    assert host.url.path == "/api/users/me" and direct.url.path == "/api/own"
    expected = "tag-1" if resolver == "adds_header" else None
    assert direct.headers.get("X-Worker-Tag") == expected
    assert host.headers.get("X-Worker-Tag") == expected
    # The host still sends the GET itself with the context's own credential.
    assert host.method == "GET"
    assert host.headers["Authorization"] == f"Bearer {TOKEN}-alice"
    stored = kit.traffic.get(LOGIN_WORKER, "ens")["request"]
    assert stored["method"] == "GET" and stored["auth_context_id"] == "ctx-alice"


@pytest.mark.parametrize("invalidated", [True, False])
def test_context_invalidated_right_after_publication_claims_no_context(
    fake_browser, invalidated,
):
    """BLOCK 5 (A2): the login's own publication succeeds and the context is invalidated
    right after it. browser_login must not return authenticated=true with that context ID
    (4a9e0a7 skipped usable_for once the publication succeeded). Twin: a context that stays
    usable is returned as authenticated."""
    kit = Kit(login_policy=True)
    context_id = f"{LOGIN_WORKER}-alice"
    verify = kit.auth.verify_account

    def verify_then_invalidate(*args: Any, **kwargs: Any) -> None:
        verify(*args, **kwargs)
        if invalidated:
            kit.auth.invalidate(context_id)

    kit.auth.verify_account = verify_then_invalidate  # type: ignore[method-assign]
    result = _login_result(kit)
    payload = json.loads(result.content)
    assert payload["published"] is True
    assert kit.target.identity_count() == 1
    if not invalidated:
        assert result.status is ToolStatus.OK
        assert payload["authenticated"] is True and payload["auth_context_id"] == context_id
        assert "identity_check" not in payload
        assert kit.state("alice") == "lease_fresh"
        return
    assert result.status is ToolStatus.ERROR
    assert payload["authenticated"] is False
    assert payload["identity_check"] == "invalidated"
    assert "auth_context_id" not in payload and context_id not in result.content
    assert kit.state("alice") == "invalidated"


# --------------------------------------------------------------------------- Iter45 (run 11023254)
# Live run bank-full-checklist-basalt-qwen4-c1-coverage-11023254: R5 retried a login that had
# in fact succeeded, R12 called ensure after its own revalidate + identity GET (the grant was
# spent on a GET inject refused as pending), and R13's ensure hit PERMISSION_OTHER_INTENT
# although the planner mapped the shared /api/users/me grant to that intent.

INTENTS = {
    LOGIN_WORKER: "intent-login", "w-old": "intent-old", "w-peer": "intent-peer",
    "w-out": "intent-out",
}


def _intent_kit() -> Kit:
    kit = Kit(require_permissions=True)
    kit.guard.set_worker_intent_resolver(INTENTS.get)
    # An older round's identity grant bound to another intent (R12 publish_test2_context).
    kit.guard.grant_http_permission(
        Approval("APR-old", "http_request", "GET", ME, 2), intent_id="intent-old",
    )
    # This round's grant shared by two intents (R13 permission_intents {"0": [a, b]}).
    kit.guard.grant_http_permission(
        Approval("APR-shared", "http_request", "GET", ME, 4),
        intent_ids=("intent-login", "intent-peer"),
    )
    return kit


def test_shared_identity_grant_serves_every_mapped_intent_despite_an_older_bound_grant():
    kit = _intent_kit()
    kit.login("alice")
    result = kit.ensure(LOGIN_WORKER, "alice", "ens")
    assert _ok(result)["state"] == "published"
    # The shared grant was spent, never the older grant of the other intent.
    assert (result.approval_ref, result.approval_remaining) == ("APR-shared", 3)
    spec = kit.registry.get("http_request")
    peer = kit.guard.check(spec, {"method": "GET", "url": ME}, worker_run_id="w-peer")
    assert peer.allowed and peer.approval_ref == "APR-shared"
    old = kit.guard.check(spec, {"method": "GET", "url": ME}, worker_run_id="w-old")
    assert old.allowed and old.approval_ref == "APR-old"


def test_shared_identity_grant_is_not_widened_to_unmapped_intents():
    kit = _intent_kit()
    kit.login("alice", worker="w-out")
    refused = kit.ensure("w-out", "alice", "ens")
    assert refused.status is ToolStatus.BLOCKED
    # The block code prefix stays intact; the fixed remediation names permission_intents and
    # never the other intents' grants or URL.
    assert refused.content.startswith(
        "blocked by policy [permission:PERMISSION_OTHER_INTENT]: "
    )
    assert refused.content.endswith(auth_handoff.ENSURE_PERMISSION_HINT)
    assert "permission_intents" in refused.content
    assert "APR-" not in refused.content and ME not in refused.content
    assert kit.target.requests == [] and kit.state("alice") == "unpublished"
    unbound = kit.guard.check(
        kit.registry.get("http_request"), {"method": "GET", "url": ME}, worker_run_id="",
    )
    assert unbound.code == "PERMISSION_OTHER_INTENT"


def test_ensure_hint_is_only_added_to_missing_grant_refusals():
    kit = Kit(policy=PolicyConfig(allowed_hosts=("other.test",)))
    kit.login("alice")
    scoped = kit.ensure(LOGIN_WORKER, "alice")
    assert scoped.status is ToolStatus.BLOCKED
    assert auth_handoff.ENSURE_PERMISSION_HINT not in scoped.content
    missing = Kit(require_permissions=True)
    missing.login("alice")
    denied = missing.ensure(LOGIN_WORKER, "alice")
    assert denied.content.startswith(
        "blocked by policy [permission:PERMISSION_NOT_GRANTED]: "
    )
    assert denied.content.endswith(auth_handoff.ENSURE_PERMISSION_HINT)


def _revalidate_and_get(kit: Kit, worker: str, call_id: str) -> None:
    assert kit.call(worker, "auth_context_handoff",
                    {"action": "revalidate", "origin": ORIGIN, "account_id": "alice"}).ok
    assert kit.call(worker, "http_request", {"url": ME, "auth_context_id": "ctx-alice"},
                    call_id).ok


def test_ensure_publishes_its_own_completed_identity_get_without_a_new_one(clock):
    """R12: revalidate, own identity GET, then ensure (instead of publish). Before the fix
    ensure spent the last grant call on a second GET that inject refused as pending."""
    kit = Kit(require_permissions=True)
    kit.guard.grant_http_permission(Approval("APR-me", "http_request", "GET", ME, 2))
    kit.login("alice")
    _ok(kit.ensure(LOGIN_WORKER, "alice"))
    clock(301)
    _revalidate_and_get(kit, "w2", "own-identity")  # spends the last grant call
    assert kit.target.identity_count() == 2
    result = kit.ensure("w2", "alice", "ens-after")
    payload = _ok(result)
    assert payload["state"] == "revalidated"
    assert payload["identity_transaction_id"] == "own-identity"
    assert result.approval_ref == ""  # no grant asked for
    assert kit.target.identity_count() == 2
    assert kit.state("alice") == "lease_fresh"
    assert kit.traffic.get("w2", "ens-after") is None


def test_ensure_waits_for_another_workers_pending_identity_get(clock):
    kit = Kit(require_permissions=True)
    kit.guard.grant_http_permission(Approval("APR-me", "http_request", "GET", ME, 3))
    kit.login("alice")
    _ok(kit.ensure(LOGIN_WORKER, "alice"))
    clock(301)
    _revalidate_and_get(kit, "w2", "own-identity")
    used = kit.guard._permission_used["APR-me"]
    waiting = kit.ensure("w3", "alice")
    assert waiting.status is ToolStatus.ERROR
    assert waiting.content == auth_handoff.ENSURE_IDENTITY_PENDING_MESSAGE
    assert waiting.content.startswith(f"{NO_CONTEXT_MESSAGE}: identity attempt is pending")
    assert kit.guard._permission_used["APR-me"] == used  # nothing spent
    assert kit.target.identity_count() == 2  # nothing sent
    # Allowed twin: the owner publishes its own GET, then w3 gets the fresh lease.
    assert kit.call("w2", "auth_context_handoff", {
        "action": "publish", "origin": ORIGIN, "account_id": "alice",
        "auth_context_id": "ctx-alice", "transaction_id": "own-identity",
        "identity_field": "id",
    }).ok
    assert _ok(kit.ensure("w3", "alice"))["state"] == "fresh"


def test_adopted_identity_get_is_validated_like_publish(clock):
    kit = Kit()
    kit.login("alice")
    _ok(kit.ensure(LOGIN_WORKER, "alice"))
    clock(301)
    kit.target.answers["alice"] = _json(json.dumps({"id": principal("mallory")}))
    _revalidate_and_get(kit, "w2", "own-identity")
    refused = kit.ensure("w2", "alice")
    assert refused.content == f"{NO_CONTEXT_MESSAGE}: identity principal changed"
    assert kit.state("alice") == "revalidation_pending"
    # The slot was released, so a corrected answer revalidates with a new GET.
    kit.target.answers.clear()
    assert _ok(kit.ensure("w2", "alice"))["state"] == "revalidated"
    assert kit.target.identity_count() == 3


def test_publish_of_a_fresh_context_says_no_publish_is_needed():
    """R5: ensure said fresh, the worker sent its own GET and published it anyway and got
    "identity transaction was not the scoped check"."""
    kit = Kit()
    kit.login("alice")
    _ok(kit.ensure(LOGIN_WORKER, "alice"))
    before = _store_fields(kit, "ctx-alice")
    assert kit.call("w2", "http_request", {"url": ME, "auth_context_id": "ctx-alice"},
                    "late-identity").ok
    result = kit.call("w2", "auth_context_handoff", {
        "action": "publish", "origin": ORIGIN, "account_id": "alice",
        "auth_context_id": "ctx-alice", "transaction_id": "late-identity",
        "identity_field": "id",
    })
    assert result.status is ToolStatus.ERROR
    assert result.content == auth_handoff.PUBLISH_LEASE_FRESH_MESSAGE
    assert _store_fields(kit, "ctx-alice") == before


def test_relogin_of_a_usable_account_points_to_ensure(fake_browser):
    kit = Kit(login_policy=True)
    assert json.loads(_login_result(kit).content)["published"] is True
    again = kit.call("retry-worker", "browser_login", _login_args("alice") | {
        "context_id": "alice-retry",
    })
    assert again.status is ToolStatus.ERROR
    assert again.content == browser_login.LOGIN_CONTEXT_EXISTS_ENSURE
    assert again.content.startswith("account context already exists;")
    assert "action='ensure'" in again.content
    _no_secret(again.content, "alice")
    # Unwired twin: the store's acquire hint is unchanged.
    legacy = Kit(login_policy=True, wired=False)
    _login_result(legacy)
    old = legacy.call("retry-worker", "browser_login", _login_args("alice") | {
        "context_id": "alice-retry",
    })
    assert old.content.startswith(
        "account context already exists; use auth_context_handoff with action='acquire'"
    )


# --- P1 review (37d2410): login tools are approval-ledger tools outside
# INTERACTIVE_HTTP_GUARD_TOOLS, so the guard skipped owner filtering for them and the ledger got
# allowed_refs=None: an outsider intent spent a grant mapped to other intents and got its ref.

LOGIN_URL = ORIGIN + "/api/login"
LOGIN_TOOLS = ("browser_login", "xss_browser_cookie_login")


def _login_spec(name: str) -> ToolSpec:
    return ToolSpec(name, name, {"type": "object"}, lambda args, ctx: "",
                    mutating=True, url_params=("url",))


def _login_guard(name: str, *, require: bool) -> DefaultPolicyGuard:
    guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("bank.test",)), require_http_permissions=require,
    )
    guard.set_worker_intent_resolver(INTENTS.get)
    guard.grant_approval(
        Approval("APR-login", name, "POST", LOGIN_URL, 2),
        intent_ids=("intent-login", "intent-peer"),
    )
    return guard


@pytest.mark.parametrize("require", [True, False])
@pytest.mark.parametrize("name", LOGIN_TOOLS)
def test_mapped_login_grant_refuses_an_outsider_intent(name, require):
    guard = _login_guard(name, require=require)
    arguments = {"method": "POST", "url": LOGIN_URL}
    for worker in ("w-out", ""):  # an unmapped intent, and a worker with no intent at all
        refused = guard.check(_login_spec(name), arguments, worker_run_id=worker)
        assert not refused.allowed
        assert refused.code == "PERMISSION_OTHER_INTENT"
        assert refused.approval_ref == "" and "APR-" not in refused.reason
        assert LOGIN_URL not in refused.reason
    assert guard._ledger._used.get("APR-login", 0) == 0  # budget unchanged
    assert not guard.has_available_approval(name, "POST", LOGIN_URL, worker_run_id="w-out")


@pytest.mark.parametrize("require", [True, False])
@pytest.mark.parametrize("name", LOGIN_TOOLS)
def test_mapped_login_grant_serves_its_bound_intents(name, require):
    guard = _login_guard(name, require=require)
    arguments = {"method": "POST", "url": LOGIN_URL}
    own = guard.check(_login_spec(name), arguments, worker_run_id=LOGIN_WORKER)
    assert own.allowed and (own.approval_ref, own.approval_remaining) == ("APR-login", 1)
    peer = guard.check(_login_spec(name), arguments, worker_run_id="w-peer")
    assert peer.allowed and (peer.approval_ref, peer.approval_remaining) == ("APR-login", 0)
    assert guard._ledger._used["APR-login"] == 2
    spent = guard.check(_login_spec(name), arguments, worker_run_id=LOGIN_WORKER)
    assert not spent.allowed and "budget exhausted" in spent.reason


@pytest.mark.parametrize("name", LOGIN_TOOLS)
def test_configured_login_approval_stays_unbound(name):
    """Twin: a configured (unmapped) login approval keeps working with permissions required,
    so the fix does not make the login tools demand an interactive grant."""
    guard = DefaultPolicyGuard(
        PolicyConfig(
            allowed_hosts=("bank.test",),
            approvals=(Approval("CFG-login", name, "POST", LOGIN_URL, 1),),
        ),
        require_http_permissions=True,
    )
    guard.set_worker_intent_resolver(INTENTS.get)
    allowed = guard.check(
        _login_spec(name), {"method": "POST", "url": LOGIN_URL}, worker_run_id="w-out",
    )
    assert allowed.allowed and allowed.approval_ref == "CFG-login"


# --- P1 review (9e6b693): grant_approval published the spendable ledger entry before recording
# its intent binding, and check selected owners under the guard lock but spent the ledger after
# releasing it. An outsider check overlapping either window saw a bound grant as unbound
# (allowed_refs=None), received the foreign approval_ref and debited the budget. Both
# interleavings are forced deterministically: the hook runs the competing call on another thread
# and waits a bounded time, which is enough for it to finish when nothing serializes the two.

RACE_TOOLS = (*LOGIN_TOOLS, "http_send")
_RACE_WAIT = 0.3


def _race_guard() -> DefaultPolicyGuard:
    guard = DefaultPolicyGuard(PolicyConfig(allowed_hosts=("bank.test",)))
    guard.set_worker_intent_resolver(INTENTS.get)
    return guard


def _race_approval(name: str) -> Approval:
    return Approval("APR-race", name, "POST", LOGIN_URL, 1)


def _run_overlapping(target) -> tuple[threading.Thread, list[Any]]:
    result: list[Any] = []
    thread = threading.Thread(target=lambda: result.append(target()), daemon=True)
    thread.start()
    thread.join(_RACE_WAIT)  # finishes now unless the guard serializes it behind this call
    return thread, result


def _assert_outsider_refused(decision, guard: DefaultPolicyGuard) -> None:
    assert not decision.allowed
    assert decision.approval_ref == "" and "APR-race" not in decision.reason
    assert guard._ledger._used.get("APR-race", 0) == 0


@pytest.mark.parametrize("name", RACE_TOOLS)
def test_outsider_overlapping_grant_publication_never_spends_a_bound_grant(name):
    """Outsider check runs while grant_approval is publishing the ledger entry."""
    guard = _race_guard()
    arguments = {"method": "POST", "url": LOGIN_URL}
    ledger_grant = guard._ledger.grant
    overlap: dict[str, Any] = {}

    def publishing(approval: Approval) -> None:
        ledger_grant(approval)
        overlap["thread"], overlap["result"] = _run_overlapping(
            lambda: guard.check(_login_spec(name), arguments, worker_run_id="w-out"),
        )

    guard._ledger.grant = publishing  # type: ignore[method-assign]
    guard.grant_approval(_race_approval(name), intent_ids=("intent-login",))
    overlap["thread"].join(5)
    assert not overlap["thread"].is_alive()
    _assert_outsider_refused(overlap["result"][0], guard)
    assert overlap["result"][0].code == "PERMISSION_OTHER_INTENT"
    own = guard.check(_login_spec(name), arguments, worker_run_id=LOGIN_WORKER)
    assert own.allowed and (own.approval_ref, own.approval_remaining) == ("APR-race", 0)


@pytest.mark.parametrize("name", RACE_TOOLS)
def test_grant_overlapping_an_outsider_spend_never_hands_it_the_bound_grant(name):
    """Grant lands after the outsider's owner selection but before its ledger spend."""
    guard = _race_guard()
    arguments = {"method": "POST", "url": LOGIN_URL}
    ledger_check = guard._ledger.check
    overlap: dict[str, Any] = {}

    def spending(spec, args, *, allowed_refs=None):
        if "thread" not in overlap:
            overlap["thread"], _ = _run_overlapping(
                lambda: guard.grant_approval(_race_approval(name), intent_ids=("intent-login",)),
            )
        return ledger_check(spec, args, allowed_refs=allowed_refs)

    guard._ledger.check = spending  # type: ignore[method-assign]
    outsider = guard.check(_login_spec(name), arguments, worker_run_id="w-out")
    overlap["thread"].join(5)
    assert not overlap["thread"].is_alive()
    _assert_outsider_refused(outsider, guard)
    own = guard.check(_login_spec(name), arguments, worker_run_id=LOGIN_WORKER)
    assert own.allowed and (own.approval_ref, own.approval_remaining) == ("APR-race", 0)
