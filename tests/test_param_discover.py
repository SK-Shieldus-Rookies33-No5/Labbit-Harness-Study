"""Hidden parameter discovery: param_discover (GET query/header) and param_discover_post (POST
JSON/form body).

What is real: the loopback target (tests/oracle_support.Target), send_recorded, the
TransactionStore, the DefaultPolicyGuard with the registry's own http_request / http_send specs,
the executor. Expected values come from each fixed target script below, never from the tool.
The forward-proxy POST mirror (spec B6) runs through a real HttpForwardProxy and its own guard.
Not covered here: a real provider model or real target, and the planner choosing the tools.
"""

from __future__ import annotations

import json
import random
import threading
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import quote, quote_plus, urlencode

import pytest
from oracle_support import WORKER, Target

from base_harness.config import Approval, PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin import default_tools, http_tools
from base_harness.tools.builtin.common import param_discover as pd_module
from base_harness.tools.builtin.common.http import send_recorded
from base_harness.tools.builtin.common.param_discover import param_discover_tool
from base_harness.tools.builtin.common.param_discover_post import param_discover_post_tool
from base_harness.tools.builtin.common.param_discovery import (
    WORDLIST_PATH,
    derived_names,
    fingerprint,
    names_in_error,
    reflected,
    scrub_forms,
    signals,
    valid_name,
    volatile_mask,
    wordlist_digest,
)
from base_harness.tools.builtin.oracle.baseline import BaselineRequest, resolve_baseline
from base_harness.tools.builtin.oracle.catalog import ORACLE_KINDS
from base_harness.tools.builtin.sqli.sqlmap import _resolve_request
from base_harness.tools.transactions import TransactionStore
from base_harness.types import PolicyDecision, ToolCall, ToolContext, ToolOutput, ToolStatus

BASE = "h1"
CALL = "pd1"
REPO = Path(__file__).resolve().parents[1]
NOISE_KEYS = ("ts", "requestId")

# --------------------------------------------------------------------------- target scripts


def _json(document: Any, status: int = 200, **headers: str):
    return status, {"Content-Type": "application/json", **headers}, json.dumps(document)


def items_app(*, hidden: frozenset[str] = frozenset({"category"}), strict: bool = False,
              known: frozenset[str] = frozenset({"page"})):
    """GET /api/items: two items in random order, a timestamp and a request id (noise).
    `category` keeps only the first item (a stable value changes); `fields` drops the
    `name` member (the shape changes); `X-Forwarded-Host` changes `host`. With `strict`,
    any query name outside `known` | `hidden` is a 400."""

    def app(request: dict[str, Any]):
        names = {name for name, _ in request["query"]}
        if strict and names - known - hidden:
            return _json({"error": "unknown parameter"}, 400)
        items = [{"id": 1, "name": "alpha"}, {"id": 2, "name": "beta"}]
        if "category" in hidden and "category" in names:
            items = items[:1]
        if "fields" in hidden and "fields" in names:
            items = [{"id": item["id"]} for item in items]
        random.shuffle(items)
        host = "shop.test"
        if "x-forwarded-host" in hidden and "x-forwarded-host" in request["headers"]:
            host = "forwarded"
        if "x-debug" in hidden and "x-debug" in request["headers"]:
            host = "debug"
        return _json({"items": items, "host": host, "ts": time.time_ns(),
                      "requestId": uuid.uuid4().hex})

    return app


class Rig:
    """One worker, a recorded baseline and both tools over a real guard."""

    def __init__(
        self,
        target: Target,
        *,
        store: TransactionStore | None = None,
        require_permissions: bool = False,
        approvals: tuple[Approval, ...] = (),
        allowed_hosts: tuple[str, ...] | None = None,
        auth_store: AuthContextStore | None = None,
        url_check=None,
        bola_read_gate=None,
        limits: ToolLimits | None = None,
        get_grant: int | None = 200,
        proxy=None,
        routing_headers: bool = False,
        extra_secrets=None,
    ) -> None:
        self.target = target
        self.store = store if store is not None else TransactionStore()
        self.limits = limits or ToolLimits()
        self.auth_store = auth_store
        self.guard = DefaultPolicyGuard(
            PolicyConfig(
                allowed_hosts=allowed_hosts if allowed_hosts is not None
                else (f"127.0.0.1:{target.port}",),
                approvals=approvals,
            ),
            require_http_permissions=require_permissions,
        )
        self.intents: dict[str, str] = {}
        self.guard.set_worker_intent_resolver(self.intents.get)
        if get_grant is not None:
            # The worker's http_request GET grant every probe spends (fail-closed without one).
            self.guard.grant_approval(Approval(
                "APR-get", "http_request", "GET", target.url + "/*", max_calls=get_grant))
        self.http = {spec.name: spec for spec in http_tools(
            self.store, self.limits, auth_store=auth_store)}
        self.authorized: list[tuple[str, str, PolicyDecision]] = []

        def authorize_for(spec):
            def authorize(method: str, url: str, worker_run_id: str) -> PolicyDecision:
                decision = self.guard.check(
                    spec, {"method": method, "url": url}, worker_run_id=worker_run_id)
                self.authorized.append((method, url, decision))
                return decision
            return authorize

        self.get_tool = param_discover_tool(
            self.store, self.limits, authorize=authorize_for(self.http["http_request"]),
            auth_store=auth_store, url_check=url_check, bola_read_gate=bola_read_gate,
            proxy=proxy, routing_headers=routing_headers, extra_secrets=extra_secrets,
        )
        self.post_tool = param_discover_post_tool(
            self.store, self.limits, authorize=authorize_for(self.http["http_send"]),
            auth_store=auth_store, bola_read_gate=bola_read_gate, proxy=proxy,
            extra_secrets=extra_secrets,
        )
        self.registry = ToolRegistry()
        for spec in (*self.http.values(), self.get_tool, self.post_tool):
            self.registry.register(spec)
        self.executor = DefaultToolExecutor(self.registry, self.guard, ToolLimits(timeout_s=60))

    def record(self, path: str, *, call_id: str = BASE, worker: str = WORKER,
               method: str = "GET", body: str | None = None,
               headers: dict[str, str] | None = None, auth_context_id: str | None = None):
        request: dict[str, Any] = {
            "method": method, "url": self.target.url + path,
            "headers": headers or {"Accept": "application/json"},
        }
        if auth_context_id is not None:
            request["auth_context_id"] = auth_context_id
        return send_recorded(
            request, body, ToolContext(worker, call_id, timeout_s=5.0),
            store=self.store, limits=self.limits, transport=None, proxy=None,
            auth_store=self.auth_store,
        )

    def call(self, tool: str = "param_discover", *, call_id: str = CALL, worker: str = WORKER,
             timeout_s: float = 60.0, **arguments: Any) -> ToolOutput:
        spec = self.get_tool if tool == "param_discover" else self.post_tool
        defaults: dict[str, Any] = {"baseline_transaction_id": BASE}
        if tool != "param_discover":
            defaults["repeat_safe"] = True
        output = spec.handler({**defaults, **arguments},
                              ToolContext(worker, call_id, timeout_s=timeout_s))
        assert isinstance(output, ToolOutput)
        return output

    def execute(self, name: str, arguments: dict[str, Any], *, call_id: str = CALL,
                worker: str = WORKER):
        return self.executor.execute(
            ToolCall(call_id, name, arguments), ToolContext(worker, call_id, timeout_s=60.0))


def _doc(output: ToolOutput) -> dict[str, Any]:
    assert not output.is_error, output.content
    return json.loads(output.content)


def _names(document: dict[str, Any]) -> list[str]:
    return [item["name"] for item in document["parameters"]]


def _since(target: Target, before: int) -> list[dict[str, Any]]:
    return target.requests[before:]


# --------------------------------------------------------------------------- core (C1-C4)


def _record(body: str, *, status: int = 200, headers=None, truncated=False):
    return {"response": {
        "status": status,
        "headers": [{"name": "Content-Type", "value": "application/json"}, *(headers or [])],
        "body": {"text": body, "truncated": truncated},
    }}


def test_c1_timestamp_request_id_and_array_order_give_no_signal() -> None:
    def body(order, ts, rid):
        return json.dumps({"items": [{"id": i} for i in order], "ts": ts, "requestId": rid})

    samples = [fingerprint(_record(body([1, 2], 1, "a"))),
               fingerprint(_record(body([2, 1], 2, "b")))]
    mask = volatile_mask(samples)
    probe = fingerprint(_record(body([2, 1], 3, "c")))
    assert signals(samples[0], probe, mask) == ()
    # Paired: a stable value that changes is a signal.
    changed = fingerprint(_record(body([1], 4, "d")))
    assert [s.name for s in signals(samples[0], changed, mask)] == ["json_value_change"]


def test_c2_a_page_echoing_its_query_gives_no_compared_signal_but_a_reflection() -> None:
    def page(query: str):
        return {"response": {"status": 200,
                             "headers": [{"name": "Content-Type", "value": "text/html"}],
                             "body": {"text": (f"<h1>Shop</h1>\n<a href='?{query}'>next</a>"
                                                   "\n<p>ok</p>"),
                                      "truncated": False}}}

    canaries = {"sort": "pd0123456789"}
    scrub = scrub_forms(canaries.values())
    reference = fingerprint(page("page=2"), scrub)
    mask = volatile_mask([reference, fingerprint(page("page=2"), scrub)])
    probe_record = page("page=2&sort=pd0123456789")
    assert signals(reference, fingerprint(probe_record, scrub), mask) == ()
    assert reflected(probe_record, canaries) == {"sort": "body"}
    # Paired: a missing stable line is a body change.
    gone = {"response": {**page("page=2")["response"],
                         "body": {"text": "<h1>Shop</h1>", "truncated": False}}}
    assert [s.name for s in signals(reference, fingerprint(gone, scrub), mask)] == ["body_change"]


# The generic public names the coordinator approved for the built-in list (decision 2).
# Editing the wordlist means editing this set, in review.
APPROVED_GENERIC = frozenset("""
id ids q query search keyword filter fields include expand sort sortBy order orderBy dir
limit offset page size pageSize per_page count cursor start end from to date type category status
mode view format lang locale region currency template debug verbose preview export version callback
next returnUrl redirect target url file path name action source ref userId
title description comment message note memo tags priority amount quantity email phone
role admin permissions verified
X-Forwarded-For X-Forwarded-Host X-Original-URL X-Rewrite-URL X-Debug
""".split())  # noqa: SIM905


def test_c3_wordlist_is_pinned_generic_and_valid() -> None:
    document = json.loads(WORDLIST_PATH.read_text(encoding="utf-8"))
    assert document["sha256"] == wordlist_digest(document)
    assert "Arjun" in document["source"] and "SecLists" in document["source"]
    assert len(document["query"]) <= 60 and len(document["body"]) <= 30
    names = [*document["query"], *document["body"], *document["privilege"], *document["headers"]]
    assert all(valid_name(name) for name in names)
    assert set(names) <= APPROVED_GENERIC
    assert document["headers"] == [
        "X-Forwarded-For", "X-Forwarded-Host", "X-Original-URL", "X-Rewrite-URL", "X-Debug"]
    # No lab-specific name (the benchmark's region header, its prefixed report id), and none of
    # the names found in neither public source list (review M1).
    lowered = {name.lower() for name in names}
    assert "x-preferred-region" not in lowered and "myreportid" not in lowered
    assert not {"groupby", "reportid", "accountid", "isadmin", "administrator",
                "ownerid"} & lowered


def test_c4_derived_names() -> None:
    assert derived_names({"myReportId": 1}) == ("myReportId", "reportId", "report")
    assert derived_names({"password": "x", "token": "y"}) == ()
    assert derived_names([{"userId": 1}]) == ("userId", "user")


# --------------------------------------------------------------------------- Track A


def test_a1_one_wordlist_name_is_found_confirmed_and_recorded_clean() -> None:
    with Target(items_app()) as target:
        rig = Rig(target)
        rig.record("/api/items?page=1")
        before = len(target.requests)
        document = _doc(rig.call(max_requests=30))
        sent = _since(target, before)
        assert _names(document) == ["category"]
        found = document["parameters"][0]
        assert found["confirmed"] and found["source"] == "wordlist"
        assert found["signal"] == "json_value_change" and "/items/*/id" in found["paths"]
        assert document["requests_sent"] == len(sent) <= 30
        clean = rig.store.get(WORKER, found["clean_transaction_id"])
        assert clean["producer_call_id"] == CALL
        pairs = [(q["name"], q["value"]) for q in clean["request"]["query"]]
        assert pairs[0] == ("page", "1") and len(pairs) == 2 and pairs[1][0] == "category"
        assert found["url"] == clean["request"]["url"]
        assert document["unstable"] == [] and document["unresolved"] == []


def test_a2_no_hidden_parameter_and_noisy_fields_give_nothing() -> None:
    with Target(items_app(hidden=frozenset())) as target:
        rig = Rig(target)
        rig.record("/api/items?page=1")
        document = _doc(rig.call(max_requests=30))
        assert document["parameters"] == [] and document["unstable"] == []
        assert document["complete"] is True and document["stopped"] == ""
        assert document["untested"] == []


def test_a3_two_reactive_names_in_one_batch_are_both_isolated() -> None:
    with Target(items_app(hidden=frozenset({"category", "fields"}))) as target:
        rig = Rig(target)
        rig.record("/api/items?page=1")
        document = _doc(rig.call(wordlist="none", max_requests=30, extra_candidates=[
            "alpha1", "category", "alpha2", "alpha3", "fields", "alpha4"]))
        assert sorted(_names(document)) == ["category", "fields"]
        by_name = {item["name"]: item for item in document["parameters"]}
        assert by_name["fields"]["signal"] == "json_shape_change"
        assert all(item["source"] == "caller" for item in document["parameters"])
        assert document["complete"] is True


def test_a4_strict_target_is_probed_one_name_at_a_time() -> None:
    with Target(items_app(strict=True)) as target:
        rig = Rig(target)
        rig.record("/api/items?page=1")
        before = len(target.requests)
        document = _doc(rig.call(wordlist="none", max_requests=8, extra_candidates=[
            "category", "bogus1", "bogus2", "bogus3", "bogus4", "bogus5"]))
        assert document["mode"] == "strict"
        assert _names(document) == ["category"]
        assert document["parameters"][0]["signal"] == "status_change"
        assert document["complete"] is False and document["stopped"] == "MAX_REQUESTS"
        # R1, R2, the 3-name control, the 1-name control; category, its revalidation and its
        # repeat; bogus1. Caller names come first, then names derived from the baseline's JSON
        # keys (wordlist off).
        assert document["untested"][:4] == ["bogus2", "bogus3", "bogus4", "bogus5"]
        assert set(document["untested"][4:]) <= {"items", "host", "ts", "requestId", "request",
                                                 "id", "name"}
        probes = _since(target, before)[3:]
        assert all(len(request["query"]) == 2 for request in probes)


def _grant(rig: Rig, tool: str, method: str, path: str, max_calls: int, intent: str = ""):
    rig.guard.grant_approval(
        Approval(f"APR-{tool}-{max_calls}", tool, method, rig.target.url + path,
                 max_calls=max_calls),
        intent_id=intent,
    )


def test_a5_each_probe_spends_one_call_of_the_http_request_grant() -> None:
    with Target(items_app()) as target:
        rig = Rig(target, require_permissions=True, get_grant=None)
        rig.record("/api/items?page=1")
        _grant(rig, "http_request", "GET", "/api/items", 6)
        before = len(target.requests)
        result = rig.execute("param_discover", {"baseline_transaction_id": BASE,
                                                "max_requests": 30})
        assert result.status is ToolStatus.OK, result.content
        document = json.loads(result.content)
        assert len(_since(target, before)) == 6 == document["requests_sent"]
        assert document["approval_calls_spent"] == 6
        assert document["stopped"] == "PERMISSION_BUDGET_EXHAUSTED"
        assert result.approval_ref == "APR-http_request-6" and result.approval_remaining == 0
        # The grant really was spent: a direct http_request on the same path is denied.
        direct = rig.execute("http_request", {"method": "GET",
                                              "url": target.url + "/api/items?page=1"},
                             call_id="direct")
        assert direct.status is ToolStatus.BLOCKED
        assert "PERMISSION_BUDGET_EXHAUSTED" in direct.content


def test_a5_allowed_pair_with_a_large_grant_completes() -> None:
    with Target(items_app()) as target:
        rig = Rig(target, require_permissions=True, get_grant=None)
        rig.record("/api/items?page=1")
        _grant(rig, "http_request", "GET", "/api/items", 30)
        result = rig.execute("param_discover", {"baseline_transaction_id": BASE,
                                                "max_requests": 30})
        document = json.loads(result.content)
        assert _names(document) == ["category"]
        assert document["stopped"] == "" and document["complete"] is True
        assert result.approval_remaining == 30 - document["requests_sent"]


def test_a6_without_a_grant_nothing_is_sent_and_the_call_is_blocked() -> None:
    with Target(items_app()) as target:
        rig = Rig(target, require_permissions=True, get_grant=None)
        rig.record("/api/items?page=1")
        before = len(target.requests)
        result = rig.execute("param_discover", {"baseline_transaction_id": BASE})
        assert result.status is ToolStatus.BLOCKED
        assert "PERMISSION_NOT_GRANTED" in result.content
        assert _since(target, before) == []


def test_a7_a_grant_of_another_intent_is_not_used() -> None:
    with Target(items_app()) as target:
        rig = Rig(target, require_permissions=True, get_grant=None)
        rig.record("/api/items?page=1")
        _grant(rig, "http_request", "GET", "/api/items", 30, intent="intent-other")
        rig.intents[WORKER] = "intent-mine"
        before = len(target.requests)
        result = rig.execute("param_discover", {"baseline_transaction_id": BASE})
        assert result.status is ToolStatus.BLOCKED
        assert "PERMISSION_OTHER_INTENT" in result.content
        assert _since(target, before) == []
        # Paired allow: the worker of that intent may use it.
        rig.intents[WORKER] = "intent-other"
        assert rig.execute("param_discover", {"baseline_transaction_id": BASE},
                           call_id="pd2").status is ToolStatus.OK


def test_a8_a_baseline_outside_the_allowed_hosts_sends_nothing() -> None:
    with Target(items_app()) as target:
        rig = Rig(target, allowed_hosts=("elsewhere.test",))
        rig.record("/api/items?page=1")
        before = len(target.requests)
        result = rig.execute("param_discover", {"baseline_transaction_id": BASE})
        assert result.status is ToolStatus.BLOCKED
        assert _since(target, before) == []


TOKEN_X = "Bearer acct-x-token-0123456789"


def _auth(target: Target) -> AuthContextStore:
    auth = AuthContextStore()
    auth.register("acct-x-ctx", operator_static=True, origin=target.url,
                  headers={"Authorization": TOKEN_X})
    auth.register("acct-y-ctx", operator_static=True, origin=target.url,
                  headers={"Authorization": "Bearer acct-y-token-9876543210"})
    return auth


def _refused(rig: Rig, call_id: str, code: str, **arguments) -> None:
    before = len(rig.target.requests)
    output = rig.call(call_id=call_id, **arguments)
    assert output.is_error and output.content.startswith(code + ": "), output.content
    assert "acct-x-ctx" not in output.content
    assert _since(rig.target, before) == [] and rig.authorized == []


def test_a9_an_authenticated_baseline_is_probed_only_with_its_own_context() -> None:
    with Target(items_app()) as target:
        auth = _auth(target)
        rig = Rig(target, auth_store=auth)
        rig.record("/api/items?page=1", auth_context_id="acct-x-ctx")
        _refused(rig, "omitted", "AUTH_CONTEXT_UNAVAILABLE")
        _refused(rig, "other", "AUTH_CONTEXT_UNAVAILABLE", auth_context_id="acct-y-ctx")
        before = len(target.requests)
        document = _doc(rig.call(auth_context_id="acct-x-ctx", max_requests=30))
        assert _names(document) == ["category"]
        sent = _since(target, before)
        assert sent and all(r["headers"].get("authorization") == TOKEN_X for r in sent)
        text = json.dumps(document)
        assert "acct-x-token" not in text and "acct-x-ctx" not in text
        public = json.dumps(rig.store.record(WORKER, document["parameters"][0][
            "clean_transaction_id"]))
        assert "acct-x-token" not in public
        auth.invalidate("acct-x-ctx")
        rig.authorized.clear()
        _refused(rig, "invalidated", "AUTH_CONTEXT_UNAVAILABLE", auth_context_id="acct-x-ctx")


def test_a9_a_baseline_with_credential_headers_needs_an_auth_context() -> None:
    with Target(items_app()) as target:
        rig = Rig(target, auth_store=_auth(target))
        rig.record("/api/items?page=1",
                   headers={"Accept": "application/json", "Cookie": "sid=s3cr3t-cookie-value"})
        _refused(rig, "no-context", "BASELINE_CREDENTIALS_REQUIRED")


def test_a10_another_workers_baseline_is_probed_through_its_reference() -> None:
    from base_harness.traffic import TrafficStore

    def allow(_url):
        return True, ""

    with Target(items_app()) as target:
        auth = _auth(target)
        shared = TransactionStore(durable_sink=TrafficStore(":memory:"))
        rig = Rig(target, store=shared, auth_store=auth)
        with shared.worker_binding("w-src", "run-1", "intent-src", allow):
            rig.record("/api/items?page=1", worker="w-src", auth_context_id="acct-x-ctx")
            rig.record("/api/items?page=1&access_token=tok-9f8e7d6c5b4a", worker="w-src",
                       call_id="tokened")
        shared.discard("w-src")
        with shared.worker_binding("w-2", "run-1", "intent-2", allow):
            _refused(rig, "other-account", "AUTH_CONTEXT_UNAVAILABLE", worker="w-2",
                     source_worker_run_id="w-src", auth_context_id="acct-y-ctx")
            _refused(rig, "omitted", "AUTH_CONTEXT_UNAVAILABLE", worker="w-2",
                     source_worker_run_id="w-src")
            before = len(target.requests)
            output = rig.call(worker="w-2", call_id="masked", baseline_transaction_id="tokened",
                              source_worker_run_id="w-src")
            assert output.is_error and output.content.startswith("BASELINE_NOT_REPLAYABLE")
            assert _since(target, before) == []
            document = _doc(rig.call(worker="w-2", source_worker_run_id="w-src",
                                     auth_context_id="acct-x-ctx", max_requests=30))
            assert _names(document) == ["category"]
            assert document["worker_run_id"] == "w-2"
            assert shared.get("w-2", document["parameters"][0]["clean_transaction_id"])


@pytest.mark.parametrize(("recorded", "now", "code"), [
    (200, 404, "BASELINE_DRIFT"),
    (401, 401, "BASELINE_BLOCKED"),
    (500, 500, "BASELINE_BLOCKED"),
])
def test_a11_drifted_or_blocked_baselines_send_only_the_replay(recorded, now, code) -> None:
    state = {"status": recorded}

    def app(request):
        return _json({"ok": True}, state["status"])

    with Target(app) as target:
        rig = Rig(target)
        rig.record("/api/items?page=1")
        state["status"] = now
        before = len(target.requests)
        document = _doc(rig.call())
        assert document["stopped"] == code and document["parameters"] == []
        assert len(_since(target, before)) == 1 == document["requests_sent"]


def test_a12_header_candidates_go_one_per_request_with_a_cache_buster() -> None:
    probed = {"x-forwarded-for", "x-debug"}
    routing = {"x-forwarded-host", "x-original-url", "x-rewrite-url"}
    with Target(items_app(hidden=frozenset({"x-debug"}))) as target:
        rig = Rig(target)
        rig.record("/api/items?page=1")
        before = len(target.requests)
        document = _doc(rig.call(wordlist="none", probe_headers=True, max_requests=30))
        assert _names(document) == ["X-Debug"]
        found = document["parameters"][0]
        assert found["location"] == "header" and found["usable_as_oracle_baseline"] is False
        sent = _since(target, before)
        probes = [r for r in sent if probed & set(r["headers"])]
        assert len(probes) >= 2
        for request in probes:
            assert len(probed & set(request["headers"])) == 1
            assert len(request["query"]) == 2 and request["query"][1][0].startswith("zq")
        # Routing override headers are never probed by default (path-restricted grants).
        assert not any(routing & set(r["headers"]) for r in sent)


def test_a12_routing_headers_only_when_the_composition_root_allows_them() -> None:
    with Target(items_app(hidden=frozenset({"x-forwarded-host"}))) as target:
        rig = Rig(target, routing_headers=True)
        rig.record("/api/items?page=1")
        document = _doc(rig.call(wordlist="none", probe_headers=True, max_requests=30))
        assert _names(document) == ["X-Forwarded-Host"]


def test_a13_a_bola_read_claim_or_the_xss_exact_get_scope_sends_nothing() -> None:
    class Claimed:
        def claim_for(self, _run_id):
            return object()

    with Target(items_app()) as target:
        rig = Rig(target, bola_read_gate=Claimed())
        rig.record("/api/items?page=1")
        _refused(rig, "bola", "BOLA_READ_CLAIM_ACTIVE")
    with Target(items_app()) as target:
        exact = target.url + "/api/items?page=1"
        rig = Rig(target, url_check=lambda url: url == exact)
        rig.record("/api/items?page=1")
        _refused(rig, "xss", "OUT_OF_SCOPE")


def test_a14_the_clean_record_is_a_baseline_for_sqlmap_and_the_oracle() -> None:
    with Target(items_app()) as target:
        rig = Rig(target)
        rig.record("/api/items?page=1")
        found = _doc(rig.call(max_requests=30))["parameters"][0]
        clean, name = found["clean_transaction_id"], found["name"]
        context = ToolContext(WORKER, "next", timeout_s=5.0)
        resolved = _resolve_request(
            rig.store, {"baseline_call_id": clean, "parameter": name, "technique": "boolean"},
            context)
        assert resolved["url"] == found["url"] and resolved["method"] == "GET"
        baseline = resolve_baseline(
            rig.store, context, {"baseline_call_id": clean, "target_param": name},
            ORACLE_KINDS["reflection"], approval_url=target.url + "/api/*")
        assert isinstance(baseline, BaselineRequest)
        assert baseline.value_of(name) is not None


# --------------------------------------------------------------------------- Track B


def profile_app(*, hidden: frozenset[str] = frozenset({"note"})):
    """POST /api/profile: echoes the known fields it stores; `note` is stored and echoed when
    it is hidden. Noise: a timestamp."""

    def app(request: dict[str, Any]):
        if request["method"] != "POST":
            return _json({"error": "method"}, 405)
        fields = request["fields"]
        saved = {"name": fields.get("name", "")}
        for key in hidden:
            if key in fields:
                saved[key] = fields[key]
        return _json({"ok": True, "profile": saved, "ts": time.time_ns()})

    return app


def _post_grant(target: Target, max_calls: int) -> tuple[Approval, ...]:
    return (Approval("APR-send", "http_send", "POST", target.url + "/api/profile",
                     max_calls=max_calls),)


def _received_keys(requests: list[dict[str, Any]]) -> set[str]:
    return {key for request in requests for key in request["fields"]}


def test_b1_posts_spend_the_http_send_grant_and_none_leave_without_it() -> None:
    with Target(profile_app()) as target:
        rig = Rig(target)
        rig.record("/api/profile", method="POST", body='{"name":"alice"}',
                   headers={"Content-Type": "application/json"})
        before = len(target.requests)
        result = rig.execute("param_discover_post", {
            "baseline_transaction_id": BASE, "location": "json_body", "repeat_safe": True})
        assert result.status is ToolStatus.BLOCKED and _since(target, before) == []
    with Target(profile_app()) as target:
        rig = Rig(target, approvals=_post_grant(target, 4))
        rig.record("/api/profile", method="POST", body='{"name":"alice"}',
                   headers={"Content-Type": "application/json"})
        before = len(target.requests)
        result = rig.execute("param_discover_post", {
            "baseline_transaction_id": BASE, "location": "json_body", "max_requests": 10,
            "repeat_safe": True})
        document = json.loads(result.content)
        assert len(_since(target, before)) == 4 == document["requests_sent"]
        assert document["approval_calls_spent"] == 4 and result.approval_ref == "APR-send"
        assert document["stopped"] == "PERMISSION_BUDGET_EXHAUSTED"


def test_b2_an_echoed_extra_json_field_is_found_and_privilege_keys_need_opt_in() -> None:
    with Target(profile_app()) as target:
        rig = Rig(target, approvals=_post_grant(target, 40))
        rig.record("/api/profile", method="POST", body='{"name":"alice"}',
                   headers={"Content-Type": "application/json"})
        before = len(target.requests)
        document = _doc(rig.call("param_discover_post", location="json_body", wordlist="none",
                                 extra_candidates=["title", "note", "role"], max_requests=10))
        assert _names(document) == ["note"]
        assert document["parameters"][0]["signals"][-1] == "reflection"
        assert "role" not in _received_keys(_since(target, before))
        clean = rig.store.get(WORKER, document["parameters"][0]["clean_transaction_id"])
        sent_body = json.loads(clean["request"]["body"]["text"])
        assert list(sent_body) == ["name", "note"]
        # Opt in: the privilege key is sent and a reaction to it is marked for review.
        target.app = profile_app(hidden=frozenset({"role"}))
        before = len(target.requests)
        document = _doc(rig.call("param_discover_post", call_id="pd2", location="json_body",
                                 wordlist="none", extra_candidates=["role"],
                                 include_privilege_keys=True, max_requests=10))
        assert "role" in _received_keys(_since(target, before))
        assert document["parameters"][0]["risk"] == "privilege_field"
        assert document["parameters"][0]["evidence_class"] == "REVIEW"


def test_b2_form_body_field_is_found() -> None:
    with Target(profile_app()) as target:
        rig = Rig(target, approvals=_post_grant(target, 40))
        rig.record("/api/profile", method="POST", body="name=alice",
                   headers={"Content-Type": "application/x-www-form-urlencoded"})
        document = _doc(rig.call("param_discover_post", location="form_body", wordlist="none",
                                 extra_candidates=["title", "note"], max_requests=10))
        assert _names(document) == ["note"]


def test_b3_a_target_without_extra_field_handling_gives_nothing() -> None:
    with Target(profile_app(hidden=frozenset())) as target:
        rig = Rig(target, approvals=_post_grant(target, 40))
        rig.record("/api/profile", method="POST", body='{"name":"alice"}',
                   headers={"Content-Type": "application/json"})
        document = _doc(rig.call("param_discover_post", location="json_body", max_requests=10))
        assert document["parameters"] == [] and document["unstable"] == []


@pytest.mark.parametrize(("path", "body", "code"), [
    ("/api/profile?x=1", '{"name":"alice"}', "BASELINE_BODY_UNSUPPORTED"),
    ("/api/profile", '{"name":{"first":"a"}}', "BASELINE_BODY_UNSUPPORTED"),
    ("/api/profile", '{"name":"alice","password":"hunter2-pass"}', "BASELINE_NOT_REPLAYABLE"),
    ("/api/profile", "TRUNCATED", "BASELINE_BODY_UNSUPPORTED"),
])
def test_b4_unsafe_post_baselines_are_refused_before_any_post(path, body, code) -> None:
    with Target(profile_app()) as target:
        rig = Rig(target, approvals=_post_grant(target, 40))
        rig.record(path, method="POST", body='{"name":"alice"}' if body == "TRUNCATED" else body,
                   headers={"Content-Type": "application/json"})
        if body == "TRUNCATED":
            rig.store.get(WORKER, BASE)["request"]["body"]["truncated"] = True
        before = len(target.requests)
        output = rig.call("param_discover_post", location="json_body")
        assert output.is_error and output.content.startswith(code), output.content
        assert _since(target, before) == [] and rig.authorized == []


def test_b5_a_post_that_times_out_ends_the_call(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pd_module, "_UPSTREAM_TIMEOUT_S", 0.5)
    release = threading.Event()

    def app(request):
        if any(key.startswith("zq") for key in request["fields"]):
            release.wait(3)  # the junk control hangs
        return profile_app()(request)

    with Target(app) as target:
        rig = Rig(target, approvals=_post_grant(target, 40))
        rig.record("/api/profile", method="POST", body='{"name":"alice"}',
                   headers={"Content-Type": "application/json"})
        before = len(target.requests)
        document = _doc(rig.call("param_discover_post", location="json_body", max_requests=10))
        release.set()
        assert document["stopped"] == "WRITE_INDETERMINATE"
        assert document["requests_sent"] == 2
        time.sleep(0.2)
        assert len(_since(target, before)) == 2


def test_b_a_post_baseline_sent_with_an_auth_context_needs_that_context() -> None:
    with Target(profile_app()) as target:
        auth = _auth(target)
        rig = Rig(target, approvals=_post_grant(target, 40), auth_store=auth)
        rig.record("/api/profile", method="POST", body='{"name":"alice"}',
                   headers={"Content-Type": "application/json"}, auth_context_id="acct-x-ctx")
        for call_id, arguments in (("none", {}), ("other", {"auth_context_id": "acct-y-ctx"})):
            before = len(target.requests)
            output = rig.call("param_discover_post", call_id=call_id, location="json_body",
                              **arguments)
            assert output.content.startswith("AUTH_CONTEXT_UNAVAILABLE")
            assert _since(target, before) == []
        document = _doc(rig.call("param_discover_post", location="json_body", wordlist="none",
                                 extra_candidates=["note"], auth_context_id="acct-x-ctx"))
        assert _names(document) == ["note"]


# --------------------------------------------------------------------------- wiring


def _authorize_factory(spec):
    return lambda method, url, worker_run_id: PolicyDecision.allow()


def test_w1_default_tools_registers_both_only_with_the_authorize_factory() -> None:
    store = TransactionStore()
    without = {spec.name for spec in default_tools(store, ToolLimits())}
    assert not {"param_discover", "param_discover_post"} & without
    seen: list[str] = []

    def factory(spec):
        seen.append(spec.name)
        return _authorize_factory(spec)

    specs = {spec.name: spec for spec in default_tools(
        store, ToolLimits(), param_discover_authorize_for=factory)}
    assert {"param_discover", "param_discover_post"} <= set(specs)
    assert seen == ["http_request", "http_send"]
    for name in ("param_discover", "param_discover_post"):
        spec = specs[name]
        assert (spec.mutating, spec.url_params, spec.self_authorizing) == (False, (), True)


def test_w2_only_the_general_profile_receives_the_tools() -> None:
    from base_harness import worker_profiles
    from base_harness.app import _task_tooling

    registry = ToolRegistry()
    registry.register_all(default_tools(
        TransactionStore(), ToolLimits(), auth_store=AuthContextStore(),
        param_discover_authorize_for=_authorize_factory))
    snapshot = worker_profiles.load_snapshot()
    executor = DefaultToolExecutor(
        registry, DefaultPolicyGuard(PolicyConfig(allowed_hosts=("t.test",))), ToolLimits())

    def names(profile_id: str) -> list[str]:
        catalog, _ = _task_tooling(snapshot, snapshot.profiles[profile_id], (), 5, registry,
                                   executor, derive_from_profile=True)
        return catalog.names()

    assert {"param_discover", "param_discover_post"} <= set(names("general"))
    for profile_id in ("pentest_oracle", "bola_idor", "xss_proof"):
        if profile_id in snapshot.profiles:
            assert not {"param_discover", "param_discover_post"} & set(names(profile_id))

# --------------------------------------------------------------------------- review fixes


def _after(app, start: int, replacement):
    """`app` until `start` requests have been served after arm(); then `replacement`."""
    state = {"armed": False, "count": 0}

    def wrapped(request):
        if state["armed"]:
            state["count"] += 1
            if state["count"] >= start:
                return replacement(request)
        return app(request)

    wrapped.arm = lambda: state.update(armed=True)  # type: ignore[attr-defined]
    return wrapped


@pytest.mark.parametrize("status", [429, 401])
def test_h1_a_mid_scan_rate_limit_or_auth_expiry_confirms_nothing(status) -> None:
    app = _after(items_app(hidden=frozenset()), 5,
                 lambda _request: _json({"error": "stop"}, status))
    with Target(app) as target:
        rig = Rig(target)
        rig.record("/api/items?page=1")
        app.arm()
        document = _doc(rig.call(max_requests=30))
        assert document["stopped"] == "BASELINE_BLOCKED"
        assert document["parameters"] == [] and document["unstable"] == []
        assert document["complete"] is False


def test_h1_a_mid_scan_body_drift_confirms_nothing() -> None:
    def drifted(request):
        return _json({"items": [{"id": 3, "name": "gamma"}], "host": "shop.test",
                      "ts": time.time_ns(), "requestId": uuid.uuid4().hex})

    app = _after(items_app(hidden=frozenset()), 5, drifted)
    with Target(app) as target:
        rig = Rig(target)
        rig.record("/api/items?page=1")
        app.arm()
        document = _doc(rig.call(max_requests=30))
        assert document["stopped"] == "BASELINE_DRIFT"
        assert document["parameters"] == [] and document["unstable"] == []


def _pydantic_422(location: str, names: set[str]):
    return _json({"detail": [
        {"loc": [location, name], "msg": "extra fields not permitted",
         "type": "value_error.extra"} for name in sorted(names)]}, 422)


def test_h2_a_strict_get_target_naming_the_rejected_parameter_gives_no_false_positive() -> None:
    def app(request):
        unknown = {name for name, _ in request["query"]} - {"page", "category"}
        if unknown:
            return _pydantic_422("query", unknown)
        return items_app()(request)

    with Target(app) as target:
        rig = Rig(target)
        rig.record("/api/items?page=1")
        document = _doc(rig.call(extra_candidates=["category"], max_requests=30))
        assert document["mode"] == "strict"
        assert _names(document) == ["category"]
        assert document["unstable"] == [] and document["unresolved"] == []


def test_h2_a_strict_post_target_naming_the_rejected_field_gives_no_false_positive() -> None:
    def app(request):
        unknown = set(request["fields"]) - {"name", "note"}
        if unknown:
            return _pydantic_422("body", unknown)
        return profile_app()(request)

    with Target(app) as target:
        rig = Rig(target, approvals=_post_grant(target, 40))
        rig.record("/api/profile", method="POST", body='{"name":"alice"}',
                   headers={"Content-Type": "application/json"})
        document = _doc(rig.call("param_discover_post", location="json_body",
                                 extra_candidates=["title", "note"], max_requests=10))
        assert document["mode"] == "strict"
        assert _names(document) == ["note"]
        assert document["unstable"] == [] and document["unresolved"] == []


def test_h2_a_redirect_that_keeps_the_query_string_gives_no_false_positive() -> None:
    def app(request):
        query = urlencode(request["query"], quote_via=quote, safe="")
        return 302, {"Content-Type": "text/html", "Location": f"/api/go/?{query}"}, ""

    with Target(app) as target:
        rig = Rig(target)
        rig.record("/api/go?page=1")
        document = _doc(rig.call(wordlist="none", probe_headers=True, max_requests=30,
                                 extra_candidates=["alpha1", "alpha2", "alpha3"]))
        assert document["mode"] == "strict"
        assert document["parameters"] == [] and document["unstable"] == []
        assert document["complete"] is True


def test_m2_field_named_in_error_matches_whole_tokens_in_string_values_only() -> None:
    envelope = json.dumps({"message": "bad request", "type": "error"})
    assert names_in_error(envelope, ["message", "type", "ess"]) == set()
    named = json.dumps({"detail": [{"loc": ["body", "note"], "msg": "notes not allowed"}]})
    assert names_in_error(named, ["note", "loc", "detail", "no"]) == {"note"}
    assert names_in_error("field note is unknown", ["note", "not"]) == {"note"}


def test_m3_a_baseline_that_changes_between_replays_is_unstable() -> None:
    app = _after(items_app(), 2, lambda _request: _json({"error": "gone"}, 404))
    with Target(app) as target:
        rig = Rig(target)
        rig.record("/api/items?page=1")
        app.arm()
        document = _doc(rig.call())
        assert document["stopped"] == "BASELINE_UNSTABLE"
        assert document["requests_sent"] == 2 and document["parameters"] == []


def test_m3_the_call_deadline_stops_probing() -> None:
    def slow(request):
        time.sleep(0.4)
        return items_app()(request)

    with Target(slow) as target:
        rig = Rig(target)
        rig.record("/api/items?page=1")
        before = len(target.requests)
        document = _doc(rig.call(max_requests=30, timeout_s=3.0))
        assert document["stopped"] == "DEADLINE"
        assert document["requests_sent"] == len(_since(target, before)) < 30


def test_b6_through_the_forward_proxy_the_two_ledgers_run_out_together(tmp_path) -> None:
    from base_harness.app import _proxy_policy
    from base_harness.traffic import HttpForwardProxy, TrafficStore

    with Target(profile_app()) as target, TrafficStore(tmp_path / "t.sqlite3") as traffic:
        url = target.url + "/api/profile"
        policy = PolicyConfig(allowed_hosts=(f"127.0.0.1:{target.port}",),
                              approvals=_post_grant(target, 4))
        proxy_guard = DefaultPolicyGuard(_proxy_policy(policy))
        with HttpForwardProxy(traffic, policy=policy, guard=proxy_guard) as proxy:
            rig = Rig(target, approvals=_post_grant(target, 4), proxy=proxy)
            rig.record("/api/profile", method="POST", body='{"name":"alice"}',
                       headers={"Content-Type": "application/json"})
            before = len(target.requests)
            document = _doc(rig.call("param_discover_post", location="json_body",
                                     max_requests=10))
            posts = [r for r in _since(target, before) if r["method"] == "POST"]
            assert len(posts) == 4 == document["requests_sent"]
            assert document["stopped"] == "PERMISSION_BUDGET_EXHAUSTED"
            assert not rig.guard.has_available_approval("http_send", "POST", url)
            assert not proxy_guard.has_available_approval("http_proxy", "POST", url)


def test_l1_a_confirmation_cut_off_by_the_budget_leaves_the_name_untested() -> None:
    with Target(items_app(strict=True)) as target:
        rig = Rig(target)
        rig.record("/api/items?page=1")
        # R1, R2, 3-name control, 1-name control, category alone: the revalidation is cut.
        document = _doc(rig.call(wordlist="none", max_requests=5,
                                 extra_candidates=["category", "bogus1"]))
        assert document["stopped"] == "MAX_REQUESTS"
        assert document["parameters"] == [] and document["unstable"] == []
        assert document["untested"][:2] == ["category", "bogus1"]


def test_l2_names_that_react_only_together_are_unresolved() -> None:
    def app(request):
        names = {name for name, _ in request["query"]}
        if {"alpha1", "alpha2"} <= names:
            return _json({"items": [], "host": "shop.test", "ts": time.time_ns(),
                          "requestId": uuid.uuid4().hex})
        return items_app(hidden=frozenset())(request)

    with Target(app) as target:
        rig = Rig(target)
        rig.record("/api/items?page=1")
        document = _doc(rig.call(wordlist="none", max_requests=30,
                                 extra_candidates=["alpha1", "alpha2"]))
        assert document["parameters"] == [] and document["unstable"] == []
        assert ["alpha1", "alpha2"] in document["unresolved"]


# --------------------------------------------------------------------------- security review


def test_s8_without_a_consumed_grant_nothing_is_sent() -> None:
    with Target(items_app()) as target:
        rig = Rig(target, get_grant=None)  # the guard would allow GETs without any grant
        rig.record("/api/items?page=1")
        before = len(target.requests)
        output = rig.call()
        assert output.is_error and output.content.startswith("PARAM_DISCOVER_GRANT_REQUIRED")
        assert _since(target, before) == []


def test_s9_the_grant_is_checked_on_the_canonical_wire_url() -> None:
    for grant, allowed in (("/api/x/*", False), ("/api/*", True)):
        with Target(items_app()) as target:
            rig = Rig(target, require_permissions=True, get_grant=None)
            rig.record("/api/x/../items?page=1")
            assert target.requests[-1]["path"] == "/api/items"  # the client resolved it
            _grant(rig, "http_request", "GET", grant, 30)
            before = len(target.requests)
            output = rig.call(max_requests=30)
            if allowed:
                assert _names(_doc(output)) == ["category"]
                assert all(r["path"] == "/api/items" for r in _since(target, before))
            else:
                assert output.is_error and output.policy_blocked
                assert "PERMISSION_NOT_GRANTED" in output.content
                assert _since(target, before) == []


def test_s10_reported_urls_hold_no_credential_value_in_any_encoding() -> None:
    secret = 's3cr3t value/+"1'
    with Target(items_app()) as target:
        rig = Rig(target, extra_secrets=lambda: (secret,))
        rig.record("/api/items?page=1&ref=" + quote(secret, safe="")
                   + "&api_key=sk-live-abcdef123456")
        output = rig.call(max_requests=30)
        document = _doc(output)
        assert _names(document) == ["category"]
        assert "api_key=" in document["parameters"][0]["url"]
        for form in (secret, quote(secret, safe=""), quote_plus(secret, safe=""),
                     json.dumps(secret)[1:-1], "sk-live-abcdef123456"):
            assert form not in output.content, form


def test_s11_canary_redraws_are_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pd_module, "canary", lambda *_args, **_kwargs: "pdcollide000")

    def app(request):
        return _json({"items": [], "note": "pdcollide000"})

    with Target(app) as target:
        rig = Rig(target)
        rig.record("/api/items?page=1")
        document = _doc(rig.call(wordlist="none", extra_candidates=["alpha1"]))
        assert document["stopped"] == "CANARY_COLLISION"
        assert document["requests_sent"] == 2


def test_s12_fingerprints_are_bounded() -> None:
    from base_harness.tools.builtin.common.param_discovery import (
        MAX_FINGERPRINT_LINES,
    )

    lines = "\n".join(f"line {index}" for index in range(200_000))
    printed = fingerprint({"response": {"status": 200, "headers": [],
                                        "body": {"text": lines, "truncated": False}}})
    assert sum(printed.lines.values()) <= MAX_FINGERPRINT_LINES
    big = json.dumps({"items": [{"id": index} for index in range(100_000)]})
    assert fingerprint(_record(big)).is_json is False


def test_s14_a_large_response_is_read_only_up_to_the_probe_cap() -> None:
    def app(request):
        return 200, {"Content-Type": "text/plain"}, "x" * 400_000

    with Target(app) as target:
        rig = Rig(target)
        rig.record("/api/items?page=1")
        assert rig.store.get(WORKER, BASE)["response"]["body"]["truncated"] is False
        document = _doc(rig.call(wordlist="none", extra_candidates=["alpha1"]))
        assert document["stopped"] == "BASELINE_NOT_REPLAYABLE"
        assert document["requests_sent"] == 1


def test_s14_a_post_needs_repeat_safe_and_a_successful_baseline() -> None:
    with Target(profile_app()) as target:
        rig = Rig(target, approvals=_post_grant(target, 40))
        rig.record("/api/profile", method="POST", body='{"name":"alice"}',
                   headers={"Content-Type": "application/json"})
        before = len(target.requests)
        result = rig.execute("param_discover_post", {
            "baseline_transaction_id": BASE, "location": "json_body"})
        assert result.status is ToolStatus.INVALID_ARGS
        output = rig.call("param_discover_post", location="json_body", repeat_safe=False)
        assert output.content.startswith("BASELINE_NOT_REPEAT_SAFE")
        assert _since(target, before) == []

    def rejected(request):
        return _json({"error": "conflict"}, 409)

    with Target(rejected) as target:
        rig = Rig(target, approvals=_post_grant(target, 40))
        rig.record("/api/profile", method="POST", body='{"name":"alice"}',
                   headers={"Content-Type": "application/json"})
        before = len(target.requests)
        output = rig.call("param_discover_post", location="json_body")
        assert output.content.startswith("BASELINE_NOT_REPEAT_SAFE")
        assert _since(target, before) == [] and rig.authorized == []

# --------------------------------------------------------------------------- review round 2


def test_r2_lowercase_and_mixed_percent_encoded_secrets_are_masked() -> None:
    from base_harness.tools.builtin.common.param_discover import redact, secret_forms

    secrets = secret_forms(["tok/en+x y"])
    text = json.dumps(redact({
        "lower": "http://h/a?ref=tok%2fen%2bx%20y",
        "upper": "http://h/a?ref=tok%2Fen%2Bx%20y",
        "mixed": "http://h/tok/en%2bx+y/b",
        "raw": "tok/en+x y",
        "list": ["http://h/a?ref=TOK%2fEN"],  # another case of the letters: not the secret
    }, secrets))
    for form in ("tok%2fen%2bx%20y", "tok%2Fen%2Bx%20y", "tok/en%2bx+y", "tok/en+x y"):
        assert form not in text, form
    assert "TOK%2fEN" in text  # nothing beyond the secret is masked


def test_r2_a_short_secret_never_breaks_the_json_output() -> None:
    from base_harness.tools.builtin.common.param_discover import redact, secret_forms

    for secret in ('"', "\\", "1", ":", "a"):
        document = {"url": 'http://h/a?q="1":a\\', "count": 1, "names": ["a", "b"]}
        parsed = json.loads(json.dumps(redact(document, secret_forms([secret]))))
        assert parsed["count"] == 1 and secret not in parsed["url"].replace("[masked]", "")
    with Target(items_app()) as target:
        rig = Rig(target, extra_secrets=lambda: ('"', "1", ":"))
        rig.record("/api/items?page=1")
        output = rig.call(max_requests=30)
        assert not output.is_error, output.content
        document = json.loads(output.content)  # still valid JSON
        assert _names(document) == ["category"]


def test_r2_long_json_keys_do_not_amplify_fingerprint_paths() -> None:
    long_key = "k" * 1_000  # 200 members of 1 KB keys under a 1 KB key: within the char cap
    wide = {long_key: {f"{long_key}{index}": index for index in range(200)}}
    assert len(json.dumps(wide)) < 262_144
    printed = fingerprint(_record(json.dumps(wide)))
    assert printed.is_json
    assert max(len(path) for path, _ in printed.shape) <= 512
    assert sum(len(path) for path, _ in printed.shape) < 200 * 140
    # Deep nesting of long keys: the path bound makes the body compare as text.
    deep: dict = {}
    node = deep
    for level in range(11):
        node[f"{'d' * 60}{level}"] = {}
        node = node[f"{'d' * 60}{level}"]
    assert fingerprint(_record(json.dumps(deep))).is_json is False
    # Many members under a long parent: the total path bytes bound applies.
    many = {"p" * 60: {f"{'c' * 60}{index}": 0 for index in range(4_000)}}
    assert fingerprint(_record(json.dumps(many))).is_json is False


# --------------------------------------------------------------------------- review round 3


def test_r3_path_bytes_are_counted_in_utf8() -> None:
    def document(char: str) -> str:
        parent = char * 60
        return json.dumps({parent: {f"{char * 58}{index:04d}": 0 for index in range(2_000)}},
                          ensure_ascii=False)

    ascii_body, multibyte_body = document("k"), document("가")  # 1 vs 3 bytes per character
    assert len(multibyte_body) < 262_144  # within the character cap: the walker runs
    # The same shape: about 244 K path characters, under the byte cap only in ASCII.
    assert fingerprint(_record(ascii_body)).is_json is True
    assert fingerprint(_record(multibyte_body)).is_json is False


def test_r3_no_secret_is_kept_after_a_redaction_call() -> None:
    import gc

    from base_harness.tools.builtin.common import param_discover as module

    secret = "r3-unique-secret-value-9f8e"
    assert "r3-unique" not in json.dumps(module.redact({"u": f"x?{secret}"}, (secret,)))
    assert not hasattr(module, "_secret_pattern")  # no compiled or cached secret pattern
    gc.collect()
    for value in vars(module).values():
        if isinstance(value, (dict, list, tuple, set, frozenset)):
            assert secret not in repr(value)


# --------------------------------------------------------------------------- review round 4


def test_r4_a_lone_surrogate_json_key_never_raises() -> None:
    body = '{"\\ud800": {"\\udfff": 1}, "ok": 2}'
    assert "\ud800" in json.loads(body)  # the escape decodes to a lone surrogate
    printed = fingerprint(_record(body))
    assert printed.usable and printed.is_json


def test_r4_secret_matching_compiles_nothing_into_the_re_cache() -> None:
    import re

    from base_harness.tools.builtin.common.param_discover import redact, secret_forms

    secret = "r4-only-here-q7w/e+x"
    masked = json.dumps(redact({
        "raw": f"a {secret} b",
        "lower": "x?s=r4-only-here-q7w%2fe%2bx",
        "upper": "x?s=r4-only-here-q7w%2Fe%2Bx",
        "keep": "r4-only-here",
    }, secret_forms([secret])))
    for form in (secret, "r4-only-here-q7w%2fe%2bx", "r4-only-here-q7w%2Fe%2Bx"):
        assert form not in masked, form
    assert '"keep": "r4-only-here"' in masked
    caches = [getattr(re, name, {}) for name in ("_cache", "_cache2")]
    assert not any("r4-only-here" in repr(key) for cache in caches for key in cache)
