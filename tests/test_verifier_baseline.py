"""Iter42 slice 2: verifier_baseline, the read-only baseline helper (RFC section 2.4).

Expected values come from the RFC and from the checkers' existing baseline rule
(sqli/sqlmap.py _resolve_request), not from the helper. HTTP stays inside MockTransport.
"""

from __future__ import annotations

import json
import sys
import time
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest
from jsonschema import Draft202012Validator

from base_harness.call_scope import HostPolicyEvent, collect_host_policy_events
from base_harness.config import Approval, PentestOracleSettings, PolicyConfig, ToolLimits
from base_harness.planner import RestrictedCatalog, RestrictedExecutor
from base_harness.tools import ToolRegistry
from base_harness.tools.builtin.common.auth_handoff import (
    CALL_TIME_EXHAUSTED,
    HTTP_REQUEST_SCOPE_BLOCK,
    HTTP_REQUEST_UNAVAILABLE_BLOCK,
)
from base_harness.tools.builtin.common.verifier_baseline import (
    CHECKER_TOOLS,
    NO_HTTP_RESPONSE,
    UNAVAILABLE_MESSAGE,
    UNUSABLE_BASELINE_FROM,
    UNUSABLE_STATUS,
    baseline_unusable_reason,
    verifier_baseline_tool,
)
from base_harness.tools.builtin.oracle import pentest_oracle_tool
from base_harness.tools.builtin.sqli import sqlmap
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    EventType,
    PolicyDecision,
    ToolCall,
    ToolContext,
    ToolSpec,
    ToolStatus,
)
from tests.test_auth_ensure import (
    BODY_MARKER,
    COOKIE_MARKER,
    LOGIN_WORKER,
    ME,
    ORIGIN,
    TOKEN,
    Kit,
    _audit,
    _no_secret,
    clock,  # noqa: F401 - fixture
    principal,
)

SEARCH = ORIGIN + "/api/search?q=shoes&page=1"
WORKER = "sqli-worker"


def _baseline(kit: Kit, arguments: dict[str, Any], call_id: str = "base-1", worker=WORKER):
    return kit.call(worker, "verifier_baseline", arguments, call_id)


def _answer(kit: Kit, respond) -> None:
    kit.target.paths["/api/search"] = respond


def checker_specs(
    kit: Kit, *, oracle_methods: tuple[str, ...] = ("GET",),
    oracle_approval_url: str = ORIGIN + "/*",
) -> tuple[ToolSpec, ...]:
    """The real private checker specs over this kit's stores (their handlers never run here:
    verifier_baseline reads only their schemas and resolve_arguments)."""
    return (
        sqlmap.sqlmap_scan_tool(
            kit.traffic, executable=Path(sys.executable),
            artifact_root=Path("/nonexistent/sqlmap"), auth_store=kit.auth,
        ),
        pentest_oracle_tool(
            kit.traffic,
            settings=PentestOracleSettings(
                python=sys.executable, ptai_version="1.6.2", bundles=("sqli",),
                intensity="normal", max_requests=40, timeout_s=20.0,
            ),
            artifact_root=Path("/nonexistent/oracle"), limits=ToolLimits(),
            authorize=lambda method, url, worker: PolicyDecision(False),
            approval_url=oracle_approval_url, methods=oracle_methods, auth_store=kit.auth,
        ),
    )


def _search_kit(respond=None, *, checkers: bool = True, **options: Any) -> Kit:
    """A kit whose run registry also holds both private checkers (one worker holding every
    tool, as the run executor dispatches them)."""
    kit = Kit(**options)
    _answer(kit, respond or (lambda request: httpx.Response(200, json={"items": [1]})))
    if checkers:
        kit.registry.register_all(checker_specs(kit))
    return kit


def test_usable_baseline_returns_ready_checker_arguments():
    kit = _search_kit()
    result = _baseline(kit, {"url": SEARCH, "parameter": "q"})
    assert result.status is ToolStatus.OK, result.content
    payload = json.loads(result.content)
    assert payload == {
        "baseline_call_id": "base-1", "status": 200, "usable": True, "parameter_present": True,
        "next": [
            {"tool": "sqlmap_sqli_scan",
             "arguments": {"baseline_call_id": "base-1", "parameter": "q"}},
            {"tool": "pentest_oracle",
             "arguments": {"baseline_call_id": "base-1", "target_param": "q",
                           "location": "query"}},
        ],
    }
    assert len(kit.target.requests) == 1
    request = kit.target.requests[0]
    assert (request.method, str(request.url)) == ("GET", SEARCH)  # sent exactly as given
    record = kit.traffic.get(WORKER, "base-1")  # stored under the call ID (evidence owner)
    assert record["request"]["url"] == SEARCH and "auth_context_id" not in record["request"]
    assert [entry["tool"] for entry in payload["next"]] == list(CHECKER_TOOLS)


@pytest.mark.parametrize("respond, usable, reason, is_error", [
    (lambda r: httpx.Response(200), True, "", False),
    (lambda r: httpx.Response(302, headers={"Location": "/x"}), True, "", False),
    (lambda r: httpx.Response(399), True, "", False),
    (lambda r: httpx.Response(400), False, UNUSABLE_STATUS, False),
    (lambda r: httpx.Response(404), False, UNUSABLE_STATUS, False),
    (lambda r: httpx.Response(500), False, UNUSABLE_STATUS, False),
])
def test_status_decides_usability_like_the_checkers(respond, usable, reason, is_error):
    kit = _search_kit(respond)
    result = _baseline(kit, {"url": SEARCH, "parameter": "q"})
    payload = json.loads(result.content)
    assert (result.status is ToolStatus.ERROR) is is_error
    assert payload["usable"] is usable
    assert payload.get("reason", "") == reason
    assert bool(payload["next"]) is usable
    assert len(kit.target.requests) == 1  # no retry


@pytest.mark.parametrize("error", [httpx.ConnectError("refused"), httpx.ReadTimeout("slow")])
def test_transport_failure_is_an_unusable_error_with_one_attempt(error):
    def respond(request: httpx.Request) -> httpx.Response:
        raise error

    kit = _search_kit(respond)
    result = _baseline(kit, {"url": SEARCH, "parameter": "q"})
    assert result.status is ToolStatus.ERROR
    payload = json.loads(result.content)
    assert (payload["usable"], payload["reason"], payload["next"]) == (False, NO_HTTP_RESPONSE, [])
    assert len(kit.target.requests) == 1


def _record(status: Any = 200, **overrides: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "request": {"method": "GET", "url": SEARCH, "headers": []},
        "response": {"status": status},
        "execution": {"error": None, "timeout": False},
    }
    record.update(overrides)
    return record


@pytest.mark.parametrize("record, reason", [
    (_record(200), ""),
    (_record(UNUSABLE_BASELINE_FROM - 1), ""),
    (_record(UNUSABLE_BASELINE_FROM), UNUSABLE_STATUS),
    (_record(599), UNUSABLE_STATUS),
    (_record(600), NO_HTTP_RESPONSE),
    (_record(99), NO_HTTP_RESPONSE),
    (_record(True), NO_HTTP_RESPONSE),
    (_record("200"), NO_HTTP_RESPONSE),
    (_record(200, synthetic=True), NO_HTTP_RESPONSE),
    (_record(200, response=None), NO_HTTP_RESPONSE),
    (_record(200, execution={"error": "ConnectError", "timeout": False}), NO_HTTP_RESPONSE),
    (_record(200, execution={"error": None, "timeout": True}), NO_HTTP_RESPONSE),
    (_record(200, execution=None), NO_HTTP_RESPONSE),
    (_record(200, request=None), NO_HTTP_RESPONSE),
    (None, NO_HTTP_RESPONSE),
])
def test_baseline_predicate_table(record, reason):
    assert baseline_unusable_reason(record) == reason


@pytest.mark.parametrize("record", [
    _record(200), _record(302), _record(399), _record(400), _record(404), _record(503),
    _record(200, execution={"error": "ConnectError", "timeout": False}),
    _record(200, execution={"error": None, "timeout": True}),
    _record(200, response=None), _record(200, synthetic=True),
])
def test_predicate_agrees_with_sqlmap_baseline_resolution(record):
    """Drift guard until sqlmap.py imports the shared predicate (RFC section 4 follow-up)."""
    assert sqlmap._UNUSABLE_BASELINE_FROM == UNUSABLE_BASELINE_FROM
    store = TransactionStore()
    context = ToolContext("w", "scan")
    store.get = lambda run_id, call_id: {**record, "transaction_id": call_id}  # type: ignore[method-assign]
    arguments = {"baseline_call_id": "b", "parameter": "q", "technique": "auto",
                 "max_requests": 50}
    if baseline_unusable_reason(record):
        with pytest.raises(ValueError, match="real HTTP response|answered with HTTP"):
            sqlmap._resolve_request(store, arguments, context)
    else:
        resolved = sqlmap._resolve_request(store, arguments, context)
        assert (resolved["url"], resolved["method"]) == (SEARCH, "GET")


def test_parameter_absent_gives_no_next():
    kit = _search_kit()
    payload = json.loads(_baseline(kit, {"url": SEARCH, "parameter": "id"}).content)
    assert (payload["usable"], payload["parameter_present"], payload["next"]) == (True, False, [])
    without = json.loads(_baseline(_search_kit(), {"url": SEARCH}).content)
    assert "parameter_present" not in without and without["next"] == []


def test_schema_cannot_express_a_write_or_another_scheme():
    spec = Kit().registry.get("verifier_baseline")
    validator = Draft202012Validator(spec.parameters)
    assert validator.is_valid({"url": SEARCH})
    assert not validator.is_valid({"url": SEARCH, "method": "POST"})
    assert not validator.is_valid({"url": SEARCH, "body": "x"})
    assert not validator.is_valid({"url": "file:///etc/passwd"})
    assert (spec.mutating, spec.url_params, spec.self_authorizing) == (False, ("url",), True)


@pytest.mark.parametrize("url", [
    "https://user:pw@bank.test/api/search?q=1", "https://bank.test/api/search?q=1#frag",
])
def test_credential_or_fragment_urls_are_refused_before_sending(url):
    kit = _search_kit()
    result = _baseline(kit, {"url": url, "parameter": "q"})
    assert result.status is not ToolStatus.OK
    assert kit.target.requests == []


# --------------------------------------------------------------------------- gate parity


def _gate_pair(make_kit, *, blocked: bool, account: bool) -> None:
    kit = make_kit()
    _answer(kit, lambda request: httpx.Response(200, json={"items": [1]}))
    if account:
        kit.login("alice")
    own = kit.call(WORKER, "http_request", {"url": SEARCH}, "own")
    kit.target.requests.clear()
    arguments = {"url": SEARCH, "parameter": "q", **({"account_id": "alice"} if account else {})}
    result = _baseline(kit, arguments, worker=LOGIN_WORKER if account else WORKER)
    if blocked:
        assert own.status is ToolStatus.BLOCKED
        assert result.status is ToolStatus.BLOCKED
        assert kit.target.requests == []  # not even the identity GET
        if account:
            assert kit.state("alice") == "unpublished"
    else:
        assert own.status is ToolStatus.OK and result.status is ToolStatus.OK, result.content


@pytest.mark.parametrize("account", [False, True])
@pytest.mark.parametrize("blocked", [True, False])
def test_parity_scope(blocked, account):
    host = "other.test" if blocked else "bank.test"
    _gate_pair(lambda: Kit(policy=PolicyConfig(allowed_hosts=(host,))),
               blocked=blocked, account=account)


@pytest.mark.parametrize("account", [False, True])
@pytest.mark.parametrize("blocked", [True, False])
def test_parity_xss_exact_get_scope(blocked, account):
    _gate_pair(lambda: Kit(url_check=lambda url: not (blocked and "/api/search" in url)),
               blocked=blocked, account=account)


@pytest.mark.parametrize("blocked", [True, False])
def test_parity_interactive_grant(blocked):
    def make() -> Kit:
        kit = Kit(require_permissions=True)
        if not blocked:
            kit.guard.grant_http_permission(
                Approval("APR-search", "http_request", "GET", ORIGIN + "/api/search", 2))
        return kit

    _gate_pair(make, blocked=blocked, account=False)


def test_spent_grant_is_reported_for_the_audit():
    kit = Kit(require_permissions=True)
    _answer(kit, lambda request: httpx.Response(200))
    kit.guard.grant_http_permission(
        Approval("APR-search", "http_request", "GET", ORIGIN + "/api/search", 3))
    result = _baseline(kit, {"url": SEARCH})
    assert (result.approval_ref, result.approval_remaining) == ("APR-search", 2)


# --------------------------------------------------------------------------- accounts


def test_account_baseline_ensures_the_context_then_sends_at_most_two_requests(clock):  # noqa: F811
    kit = _search_kit()
    context_id = kit.login("alice")
    assert json.loads(kit.ensure(LOGIN_WORKER, "alice").content)["state"] == "published"
    clock(301)  # the lease expires: the helper revalidates before the baseline
    kit.target.requests.clear()
    result = _baseline(kit, {"url": SEARCH, "parameter": "q", "account_id": "alice"},
                       call_id="base-2", worker="sqli-worker")
    assert result.status is ToolStatus.OK, result.content
    payload = json.loads(result.content)
    assert payload["auth_context_id"] == context_id
    assert payload["identity_transaction_id"] == "base-2.identity"
    assert [request.url.path for request in kit.target.requests] == ["/api/users/me",
                                                                     "/api/search"]
    assert kit.traffic.get("sqli-worker", "base-2")["request"]["auth_context_id"] == context_id
    for entry in payload["next"]:
        assert entry["arguments"]["auth_context_id"] == context_id
    _no_secret(result.content, "alice")
    for secret in (TOKEN, BODY_MARKER, COOKIE_MARKER):
        assert secret not in result.content


def test_account_without_context_sends_nothing():
    kit = _search_kit()
    result = _baseline(kit, {"url": SEARCH, "account_id": "nobody"})
    assert result.status is ToolStatus.ERROR
    assert result.content.startswith("No verified account context is available")
    assert kit.target.requests == []


def test_unwired_helper_refuses_and_sends_nothing():
    kit = _search_kit()
    spec = verifier_baseline_tool(kit.auth, kit.traffic, None)
    result = spec.handler({"url": SEARCH}, ToolContext(WORKER, "x"))
    assert result.is_error and result.content == UNAVAILABLE_MESSAGE
    assert kit.target.requests == []


# --------------------------------------------------------------------------- Astra 6.2 review
# Paired regression tests for the review of 7b73a7a (each failed before its fix).


@pytest.mark.parametrize("holds_http_request", [False, True])
def test_baseline_needs_http_request_in_the_worker_tools(holds_http_request):
    """Fix 1: a task narrowed to verifier_baseline without http_request sends nothing."""
    kit = _search_kit()
    names = ("verifier_baseline", "http_request") if holds_http_request else (
        "verifier_baseline",
    )
    result = kit.call(WORKER, "verifier_baseline", {"url": SEARCH, "parameter": "q"}, "base-1",
                      kit.restricted(*names))
    if holds_http_request:
        assert result.status is ToolStatus.OK, result.content
        return
    assert result.status is ToolStatus.BLOCKED
    assert result.content == HTTP_REQUEST_UNAVAILABLE_BLOCK
    assert kit.target.requests == []


@pytest.mark.parametrize("allowed", [False, True])
def test_baseline_is_held_to_the_worker_narrowed_http_request_spec(allowed):
    """Fix 1: a worker http_request spec narrowed to other URLs refuses the baseline GET."""
    kit = _search_kit()
    base = kit.registry.get("http_request")
    parameters = json.loads(json.dumps(base.parameters))
    path = "/api/search" if allowed else "/api/other"
    parameters["properties"]["url"] = {
        "type": "string", "pattern": "^" + (ORIGIN + path).replace(".", "\\.") + "(\\?.*)?$",
    }
    executor = kit.worker("verifier_baseline", extra=(replace(base, parameters=parameters),))
    result = kit.call(WORKER, "verifier_baseline", {"url": SEARCH}, "base-1", executor)
    if allowed:
        assert result.status is ToolStatus.OK, result.content
        return
    assert result.status is ToolStatus.BLOCKED
    assert result.content == HTTP_REQUEST_SCOPE_BLOCK
    assert kit.target.requests == []


def test_grant_spent_on_identity_before_a_blocked_baseline_is_audited():
    """Fix 2: ensure publishes the lease with the identity grant, then the baseline GET is
    denied. The BLOCKED result carries no approval, yet the spent grant gets its
    APPROVAL_USED event, and the denial exactly one POLICY_BLOCK."""
    kit = _search_kit(require_permissions=True)
    kit.guard.grant_http_permission(Approval("APR-me", "http_request", "GET", ME, 1))
    kit.login("alice")
    sink = kit.loop(LOGIN_WORKER, ToolCall("base-1", "verifier_baseline",
                                           {"url": SEARCH, "account_id": "alice"}))
    [result] = sink.data(EventType.TOOL_RESULT)
    assert result["status"] is ToolStatus.BLOCKED
    approvals, blocks = _audit(sink)
    assert approvals == ["APR-me"]
    assert len(blocks) == 1 and blocks[0].startswith("blocked by policy")
    assert kit.state("alice") == "lease_fresh"
    assert [request.url.path for request in kit.target.requests] == ["/api/users/me"]


def test_both_grants_of_an_account_baseline_are_audited():
    """Fix 2 twin: both GETs allowed; each spent grant has one APPROVAL_USED event."""
    kit = _search_kit(require_permissions=True)
    kit.guard.grant_http_permission(Approval("APR-me", "http_request", "GET", ME, 1))
    kit.guard.grant_http_permission(
        Approval("APR-search", "http_request", "GET", ORIGIN + "/api/search", 1))
    kit.login("alice")
    sink = kit.loop(LOGIN_WORKER, ToolCall("base-1", "verifier_baseline",
                                           {"url": SEARCH, "account_id": "alice"}))
    [result] = sink.data(EventType.TOOL_RESULT)
    assert result["status"] is ToolStatus.OK
    approvals, blocks = _audit(sink)
    assert sorted(approvals) == ["APR-me", "APR-search"] and blocks == []


@pytest.mark.parametrize("slow", [True, False])
def test_timed_out_call_starts_no_second_request(slow):
    """Fix 3: the executor gives up on the call while the identity GET is in flight; the
    handler must not send the baseline GET afterwards. Twin: in time, both are sent."""
    kit = _search_kit(limits=ToolLimits(timeout_s=1.0))
    kit.login("alice")
    if slow:
        def late(request: httpx.Request) -> httpx.Response:
            time.sleep(1.3)
            return httpx.Response(200, json={"id": principal("alice")})

        kit.target.answers["alice"] = late
    result = _baseline(kit, {"url": SEARCH, "account_id": "alice"}, worker=LOGIN_WORKER)
    if not slow:
        assert result.status is ToolStatus.OK, result.content
        assert [r.url.path for r in kit.target.requests] == ["/api/users/me", "/api/search"]
        return
    assert result.status is ToolStatus.TIMEOUT
    deadline = time.monotonic() + 5
    while kit.traffic.get(LOGIN_WORKER, "base-1.identity") is None:
        assert time.monotonic() < deadline
        time.sleep(0.05)
    time.sleep(0.5)  # what the abandoned handler would do next
    assert [request.url.path for request in kit.target.requests] == ["/api/users/me"]
    assert kit.traffic.get(LOGIN_WORKER, "base-1") is None


@pytest.mark.parametrize("arguments", [
    {"url": SEARCH, "parameter": "p" * 129 + TOKEN},
    {"url": "ftp://user:" + TOKEN + "@bank.test/x"},
    {"url": SEARCH, "account_id": {"token": TOKEN}},
])
def test_schema_errors_never_quote_argument_values(arguments):
    """Fix 4: a refused argument (too long, wrong scheme, wrong type) is never echoed."""
    kit = _search_kit()
    result = _baseline(kit, arguments)
    assert result.status is ToolStatus.INVALID_ARGS
    assert TOKEN not in result.content
    assert kit.target.requests == []
    # Twin: the valid call is accepted.
    assert _baseline(_search_kit(), {"url": SEARCH, "parameter": "q"}).status is ToolStatus.OK


@pytest.mark.parametrize("secret_parameter", [True, False])
def test_parameter_holding_a_record_credential_is_not_echoed(secret_parameter):
    """Fix 4: the parameter is echoed only in next; a parameter that carries the baseline's
    own credential (here the auth context's bearer token) is never echoed. Twin: an ordinary
    parameter of the same request is offered."""
    kit = _search_kit()
    kit.login("alice")
    name = f"{TOKEN}-alice"
    url = ORIGIN + f"/api/search?{name}=1&q=shoes"
    parameter = name if secret_parameter else "q"
    result = _baseline(kit, {"url": url, "parameter": parameter, "account_id": "alice"},
                       worker=LOGIN_WORKER)
    assert result.status is ToolStatus.OK, result.content
    payload = json.loads(result.content)
    assert payload["usable"] is True and payload["parameter_present"] is True
    if secret_parameter:
        assert payload["next"] == []
        assert TOKEN not in result.content
    else:
        assert [entry["tool"] for entry in payload["next"]] == list(CHECKER_TOOLS)


@pytest.mark.parametrize("held, offered", [
    ((), []),
    (("sqlmap_sqli_scan",), ["sqlmap_sqli_scan"]),
    (("pentest_oracle",), ["pentest_oracle"]),
    (("sqlmap_sqli_scan", "pentest_oracle"), ["sqlmap_sqli_scan", "pentest_oracle"]),
])
def test_next_lists_only_checkers_in_the_worker_tools(held, offered):
    """Fix 7: next names only checker tools the calling worker holds (private host verifiers
    included, as app.py adds them to the worker catalog)."""
    kit = _search_kit(checkers=False)
    specs = {spec.name: spec for spec in checker_specs(kit)}
    executor = kit.worker("verifier_baseline", "http_request",
                          extra=tuple(specs[name] for name in held))
    result = kit.call(WORKER, "verifier_baseline", {"url": SEARCH, "parameter": "q"}, "base-1",
                      executor)
    assert result.status is ToolStatus.OK, result.content
    assert [entry["tool"] for entry in json.loads(result.content)["next"]] == offered


@pytest.mark.parametrize("url, parameter, oracle_methods, offered", [
    # The allowed twin: both contracts accept q.
    (SEARCH, "q", ("GET",), ["sqlmap_sqli_scan", "pentest_oracle"]),
    # sqlmap's parameter pattern refuses whitespace (sqli/sqlmap.py schema).
    (ORIGIN + "/api/search?a%20b=1", "a b", ("GET",), ["pentest_oracle"]),
    # Both checkers need the target exactly once (oracle/baseline.py TARGET_PARAM_REPEATED).
    (ORIGIN + "/api/search?q=1&q=2", "q", ("GET",), []),
    # A run whose oracle replays no GET has no query location to offer.
    (SEARCH, "q", ("POST",), ["sqlmap_sqli_scan"]),
    # A credential-named parameter is never echoed in next (Astra 6.2 re-review item 4; it
    # was offered to sqlmap before): the oracle never replays it either.
    (ORIGIN + "/api/search?password=x", "password", ("GET",), []),
])
def test_next_drops_arguments_a_checker_contract_refuses(url, parameter, oracle_methods, offered):
    """Fix 7: each offered argument object passes that checker's own contract."""
    kit = _search_kit(checkers=False)
    kit.registry.register_all(checker_specs(kit, oracle_methods=oracle_methods))
    result = _baseline(kit, {"url": url, "parameter": parameter})
    assert result.status is ToolStatus.OK, result.content
    payload = json.loads(result.content)
    assert payload["usable"] is True and payload["parameter_present"] is True
    assert [entry["tool"] for entry in payload["next"]] == offered


# --------------------------------------------------------------------------- Astra 6.2 re-review
# Paired regression tests for the re-review of 7bcb388 (each deny case failed on 7bcb388; its
# allowed twin passes on both).


@pytest.mark.parametrize("admits_q", [False, True])
def test_next_honours_an_outer_narrowing_of_a_checker(admits_q):
    """Item 1: a task restriction holds a pentest_oracle spec narrowed to other target
    parameters while the executor below dispatches the run's broad one. next must not offer
    what the outer spec refuses (7bcb388 asked only the dispatching spec). Twin: an outer
    narrowing that admits q offers both checkers."""
    kit = _search_kit()
    oracle = kit.registry.get("pentest_oracle")
    parameters = json.loads(json.dumps(oracle.parameters))
    parameters["properties"]["target_param"] = {
        "type": "string", "enum": ["page", "q"] if admits_q else ["page"],
    }
    outer = ToolRegistry()
    outer.register_all([
        kit.registry.get("verifier_baseline"), kit.registry.get("http_request"),
        kit.registry.get("sqlmap_sqli_scan"), replace(oracle, parameters=parameters),
    ])
    executor = RestrictedExecutor(kit.executor, RestrictedCatalog(outer, tuple(outer.names())))
    result = kit.call(WORKER, "verifier_baseline", {"url": SEARCH, "parameter": "q"}, "base-1",
                      executor)
    assert result.status is ToolStatus.OK, result.content
    offered = [entry["tool"] for entry in json.loads(result.content)["next"]]
    assert offered == (list(CHECKER_TOOLS) if admits_q else ["sqlmap_sqli_scan"])


@pytest.mark.parametrize("slow", [True, False])
def test_slow_baseline_authorization_starts_no_second_request(slow):
    """Item 3: the identity GET goes out, then the guard check of the baseline GET uses up
    the call. The deadline is checked again after the guard answers, so the second GET is
    not sent (7bcb388 sent it). Twin: a prompt guard check sends both."""
    kit = _search_kit(limits=ToolLimits(timeout_s=1.0))
    kit.login("alice")
    check = kit.guard.check

    def slow_check(spec: ToolSpec, arguments: dict[str, Any], **kwargs: Any):
        if slow and spec.name == "http_request" and "/api/search" in str(arguments.get("url")):
            time.sleep(0.7)  # leaves about 0.25 s of the 1 s call, under the 0.5 s minimum
        return check(spec, arguments, **kwargs)

    kit.guard.check = slow_check  # type: ignore[method-assign]
    result = _baseline(kit, {"url": SEARCH, "account_id": "alice"}, worker=LOGIN_WORKER)
    paths = [request.url.path for request in kit.target.requests]
    if not slow:
        assert result.status is ToolStatus.OK, result.content
        assert paths == ["/api/users/me", "/api/search"]
        return
    assert result.status is ToolStatus.ERROR
    assert result.content == CALL_TIME_EXHAUSTED
    assert paths == ["/api/users/me"]
    assert kit.traffic.get(LOGIN_WORKER, "base-1") is None


@pytest.mark.parametrize("url, parameter, echoed", [
    # The two- and one-character values of a credential-named query parameter of the same
    # URL: under the four characters the query harvest takes, so 7bcb388 echoed them.
    (ORIGIN + "/api/search?token=zz&zz=1", "zz", False),
    (ORIGIN + "/api/search?password=p&p=1", "p", False),
    # A credential-named parameter itself (7bcb388 offered it to sqlmap).
    (ORIGIN + "/api/search?api_key=abc&q=1", "api_key", False),
    # The allowed twin: an ordinary parameter of the same request is offered.
    (ORIGIN + "/api/search?token=zz&q=shoes", "q", True),
])
def test_short_or_credential_named_parameters_are_never_echoed(url, parameter, echoed):
    """Item 4: is_sensitive_name is applied to the parameter itself, and a parameter equal to
    the value of a credential-named query parameter is never echoed in next, however short
    the value (header and cookie values were already masked at any length)."""
    kit = _search_kit()
    result = _baseline(kit, {"url": url, "parameter": parameter})
    assert result.status is ToolStatus.OK, result.content
    payload = json.loads(result.content)
    assert payload["usable"] is True and payload["parameter_present"] is True
    if echoed:
        assert [entry["tool"] for entry in payload["next"]] == list(CHECKER_TOOLS)
        return
    assert payload["next"] == []
    assert f'"{parameter}"' not in result.content


@pytest.mark.parametrize("approval_url, status, offered", [
    # The allowed twin: inside the oracle's approved scope with a 200 baseline.
    (ORIGIN + "/*", 200, list(CHECKER_TOOLS)),
    # Outside the oracle's approved path (oracle/baseline.py in_approved_scope).
    (ORIGIN + "/api/other/*", 200, ["sqlmap_sqli_scan"]),
    # Another host than the oracle approval.
    ("https://other.test/*", 200, ["sqlmap_sqli_scan"]),
    # Usable for sqlmap, but the oracle's own minimum status is 200 (_recorded_exchange).
    (ORIGIN + "/*", 199, ["sqlmap_sqli_scan"]),
])
def test_next_applies_the_oracle_baseline_scope_and_minimum_status(approval_url, status, offered):
    """Item 6: pentest_oracle is offered only for a baseline its own resolve_baseline would
    accept: inside the run's oracle approval scope, with a status from 200 (7bcb388 offered
    it for every usable baseline whose query held the target once)."""
    kit = _search_kit(lambda request: httpx.Response(status), checkers=False)
    kit.registry.register_all(checker_specs(kit, oracle_approval_url=approval_url))
    result = _baseline(kit, {"url": SEARCH, "parameter": "q"})
    assert result.status is ToolStatus.OK, result.content
    payload = json.loads(result.content)
    assert payload["usable"] is True and payload["status"] == status
    assert [entry["tool"] for entry in payload["next"]] == offered


# --------------------------------------------------------------------------- Astra 6.2 re-review
# Paired regression test for the re-review of 4a9e0a7 (the deny case failed before its fix).


@pytest.mark.parametrize("shared", [True, False])
def test_one_grant_spent_twice_reports_each_balance_once(shared):
    """BLOCK 2: one approval covers both GETs of an account baseline (identity, then the
    baseline of the same URL). The result carries the second spend (remaining 0); the scope
    must deliver the first (remaining 1). 4a9e0a7 dropped the first matching spend instead,
    so the audit saw 0 twice. Twin: two grants of one call each keep their own balance."""
    kit = _search_kit(require_permissions=True)
    if shared:
        kit.guard.grant_http_permission(Approval("APR-me", "http_request", "GET", ME, 2))
        url = ME
    else:
        kit.guard.grant_http_permission(Approval("APR-me", "http_request", "GET", ME, 1))
        kit.guard.grant_http_permission(
            Approval("APR-search", "http_request", "GET", ORIGIN + "/api/search", 1))
        url = SEARCH
    kit.login("alice")
    delivered: list[HostPolicyEvent] = []
    with collect_host_policy_events(delivered):
        result = _baseline(kit, {"url": url, "account_id": "alice"}, worker=LOGIN_WORKER)
    assert result.status is ToolStatus.OK, result.content
    spends = [
        *((event.approval_ref, event.approval_remaining) for event in delivered),
        (result.approval_ref, result.approval_remaining),
    ]
    if shared:
        assert spends == [("APR-me", 1), ("APR-me", 0)]
    else:
        assert spends == [("APR-me", 0), ("APR-search", 0)]
    assert [request.url.path for request in kit.target.requests] == [
        "/api/users/me", urlsplit(url).path,
    ]
