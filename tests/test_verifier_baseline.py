"""Iter42 slice 2: verifier_baseline, the read-only baseline helper (RFC section 2.4).

Expected values come from the RFC and from the checkers' existing baseline rule
(sqli/sqlmap.py _resolve_request), not from the helper. HTTP stays inside MockTransport.
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from jsonschema import Draft202012Validator

from base_harness.config import Approval, PolicyConfig
from base_harness.tools.builtin.common.verifier_baseline import (
    CHECKER_TOOLS,
    NO_HTTP_RESPONSE,
    UNAVAILABLE_MESSAGE,
    UNUSABLE_BASELINE_FROM,
    UNUSABLE_STATUS,
    baseline_unusable_reason,
    verifier_baseline_tool,
)
from base_harness.tools.builtin.sqli import sqlmap
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolStatus
from tests.test_auth_ensure import (
    BODY_MARKER,
    COOKIE_MARKER,
    LOGIN_WORKER,
    ORIGIN,
    TOKEN,
    Kit,
    _no_secret,
    clock,  # noqa: F401 - fixture
)

SEARCH = ORIGIN + "/api/search?q=shoes&page=1"
WORKER = "sqli-worker"


def _baseline(kit: Kit, arguments: dict[str, Any], call_id: str = "base-1", worker=WORKER):
    return kit.call(worker, "verifier_baseline", arguments, call_id)


def _answer(kit: Kit, respond) -> None:
    kit.target.paths["/api/search"] = respond


def _search_kit(respond=None, **options: Any) -> Kit:
    kit = Kit(**options)
    _answer(kit, respond or (lambda request: httpx.Response(200, json={"items": [1]})))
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
