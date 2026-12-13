"""Planner validator vs. run approval gate: permission URL syntax rules agree exactly.

Contract owner: `planner/iterative.py` (`_permission_url_errors`, called from
`validate_decision_payload`) mirrors every `invalid_url` check of the `app.py` permission
gate, which stays the authoritative, fail-closed enforcement point. Live run 38358076 (Iter52,
round 9) ended with permission_denied (invalid_url) on a request the validator had accepted;
the one-shot permission revision failed and the whole run stopped instead of the planner
correcting the URL in its normal validation retry. If the two drift, either that recurs (gate
stricter) or a correct request is refused (validator stricter). Real Harness engine and gate
(fixture shared with the method parity test); offline, the reviewer approves everything.
"""

from __future__ import annotations

import json

import pytest
from test_planner import unrestricted_general_snapshot
from test_planner_permission_method_parity import PERMISSION_TOOLS, engine  # noqa: F401

from base_harness.errors import PermissionDenialCode, PermissionRequestDenied
from base_harness.model import ScriptedClient
from base_harness.planner import Planner, PlannerError
from base_harness.types import ExplorationState, ObjectiveSpec


def _validator_error(engine, request) -> str | None:  # noqa: F811
    planner = Planner(
        ScriptedClient([]), engine._worker._registry, snapshot=unrestricted_general_snapshot(),
    )
    payload = {
        "action": "continue", "summary": "next round",
        "intents": [{
            "id": "probe", "profile_id": "general", "intent": "Probe", "task": "Probe",
            "instructions": "Probe the endpoint", "max_steps": 3, "max_tool_calls": 2,
        }],
        "permission_requests": [request], "permission_intents": {"0": ["probe"]},
    }
    try:
        planner.parse_decision(
            ObjectiveSpec("check"), json.dumps(payload), ExplorationState("run"),
        )
    except PlannerError as exc:
        return str(exc)
    return None


def _gate_denial(engine, request):  # noqa: F811
    try:
        engine._permission_gate((request,), None)  # reviewed, never granted
    except PermissionRequestDenied as exc:
        return exc.code
    return None


def _request(tool: str, url: str, method: str | None = None, max_calls: int = 1) -> dict:
    if method is None:
        method = "GET" if tool == "http_request" else "POST"
    return {"tool": tool, "method": method, "url": url, "max_calls": max_calls}


# ---------------------------------------------------------------- named rejections

REJECTED = [
    ("http_request", "https://bank.test/api/users/me#top", "#fragment"),
    ("http_request", "https://bank.test/api/users?id=2", "?query for http_request"),
    ("browser_login", "https://bank.test/login?next=/", "?query for browser_login"),
    ("http_request", "bank.test/api/users", "absolute http(s) URL with a host"),
    ("http_request", "ftp://bank.test/api/users", "absolute http(s) URL with a host"),
    ("http_request", "https:///api/users", "absolute http(s) URL with a host"),
    ("http_request", "https://*.bank.test/api/users", "`*` in the host"),
    ("http_request", "https://user:pw@bank.test/api", "credentials"),
    ("bola_send_normal_post_preview", "https://bank.test/api/*", "`*` in the path or query"),
    ("browser_e2e_flow", "https://bank.test/api/*/submit", "`*` in the path or query"),
    ("http_send", "https://bank.test/api/*?a=1", "`*` in the path or query"),
    ("http_send", "https://bank.test/api/x?a=*", "`*` in the path or query"),
    ("http_request", "https://[::1/api", "not a parseable URL"),
]


@pytest.mark.parametrize("tool, url, reason", REJECTED, ids=[c[1] for c in REJECTED])
def test_validator_names_index_and_reason_and_gate_denies_invalid_url(
    engine, tool, url, reason,  # noqa: F811
):
    request = _request(tool, url)
    error = _validator_error(engine, request)
    assert error is not None
    assert f"permission_requests[0].url ({tool})" in error
    assert reason in error
    assert _gate_denial(engine, request) == PermissionDenialCode.INVALID_URL


@pytest.mark.parametrize("method, max_calls", [("GET", 1), ("PUT", 1), ("POST", 2)])
def test_query_http_send_needs_one_call_post_in_validator_and_gate(
    engine, method, max_calls,  # noqa: F811
):
    request = _request("http_send", "https://bank.test/api/x?a=1", method, max_calls)
    error = _validator_error(engine, request)
    assert error is not None
    assert "requires POST and max_calls 1" in error
    assert _gate_denial(engine, request) == PermissionDenialCode.METHOD_NOT_ALLOWED


def test_validator_reports_every_bad_request_by_index(engine):  # noqa: F811
    planner = Planner(
        ScriptedClient([]), engine._worker._registry, snapshot=unrestricted_general_snapshot(),
    )
    payload = {
        "action": "continue", "summary": "next round",
        "intents": [{
            "id": "probe", "profile_id": "general", "intent": "Probe", "task": "Probe",
            "instructions": "Probe the endpoint", "max_steps": 3, "max_tool_calls": 2,
        }],
        "permission_requests": [
            _request("http_request", "https://bank.test/api/ok"),
            _request("http_request", "https://bank.test/api/a#f"),
            _request("http_request", "https://bank.test/api/b?q=1"),
        ],
        "permission_intents": {"0": ["probe"], "1": ["probe"], "2": ["probe"]},
    }
    with pytest.raises(PlannerError) as caught:
        planner.parse_decision(
            ObjectiveSpec("check"), json.dumps(payload), ExplorationState("run"),
        )
    message = str(caught.value)
    assert "permission_requests[0].url" not in message
    assert "permission_requests[1].url (http_request): must not contain a #fragment" in message
    assert "permission_requests[2].url (http_request): must not contain a ?query" in message


SECRET = "S3cr3t-Synthetic-PW"


@pytest.mark.parametrize("url", [
    f"https://alice:{SECRET}@[::1/api",          # unparseable
    f"ftp://alice:{SECRET}@bank.test/api",       # wrong scheme
    f"https://alice:{SECRET}@bank.test/api#top",  # credentials and fragment
    f"https://alice:{SECRET}@*.bank.test/api?q=1",
])
def test_validation_error_never_echoes_the_url_or_its_credentials(engine, url):  # noqa: F811
    # P1 (Codex review of efb07b6): the rejection text is shown to the planner model and
    # logged, so it names index, tool and rule only, never the URL.
    error = _validator_error(engine, _request("http_request", url))
    assert error is not None and "permission_requests[0].url (http_request)" in error
    assert SECRET not in error
    assert "alice" not in error


def test_query_rejection_names_both_query_capable_tools(engine):  # noqa: F811
    error = _validator_error(engine, _request("http_request", "https://bank.test/a?q=1"))
    assert error is not None
    assert "1-call http_send POST or on bola_send_normal_post_preview" in error


# ---------------------------------------------------------------- accepted (paired)

ACCEPTED = [
    _request("http_request", "https://bank.ctype.cloud/api/users/me"),
    _request("http_request", "https://bank.ctype.cloud/api/*"),
    _request("http_send", "https://bank.ctype.cloud/api/transfer?confirm=1", "POST", 1),
    _request("bola_send_normal_post_preview", "https://bank.ctype.cloud/api/x?a=1"),
    _request("browser_e2e_probe", "https://bank.ctype.cloud/api/submit"),
    # The gate binds no exact URL for browser_login, so `*` in its path stays allowed.
    _request("browser_login", "https://bank.ctype.cloud/login/*"),
]


@pytest.mark.parametrize("request_", ACCEPTED, ids=[r["url"] for r in ACCEPTED])
def test_validator_accepts_valid_permission_urls(engine, request_):  # noqa: F811
    assert _validator_error(engine, request_) is None


@pytest.mark.parametrize("request_", ACCEPTED, ids=[r["url"] for r in ACCEPTED])
def test_gate_accepts_the_same_urls_on_an_allowed_host(engine, request_):  # noqa: F811
    request = {**request_, "url": request_["url"].replace("bank.ctype.cloud", "bank.test")}
    assert _gate_denial(engine, request) is None


# ---------------------------------------------------------------- full parity matrix

PARITY_URLS = (
    "https://bank.test/api/accounts/B2",
    "http://bank.test/api/accounts/B2",
    "https://bank.test/api/accounts/*",
    "https://bank.test/api/accounts?x=1",
    "https://bank.test/api/accounts?x=*",
    "https://bank.test/api/*?x=1",
    "https://bank.test/api/accounts#frag",
    "https://bank.test/api/accounts?#",
    "https://*.bank.test/api",
    "https://u:p@bank.test/api",
    "https://u@bank.test/api",
    "//bank.test/api",
    "bank.test/api",
    "javascript:alert(1)",
    "https://[::1/api",
    "https://bank.test",
)


@pytest.mark.parametrize("tool", PERMISSION_TOOLS)
def test_validator_url_rules_match_gate_invalid_url(engine, tool):  # noqa: F811
    disagreements = []
    for url in PARITY_URLS:
        request = _request(tool, url)
        error = _validator_error(engine, request)
        validator = error is not None and "permission_requests[0].url (" in error
        gate = _gate_denial(engine, request) == PermissionDenialCode.INVALID_URL
        if validator != gate:
            disagreements.append((url, validator, gate, error))
    assert disagreements == []
