"""Planner validator vs. run approval gate: static tool/method rules agree exactly.

Contract owner: `planner/iterative.py` (`validate_decision_payload`) mirrors the method rules of
the `app.py` permission gate, which stays the fail-closed enforcement point. Live runs 4528ca01
(round 4) and a308b319 (round 39) ended with permission_denied (method_not_allowed) on an
`http_request` POST grant that the validator had accepted. If the two drift, either the planner
loses its correction retry again (gate stricter) or a correct request is refused (validator
stricter). Real Harness engine and gate; offline, the reviewer approves everything.
"""

from __future__ import annotations

import itertools
import json

import pytest
from test_planner import unrestricted_general_snapshot
from test_planner_intent_repair import METHOD_CASES, _case_id

from base_harness.app import Harness
from base_harness.config import HarnessConfig, PolicyConfig
from base_harness.errors import PermissionDenialCode, PermissionRequestDenied
from base_harness.model import ScriptedClient
from base_harness.planner import Planner, PlannerError
from base_harness.tools.builtin.bola.normal_capture import NormalFlowApprovalLedger
from base_harness.tools.builtin.bola.observed_post import OperatorPostReviewBook
from base_harness.types import ExplorationState, ObjectiveSpec, ToolSpec

PERMISSION_TOOLS = (
    "http_request", "http_send", "xss_send_marker_post", "xss_send_planned_post",
    "xss_browser_probe_post", "browser_login", "xss_browser_cookie_login",
    "xss_send_png_attachment", "bola_send_normal_post_preview",
    "browser_e2e_flow", "browser_e2e_discover", "browser_e2e_probe",
)
# Registered only with a browser configuration; stubbed with the real tools' flags
# (mutating=True, url_params=("url",)).
BROWSER_ONLY = ("xss_browser_probe_post", "xss_browser_cookie_login", "xss_send_png_attachment")
# Registered only with browser credentials; stubbed with the real tools' flags: mutating, and
# `url` (the exact approved POST) first among several URL parameters.
BROWSER_E2E = {
    "browser_e2e_flow": ("url", "login_url", "login_page_url", "action_page_url",
                         "companion_status_url"),
    "browser_e2e_discover": ("url", "login_url", "login_page_url", "companion_status_url"),
    "browser_e2e_probe": ("url", "login_url", "login_page_url", "companion_status_url"),
}
METHODS = ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE")
URLS = ("https://bank.test/api/accounts/B2", "https://bank.test/api/accounts/B2?action=alias")


@pytest.fixture(scope="module")
def engine(tmp_path_factory):
    harness = Harness(
        HarnessConfig(
            capture_model_exchanges=False,
            policy=PolicyConfig(allowed_hosts=("bank.test",)),
        ),
        model=ScriptedClient([]),
        use_http_proxy=True,
        operator_normal_flow_approval_provider=lambda _dir, _run: (
            NormalFlowApprovalLedger(), lambda **_review: ()
        ),
        operator_post_review_provider=lambda run_dir, run_id: OperatorPostReviewBook(
            run_dir / "post_reviews.sqlite3", run_id=run_id,
        ),
        operator_trusted_principal_binder=lambda _dir, _run, _store, _auth: (
            lambda **_binding: False
        ),
        operator_post_preview_bundle_provider=lambda *_args: (
            lambda _preview, _call_id: None
        ),
    )
    built = harness._build_engine(
        ObjectiveSpec("Review https://bank.test/api/accounts/B2"),
        tmp_path_factory.mktemp("run"),
        planner_model=None, revalidator=None, exporter=None,
        permission_reviewer=lambda _requests: True,
    )
    registry = built._worker._registry
    for name in BROWSER_ONLY:
        registry.register(ToolSpec(
            name, name, {"type": "object", "properties": {"url": {"type": "string"}}},
            lambda _args, _ctx: "ok", mutating=True, url_params=("url",),
        ))
    for name, url_params in BROWSER_E2E.items():
        registry.register(ToolSpec(
            name, name,
            {"type": "object", "properties": {param: {"type": "string"} for param in url_params}},
            lambda _args, _ctx: "ok", mutating=True, url_params=url_params,
        ))
    assert set(PERMISSION_TOOLS) <= set(registry.names())
    return built


def _gate_method_denied(engine, request) -> bool:
    try:
        engine._permission_gate((request,), None)  # reviewed, never granted
    except PermissionRequestDenied as exc:
        return exc.code == PermissionDenialCode.METHOD_NOT_ALLOWED
    return False


def _validator_method_rejected(engine, request) -> bool:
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
        label = f"permission_requests[0] ({request['tool']} {request['method']})"
        if label in str(exc):
            return True
        # URL syntax rules (Iter53b) are a separate mirror, see test_permission_url_validation.
        assert "permission_requests[0].url (" in str(exc), f"rejected for another reason: {exc}"
        return False
    return False


@pytest.mark.parametrize("tool", PERMISSION_TOOLS)
def test_validator_and_gate_agree_on_every_method_url_and_count(engine, tool):
    disagreements = []
    for method, url, max_calls in itertools.product(METHODS, URLS, (1, 2)):
        request = {"tool": tool, "method": method, "url": url, "max_calls": max_calls}
        validator = _validator_method_rejected(engine, request)
        gate = _gate_method_denied(engine, request)
        if validator != gate:
            disagreements.append((method, url, max_calls, validator, gate))
    assert disagreements == []


@pytest.mark.parametrize("request_, rejected", METHOD_CASES,
                         ids=[_case_id(case) for case in METHOD_CASES])
def test_named_cases_hold_at_the_gate(engine, request_, rejected):
    assert _gate_method_denied(engine, request_) is rejected


def _gate_denial(engine, request):
    """The gate's denial code, or None when it accepts. Any other exception fails the test."""
    try:
        engine._permission_gate((request,), None)
    except PermissionRequestDenied as exc:
        return exc.code
    return None


@pytest.mark.parametrize("tool", sorted(BROWSER_E2E))
def test_browser_e2e_exact_post_passes_gate_and_validator(engine, tool):
    # Regression (PR #22 review): the gate refused these tools outright (unsupported_tool,
    # then unsupported_url_parameters) although the planner validator accepted them.
    request = {"tool": tool, "method": "POST", "url": URLS[0], "max_calls": 1}
    assert _gate_denial(engine, request) is None
    assert not _validator_method_rejected(engine, request)


@pytest.mark.parametrize("tool", sorted(BROWSER_E2E))
@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE", "GET"])
def test_browser_e2e_non_post_is_rejected_by_gate_and_validator(engine, tool, method):
    request = {"tool": tool, "method": method, "url": URLS[0], "max_calls": 1}
    assert _gate_denial(engine, request) == PermissionDenialCode.METHOD_NOT_ALLOWED
    assert _validator_method_rejected(engine, request)


@pytest.mark.parametrize("tool", sorted(BROWSER_E2E))
def test_browser_e2e_query_or_wildcard_url_is_rejected_by_gate(engine, tool):
    for url in (URLS[1], "https://bank.test/api/*"):
        request = {"tool": tool, "method": "POST", "url": url, "max_calls": 1}
        assert _gate_denial(engine, request) is not None, url


@pytest.mark.parametrize("tool", sorted(BROWSER_E2E))
@pytest.mark.parametrize("extra", ["redirect_url", "callback_url"])
def test_browser_e2e_tool_with_undeclared_url_parameter_is_refused(
    engine, monkeypatch, tool, extra,
):
    # Regression (Astra round 2): only the first URL parameter was checked, so a tool
    # declaring an extra, unknown URL parameter passed the gate with that URL unbound.
    params = (*BROWSER_E2E[tool], extra)
    stub = ToolSpec(
        tool, tool, {"type": "object", "properties": {p: {"type": "string"} for p in params}},
        lambda _args, _ctx: "ok", mutating=True, url_params=params,
    )
    monkeypatch.setitem(engine._worker._registry._specs, tool, stub)
    request = {"tool": tool, "method": "POST", "url": URLS[0], "max_calls": 1}
    assert _gate_denial(engine, request) == PermissionDenialCode.UNSUPPORTED_URL_PARAMETERS


@pytest.mark.parametrize("tool", sorted(BROWSER_E2E))
def test_browser_e2e_tool_with_reordered_url_parameters_is_refused(engine, monkeypatch, tool):
    params = tuple(reversed(BROWSER_E2E[tool]))  # `url` is no longer the bound parameter
    stub = ToolSpec(
        tool, tool, {"type": "object", "properties": {p: {"type": "string"} for p in params}},
        lambda _args, _ctx: "ok", mutating=True, url_params=params,
    )
    monkeypatch.setitem(engine._worker._registry._specs, tool, stub)
    request = {"tool": tool, "method": "POST", "url": URLS[0], "max_calls": 1}
    assert _gate_denial(engine, request) == PermissionDenialCode.UNSUPPORTED_URL_PARAMETERS
