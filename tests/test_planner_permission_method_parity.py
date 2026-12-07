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
)
# Registered only with a browser configuration; stubbed with the real tools' flags
# (mutating=True, url_params=("url",)).
BROWSER_ONLY = ("xss_browser_probe_post", "xss_browser_cookie_login", "xss_send_png_attachment")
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
        assert label in str(exc), f"rejected for another reason: {exc}"
        return True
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
