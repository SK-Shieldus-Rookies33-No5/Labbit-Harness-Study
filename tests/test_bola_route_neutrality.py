"""Target-site BOLA paths stay out of engine code; list-collection briefs are sufficient.

Contract (user decision 2026-12-02, defect register "BOLA discovery stage is fixed to
one target's API paths"): the planner, app wiring and operator CLI read target paths
from base_harness.bola_routes. The planner messages built from those definitions must
stay byte-identical, except the list-collection brief, which must tell the planner
everything _list_collection_issue checks so the first decision is accepted.
"""

import json
import re
from pathlib import Path

from base_harness import bola_routes
from base_harness.model import ScriptedClient
from base_harness.planner import Planner
from base_harness.tools import ToolRegistry
from base_harness.types import (
    ExplorationState,
    IntentExecutionSummary,
    IntentTask,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    RunConstraints,
    StopReason,
    ToolActivitySummary,
    ToolSpec,
    ToolStatus,
)
from tests.test_planner import observed_account_route, text

SRC = Path(__file__).resolve().parent.parent / "src" / "base_harness"
TARGET_PATHS = re.compile(r"/api/users/me|/api/accounts|/api/inquiries")


def test_engine_code_names_no_target_site_paths():
    files = [*sorted((SRC / "planner").rglob("*.py")), SRC / "app.py",
             SRC / "bola_operator_cli.py"]
    hits = [
        f"{path.relative_to(SRC)}:{number}: {line.strip()}"
        for path in files
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if TARGET_PATHS.search(line)
    ]
    assert hits == []


def test_route_definitions_match_the_former_engine_literals():
    # Expected values are the literals planning.py and app.py carried before the move.
    assert bola_routes.ACCOUNT_OBJECT_ROUTE.pattern == r"/api/accounts/\{object\}(?:/[^{}]*)?"
    assert bola_routes.ACCOUNT_DETAIL_LEAD.pattern == r"/api/accounts/\{[A-Za-z_][A-Za-z0-9_]*\}"
    assert bola_routes.ACCOUNT_TRANSACTIONS_LEAD.pattern == (
        r"/api/accounts/\{[A-Za-z_][A-Za-z0-9_]*\}/transactions"
    )
    assert bola_routes.INQUIRY_DETAIL_LEAD.pattern == (
        r"/api/inquiries/\{[A-Za-z_][A-Za-z0-9_]*\}"
    )
    root = "https://bank.example"
    # Order is part of the contract: the dicts are printed into planner messages.
    assert list(bola_routes.account_list_grants(root).items()) == [
        (root + "/api/users/me", 2), (root + "/api/accounts", 2),
    ]
    assert list(bola_routes.inquiry_list_grants(root).items()) == [
        (root + "/api/users/me", 2), (root + "/api/inquiries", 2),
    ]
    assert list(bola_routes.inquiry_family_grants(root, root + "/api/inquiries/q1").items()) == [
        (root + "/api/users/me", 1), (root + "/api/inquiries", 1),
        (root + "/api/inquiries/q1", 1),
    ]
    assert bola_routes.DISCOVERY_STAGE_TOOLS == {
        "list": "bola_seed_account_list",
        "detail": "bola_seed_account_detail",
        "transactions": "bola_seed_account_transactions",
        "inquiry_list": "bola_seed_inquiry_list",
        "inquiry_family": "bola_pin_inquiry_family",
    }


class BriefReadingClient(ScriptedClient):
    """Builds its first decision only from the pre-decision brief for one candidate.

    Without a brief it guesses a verify-case shape, which the harness rejects; the
    scripted fallback then supplies the correct collection so the retry is visible.
    """

    def __init__(self, candidate_id, fallback):
        super().__init__([text(json.dumps(fallback))])
        self._candidate_id = candidate_id
        self.briefs = []

    def complete(self, messages, tools):
        if self.calls:
            return super().complete(messages, tools)
        self.calls.append((list(messages), list(tools)))
        # Harness briefs are plain-text user messages; the state payload is JSON.
        brief = next((m.content for m in reversed(messages) if m.role == "user"
                      and not m.content.startswith("{")
                      and self._candidate_id in m.content), "")
        self.briefs.append(brief)
        profile = re.search(r"one (\w+) intent", brief)
        tools_used = re.search(r"using ([a-z_, ]+?) with max_steps", brief)
        steps = re.search(r"max_steps >= (\d+)", brief)
        calls = re.search(r"max_tool_calls >= (\d+)", brief)
        grants = re.findall(r"(https?://\S+?) \((\d+)\)", brief)
        if not (profile and tools_used and steps and calls and grants):
            guess = {
                "action": "continue", "summary": "verify", "intents": [{
                    "id": "guess", "profile_id": "bola_idor", "intent": "verify",
                    "task": "Verify", "instructions": "verify object",
                    "tools": ["http_request", "auth_context_handoff", "bola_verify_case"],
                    "max_steps": 8, "max_tool_calls": 8,
                    "bola_candidate_id": self._candidate_id,
                }],
            }
            return text(json.dumps(guess))
        names = re.split(r", | and ", tools_used.group(1))
        decision = {
            "action": "continue", "summary": "collect lists from brief", "intents": [{
                "id": "from_brief", "profile_id": profile.group(1), "intent": "pin lists",
                "task": "Pin account lists", "instructions": "Follow the brief",
                "tools": names, "max_steps": int(steps.group(1)),
                "max_tool_calls": int(calls.group(1)),
                "bola_candidate_id": self._candidate_id,
            }],
            "permission_requests": [
                {"tool": "http_request", "method": "GET", "url": url, "max_calls": int(count)}
                for url, count in grants
            ],
            "permission_intents": {str(index): ["from_brief"] for index in range(len(grants))},
        }
        return text(json.dumps(decision))


class NoReceipts:
    def list_receipts(self, _run_id, _candidate_id):
        return ()


def _registry():
    registry = ToolRegistry()
    registry.register_all(ToolSpec(
        name, name, {"type": "object"}, lambda _args, _ctx: "unused",
    ) for name in ("http_request", "auth_context_handoff", "bola_pin_account_list",
                   "bola_verify_case"))
    return registry


def _fallback(candidate_id):
    return {
        "action": "continue", "summary": "collect lists", "intents": [{
            "id": "fallback", "profile_id": "bola_idor", "intent": "pin lists",
            "task": "Pin lists", "instructions": "pin",
            "tools": ["http_request", "auth_context_handoff", "bola_pin_account_list"],
            "max_steps": 8, "max_tool_calls": 8, "bola_candidate_id": candidate_id,
        }],
        "permission_requests": [
            {"tool": "http_request", "method": "GET",
             "url": "https://bank.example/api/users/me", "max_calls": 2},
            {"tool": "http_request", "method": "GET",
             "url": "https://bank.example/api/accounts", "max_calls": 2},
        ],
        "permission_intents": {"0": ["fallback"], "1": ["fallback"]},
    }


SPEC = ObjectiveSpec("Check BOLA", constraints=RunConstraints(max_planner_steps_per_round=3))
EXPECTED_GRANTS = (
    {"tool": "http_request", "method": "GET",
     "url": "https://bank.example/api/users/me", "max_calls": 2},
    {"tool": "http_request", "method": "GET",
     "url": "https://bank.example/api/accounts", "max_calls": 2},
)


def _assert_first_attempt_accepted(model, result, candidate_id):
    assert model.briefs and model.briefs[0], "no pre-decision list-collection brief"
    assert len(model.calls) == 1, "first decision built from the brief was rejected"
    assert result.action is PlannerAction.CONTINUE
    assert result.intents[0].id == "from_brief"
    assert result.intents[0].bola_candidate_id == candidate_id
    assert result.intents[0].profile_id == "bola_idor"
    assert "bola_pin_account_list" in result.intents[0].tools
    assert "http_send" not in result.intents[0].tools
    assert result.permission_requests == EXPECTED_GRANTS
    # The worker still receives the unchanged collection appendix.
    assert "does not complete object" in result.intents[0].instructions


def test_initial_list_collection_brief_lets_first_decision_pass():
    route = observed_account_route()
    model = BriefReadingClient(route.candidate_id, _fallback(route.candidate_id))
    result = Planner(model, _registry(), bola_list_registry=NoReceipts()).decide(
        SPEC, ExplorationState("run", bola_candidates=(route,)),
    )
    _assert_first_attempt_accepted(model, result, route.candidate_id)


def test_pending_list_collection_brief_lets_first_decision_pass():
    route = observed_account_route()
    prior = IntentTask(
        "old_list", "inspect", "Fetch list", "Use observed list", ("http_request",),
        3, 2, bola_candidate_id=route.candidate_id,
    )
    summary = IntentExecutionSummary(
        "old_list", "w-old", 1, "inspect", "", StopReason.COMPLETED,
        "List only", 2, 2, transaction_ids=("list",),
        tool_activities=(ToolActivitySummary(
            "list", "http_request", ToolStatus.OK, "https://bank.example/api/accounts",
        ),),
    )
    state = ExplorationState(
        "run", round_index=1,
        decisions=(PlannerDecision(1, PlannerAction.CONTINUE, "list", (prior,)),),
        summaries=(summary,), bola_candidates=(route,),
    )
    model = BriefReadingClient(route.candidate_id, _fallback(route.candidate_id))
    result = Planner(model, _registry(), bola_list_registry=NoReceipts()).decide(SPEC, state)
    assert model.briefs[0].startswith(
        f"Selected GET candidate {route.candidate_id} at {route.url} has no complete "
        "pinned owner/requester account-list receipt pair. Collect and pin exact "
        "identity and account lists in one bounded worker before the case round."
    )
    _assert_first_attempt_accepted(model, result, route.candidate_id)
