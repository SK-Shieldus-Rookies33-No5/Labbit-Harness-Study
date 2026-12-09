"""Built-in host-attested GET read verdicts of bola_verify_case (`bola_read_attestation`).

Contract owner: tools/builtin/bola/case.py (`_attested_read`), with the loop record
(loop/agent_loop.py), the engine proof (settlement.py `_bola_read_proofs`) and the checklist
attribution (report/checklist_matrix.py).

On by default (built in); an explicit `"bola_read_attestation": false` keeps the legacy mode, where
a read case is REVIEW `AUTHENTICATION_UNVERIFIED` whatever the target answered. On, the same
stored evidence decides FAIL or a scoped PASS, and only when
the host itself verified both principals, recorded all three requests under them, and can show
the route refuses an unauthenticated caller. If this breaks, a reader sees either a cross-user
read reported as "needs review" forever, or a FAIL for a claim nobody verified.

The evidence is produced by the real `http_request` and `auth_context_handoff` tools against a
mock transport, so the context IDs, credential snapshots and published identities are the ones
the host records, not test labels.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, replace
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from test_oracle_checklist import attested, bound, by_item

from base_harness.config import LoopLimits, PolicyConfig, ToolLimits
from base_harness.loop import AgentLoop
from base_harness.model import ScriptedClient
from base_harness.policy.guard import DefaultPolicyGuard
from base_harness.report.checklist_matrix import checklist_matrix, verifier_attributions
from base_harness.report.json_reporter import JsonReporter
from base_harness.run_plan import ExperimentError, load_experiment
from base_harness.server.api import _serialize_result
from base_harness.settlement import specialist_proof_accepted
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.bola.case import bola_case_tools
from base_harness.tools.builtin.common.auth_handoff import auth_context_handoff_tool
from base_harness.tools.builtin.common.http import http_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    AssurancePolicy,
    EngineRunResult,
    EngineStopReason,
    ExplorationState,
    FinishReason,
    IntentExecutionSummary,
    Message,
    ModelResponse,
    ObjectiveSpec,
    RunLifecycleStatus,
    RunResult,
    StopReason,
    ToolActivitySummary,
    ToolCall,
    ToolContext,
    ToolResult,
    ToolStatus,
    Verdict,
    VerifiedBolaReadExecution,
    WorkerExecutionArtifact,
)
from base_harness.verdict_tiers import assess_finding, finalize_assessment
from tests.test_checklist_pdf_wiring import catalog

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "https://bank.example"
WORKER = "worker"
PRINCIPALS = {
    "a": "11111111-1111-4111-8111-111111111111",
    "b": "22222222-2222-4222-8222-222222222222",
    "c": "33333333-3333-4333-8333-333333333333",
}
OBJECTS = {"a": "acct-a", "b": "acct-b", "c": "acct-c"}
OWNERS = {value: key for key, value in OBJECTS.items()}
IDS = ["owner", "own", "cross"]
ATTESTATION = "read_attestation"


def url(account: str) -> str:
    return f"{ORIGIN}/api/accounts/{OBJECTS[account]}"


class Bank:
    """A target whose object route is either broken or enforced, as configured per test."""

    def __init__(
        self, cross=200, *, anonymous=401, cache="no-store", same_identity=False, set_cookie=(),
    ):
        self.cross, self.anonymous, self.cache = cross, anonymous, cache
        self.same_identity = same_identity
        self.set_cookie = tuple(set_cookie)  # sent on every authenticated object response

    def __call__(self, request: httpx.Request) -> httpx.Response:
        token = request.headers.get("Authorization", "").removeprefix("Bearer ")
        headers = {"Cache-Control": self.cache}
        path = request.url.path
        if path == "/api/users/me":
            principal = PRINCIPALS["a" if self.same_identity else token]
            return httpx.Response(200, headers=headers, json={"id": principal})
        object_id = path.rsplit("/", 1)[-1]
        document = {"id": object_id, "balance": len(object_id) * 100, "owner": OWNERS[object_id]}
        if not token:
            if self.anonymous == 200:
                return httpx.Response(200, headers=headers, json=document)
            return httpx.Response(self.anonymous, headers=headers, json={"code": "UNAUTHORIZED"})
        headers = [*headers.items(), *(("Set-Cookie", value) for value in self.set_cookie)]
        if OWNERS[object_id] == token or self.cross == 200:
            return httpx.Response(200, headers=headers, json=document)
        return httpx.Response(self.cross, headers=headers, json={"code": "DENIED"})


class Case:
    """One worker's stored evidence and the verifier built over it."""

    def __init__(
        self, bank: Bank, *, attestation: bool, login=("a", "b"), control=True, requests=True,
        cookie_auth=False, jar_cookie=None,
    ):
        self.traffic, self.auth = TransactionStore(), AuthContextStore()
        self.traffic.bind_worker(WORKER, "run", "intent")
        self.request = http_tools(
            self.traffic, ToolLimits(), auth_store=self.auth,
            transport=httpx.MockTransport(bank),
        )[0]
        handoff = auth_context_handoff_tool(self.auth, self.traffic)
        self.published: dict[str, bool] = {}
        for account in ("a", "b", "c"):
            context = "ctx-" + account
            self.auth.register(
                context, origin=ORIGIN, headers={
                    "Authorization": "Bearer " + account,
                    **({"Cookie": "bank=" + account} if cookie_auth else {}),
                },
            )
            if jar_cookie is not None:  # a cookie left in the jar, whatever its name
                self.auth._get(context).cookies.set(
                    *jar_cookie, domain="bank.example", path="/"
                )
            if account not in login:
                continue  # a registered credential the host never bound to a login identity
            self.auth.begin_account_login("run", ORIGIN, account)
            self.auth.finish_account_login("run", ORIGIN, account, context)
            self.get(f"{ORIGIN}/api/users/me", "me-" + account, context)
            self.published[account] = not handoff.handler(
                {
                    "action": "publish", "origin": ORIGIN, "account_id": account,
                    "auth_context_id": context, "transaction_id": "me-" + account,
                    "identity_field": "id",
                },
                ToolContext(WORKER, "publish-" + account),
            ).is_error
        if control and requests:
            self.get(url("a"), "anon")
        if requests:
            self.get(url("a"), "owner", "ctx-a")
            self.get(url("b"), "own", "ctx-b")
            self.get(url("a"), "cross", "ctx-b")
        self.tool = bola_case_tools(self.traffic, self.auth, read_attestation=attestation)[0]
        self.args = {
            "operation": "read", "transaction_ids": list(IDS),
            "owner_context_id": "ctx-a", "requester_context_id": "ctx-b",
            "object_pointer": "/id", "location": "path", "path_index": 2,
        }

    def get(self, target: str, call_id: str, context: str | None = None):
        arguments = {"url": target, **({"auth_context_id": context} if context else {})}
        return self.request.handler(arguments, ToolContext(WORKER, call_id))

    def record(self, call_id: str) -> dict:
        return self.traffic.get(WORKER, call_id)

    def verify(self, **changes):
        args = {**self.args, **changes}
        evidence = frozenset(self.traffic.ids(WORKER))
        return self.tool.handler(args, ToolContext(WORKER, "verify", evidence))

    def finding(self, **changes):
        output = self.verify(**changes)
        assert not output.is_error, output.content
        (finding,) = output.findings
        assert json.loads(output.content) == json.loads(json.dumps(asdict(finding)))
        return finding


def outcome(finding) -> tuple[str, str]:
    return finding.verdict.value, finding.reason_code


def not_attested(finding) -> str:
    assert finding.verdict is Verdict.REVIEW
    state = finding.collection[ATTESTATION]
    assert state["status"] == "not_attested"
    return state["reason"]


# --------------------------------------------------------------------------- on by default


@pytest.mark.parametrize("cross", [200, 403, 404])
def test_explicit_off_keeps_every_read_case_review_and_the_default_decides_the_same_evidence(
    cross,
):
    off = Case(Bank(cross), attestation=False).finding()
    assert outcome(off) == ("REVIEW", "AUTHENTICATION_UNVERIFIED")
    assert ATTESTATION not in (off.collection or {})
    assert off.missing_evidence
    on = Case(Bank(cross), attestation=True).finding()
    assert on.verdict is (Verdict.FAIL if cross == 200 else Verdict.PASS)
    # The tool factory's default is the built-in attested mode: same evidence, same outcome
    # and attestation record as an explicit `read_attestation=True`.
    case = Case(Bank(cross), attestation=False)
    default_tool = bola_case_tools(case.traffic, case.auth)[0]
    (default,) = default_tool.handler(
        case.args, ToolContext(WORKER, "verify", frozenset(case.traffic.ids(WORKER)))
    ).findings
    assert outcome(default) == outcome(on) and default.collection == on.collection
    assert default.collection[ATTESTATION]["status"] == "attested"


# --------------------------------------------------------------------------- attested outcomes


def test_cross_user_read_of_two_host_verified_principals_is_a_fail():
    case = Case(Bank(200), attestation=True)
    assert case.published == {"a": True, "b": True}
    finding = case.finding()
    assert outcome(finding) == ("FAIL", "BOLA_CASE_READ_CONFIRMED")
    assert finding.check == "bola" and finding.missing_evidence == ()
    assert [ref.call_id for ref in finding.evidence] == IDS
    assert finding.collection["chain_evaluation"] == "BOLA_CASE_READ_CONFIRMED"
    assert finding.collection[ATTESTATION] == {
        "status": "attested",
        "principal_basis": "host_published_identity",
        "ownership_basis": "disjoint_authenticated_baselines",
        "anonymous_control_transaction_id": "anon",
        "anonymous_control_status": 401,
    }
    # The derived ownership basis is stated, and no principal UUID is published.
    text = json.dumps(asdict(finding), ensure_ascii=False)
    assert any("운영자 명부가 아니라" in item for item in finding.limitations)
    assert any("공유·위임" in item for item in finding.limitations)
    assert not any(principal in text for principal in PRINCIPALS.values())


@pytest.mark.parametrize("status", [403, 404])
def test_denied_cross_read_is_a_pass_scoped_to_this_object_and_requester(status):
    finding = Case(Bank(status), attestation=True).finding()
    assert outcome(finding) == ("PASS", "BOLA_CASE_DENIED_IN_SCOPE")
    assert finding.missing_evidence == ()
    assert any("한정된 판정" in item for item in finding.limitations)
    assert finding.collection[ATTESTATION]["status"] == "attested"


def test_operator_inventory_is_named_as_the_ownership_basis_and_needs_no_control():
    case = Case(Bank(200), attestation=True, control=False)
    case.auth.declare_owned_objects("ctx-a", {OBJECTS["a"]})
    case.auth.declare_owned_objects("ctx-b", {OBJECTS["b"]})
    for context in ("ctx-a", "ctx-b"):
        case.auth._get(context).delegated_object_ids = frozenset()
    finding = case.finding()
    assert outcome(finding) == ("FAIL", "BOLA_CASE_READ_CONFIRMED")
    assert finding.collection[ATTESTATION] == {
        "status": "attested", "principal_basis": "host_published_identity",
        "ownership_basis": "operator_inventory",
    }
    assert any("운영자 객체 인벤토리" in item for item in finding.limitations)
    # An inventory that grants the requester the object is an authorized read, never a FAIL.
    case.auth._get("ctx-b").delegated_object_ids = frozenset({OBJECTS["a"]})
    assert outcome(case.finding()) == ("REVIEW", "AUTHORIZED_ACCESS")


# --------------------------------------------------------------------------- fail closed


def test_a_requester_the_host_never_bound_to_a_login_identity_stays_review():
    finding = Case(Bank(200), attestation=True, login=("a",)).finding()
    assert not_attested(finding) == "PRINCIPAL_UNVERIFIED"
    assert outcome(finding) == ("REVIEW", "AUTHENTICATION_UNVERIFIED")
    assert any("PRINCIPAL_UNVERIFIED" in item for item in finding.limitations)


def test_two_logins_of_one_identity_are_never_two_principals():
    # The site answers both tokens with one identity: the host refuses the second publication,
    # so the second context has no verified lease and its requests are never sent.
    case = Case(Bank(200, same_identity=True), attestation=True)
    assert case.published == {"a": True, "b": False}
    assert case.record("own")["response"] is None
    assert not_attested(case.finding()) == "PRINCIPAL_UNVERIFIED"


def test_one_context_as_owner_and_requester_is_refused():
    output = Case(Bank(200), attestation=True).verify(requester_context_id="ctx-a")
    assert output.is_error and not output.findings


def test_invalidated_requester_context_stays_review():
    case = Case(Bank(200), attestation=True)
    case.auth.invalidate("ctx-b")
    assert not_attested(case.finding()) in {"PRINCIPAL_UNVERIFIED", "CREDENTIAL_SNAPSHOT_MISMATCH"}


def test_pending_revalidation_stays_review():
    case = Case(Bank(200), attestation=True)
    case.auth._get("ctx-b").revalidation_pending = True
    assert not_attested(case.finding()) == "PRINCIPAL_UNVERIFIED"


def test_route_without_an_anonymous_refusal_is_not_shown_to_be_private():
    case = Case(Bank(200), attestation=True, control=False)
    finding = case.finding()
    assert not_attested(finding) == "ANONYMOUS_CONTROL_MISSING"
    assert any("auth_context_id 없이" in item for item in finding.next_checks)
    # Paired: once the worker sends that control, the same three transactions decide.
    case.get(url("a"), "late-anon")
    decided = case.finding()
    assert outcome(decided) == ("FAIL", "BOLA_CASE_READ_CONFIRMED")
    assert decided.collection[ATTESTATION]["anonymous_control_transaction_id"] == "late-anon"


def test_object_an_anonymous_caller_can_read_is_public_not_a_fail():
    finding = Case(Bank(200, anonymous=200), attestation=True).finding()
    assert not_attested(finding) == "PUBLIC_OR_SHARED_RESOURCE"


def test_anonymous_control_that_carried_a_credential_does_not_count():
    case = Case(Bank(200), attestation=True)
    case.record("anon")["request"]["headers"].append({"name": "Cookie", "value": "sid=1"})
    assert not_attested(case.finding()) == "ANONYMOUS_CONTROL_MISSING"


def test_requester_401_is_not_an_authorization_denial():
    finding = Case(Bank(401), attestation=True).finding()
    assert not_attested(finding) == "SUSPECTED_UNCONFIRMED"


@pytest.mark.parametrize(("mutate", "reason"), [
    (lambda c: c.record("cross")["response"]["body"].update(truncated=True), "NOT_OBSERVABLE"),
    (lambda c: c.record("cross")["response"].update(status=429), "CHALLENGE_RESPONSE_NOT_DATA"),
    (lambda c: c.record("cross")["response"]["body"].update(
        text=json.dumps({"id": OBJECTS["a"], "note": "verify you are human"})),
     "CHALLENGE_RESPONSE_NOT_DATA"),
    (lambda c: c.record("owner")["response"].update(status=500), "NOT_OBSERVABLE"),
    (lambda c: c.record("cross")["execution"].update(auth_snapshot_id="as1-" + "0" * 64),
     "CREDENTIAL_SNAPSHOT_MISMATCH"),
    (lambda c: c.record("cross")["execution"].pop("auth_snapshot_id"),
     "CREDENTIAL_SNAPSHOT_MISMATCH"),
    (lambda c: c.record("cross")["request"].update(auth_context_id="ctx-a"),
     "CONFLICTING_CONTEXT"),
    (lambda c: c.record("cross")["request"].update(method="POST"), "REQUEST_NOT_GET"),
    (lambda c: c.record("cross")["response"]["body"].update(
        text=json.dumps({"id": OBJECTS["a"], "balance": 1, "owner": "a"})),
     "OWNER_VIEW_NOT_CORROBORATED"),
    (lambda c: c.record("own")["response"]["body"].update(
        text=json.dumps({"id": "acct-z", "balance": 1, "owner": "b"})),
     "BASELINE_OBJECT_MISMATCH"),
])
def test_any_missing_invariant_leaves_the_case_review(mutate, reason):
    case = Case(Bank(200), attestation=True)
    assert case.finding().verdict is Verdict.FAIL  # the unmodified evidence decides
    mutate(case)
    finding = case.finding()
    assert not_attested(finding) == reason
    assert any(reason in item for item in finding.limitations)


PREFERENCE_COOKIE = "transferGrade=vip; Path=/; SameSite=Lax"
SESSION_CHANGE = "점검 중 세션 쿠키 변경으로 인증 문맥 혼선 가능"


@pytest.mark.parametrize("cross,expected", [
    (200, ("FAIL", "BOLA_CASE_READ_CONFIRMED")),
    (403, ("PASS", "BOLA_CASE_DENIED_IN_SCOPE")),
    (404, ("PASS", "BOLA_CASE_DENIED_IN_SCOPE")),
])
def test_preference_cookie_on_a_bearer_only_api_still_attests(cross, expected):
    """Run a6049572: `Set-Cookie: transferGrade` on a bearer-only route blocked five rounds."""
    case = Case(Bank(cross, set_cookie=(PREFERENCE_COOKIE,)), attestation=True)
    assert any(
        header["name"] == "set-cookie"
        for header in case.record("cross")["response"]["headers"]
    )
    finding = case.finding()
    assert outcome(finding) == expected
    assert finding.collection[ATTESTATION]["status"] == "attested"
    # The cookie never entered a credential set: nothing is sent or fingerprinted for it.
    for context in ("ctx-a", "ctx-b"):
        assert case.auth.metadata(context)["cookie_names"] == []


@pytest.mark.parametrize("cookie,cookie_auth", [
    ("JSESSIONID=x; Path=/; HttpOnly", False),
    ("session=x; Path=/", False),
    ("auth_token=x; Path=/", False),
    # Contexts that authenticate with a cookie refuse even a preference cookie.
    (PREFERENCE_COOKIE, True),
    # A session cookie folded after a valid Expires date, and a malformed value.
    ("lang=ko; Expires=Wed, 21 Oct 2026 07:28:00 GMT, session=abc", False),
    ("transferGrade=v ip; Path=/", False),
])
def test_session_cookie_or_cookie_authenticated_contexts_stay_not_observable(
    cookie, cookie_auth,
):
    finding = Case(
        Bank(200, set_cookie=(cookie,)), attestation=True, cookie_auth=cookie_auth
    ).finding()
    assert outcome(finding) == ("REVIEW", "NOT_OBSERVABLE")
    assert not_attested(finding) == "NOT_OBSERVABLE"
    assert SESSION_CHANGE in finding.missing_evidence


def test_a_neutral_cookie_left_in_the_jar_keeps_a_preference_cookie_not_observable():
    """Astra 6.2: a context whose jar still holds a cookie sends it with every request, so it
    is not header-only even though the cookie's name looks harmless."""
    case = Case(
        Bank(200, set_cookie=(PREFERENCE_COOKIE,)), attestation=True,
        jar_cookie=("theme", "dark"),
    )
    for context in ("ctx-a", "ctx-b"):
        assert "theme" in case.auth.metadata(context)["cookie_names"]
        assert case.auth.cookie_auth_possible(context)
    finding = case.finding()
    assert outcome(finding) == ("REVIEW", "NOT_OBSERVABLE")
    assert SESSION_CHANGE in finding.missing_evidence


def test_cacheable_baseline_and_a_bystander_case_stay_review():
    assert not_attested(
        Case(Bank(200, cache="public, max-age=30"), attestation=True).finding()
    ) == "NOT_OBSERVABLE"
    case = Case(Bank(200), attestation=True, login=("a", "b", "c"))
    case.get(url("a"), "bystander", "ctx-c")
    finding = case.finding(
        transaction_ids=[*IDS, "bystander"], bystander_context_id="ctx-c"
    )
    assert finding.verdict is Verdict.REVIEW
    assert finding.collection[ATTESTATION]["status"] == "not_attested"


def test_write_cases_are_untouched_by_the_setting():
    case = Case(Bank(200), attestation=True)
    output = case.verify(operation="write", state_pointer="/balance")
    assert output.is_error  # a write case needs four transactions, as before


# --------------------------------------------------------------------------- verdict tier

LIMITS = LoopLimits(max_steps=6, max_tool_calls=40, repeat_call_limit=50)


class _Catalog:
    def get(self, name):
        return None

    def names(self):
        return ["http_request", "bola_verify_case"]

    def schemas(self):
        return []


class _Sink:
    def emit(self, event, **data):
        pass


def _loop_run(finding, *, trusted, dispatched, arguments=None, content=None, policy=True):
    """Run the real agent loop over three captures and one verifier call."""
    arguments = arguments or {"operation": "read", "transaction_ids": list(IDS)}

    class Executor:
        def execute(self, call, context):
            if call.name != "bola_verify_case":
                return ToolResult(call.id, call.name, ToolStatus.OK, "ok")
            return ToolResult(
                call.id, call.name, ToolStatus.OK,
                content if content is not None else json.dumps(asdict(finding)),
                findings=(finding,), dispatched_spec=dispatched,
            )

    def calls(*items):
        return ModelResponse(Message("assistant", tool_calls=items), FinishReason.TOOL_CALLS)

    model = ScriptedClient([
        calls(*(ToolCall(cid, "http_request", {"url": f"{ORIGIN}/{cid}"}) for cid in IDS)),
        calls(ToolCall("verify", "bola_verify_case", arguments)),
        ModelResponse(Message("assistant", "done"), FinishReason.STOP),
    ])
    loop = AgentLoop(
        model, _Catalog(), Executor(), _Sink(), LIMITS,
        trusted_bola_read_verifier=trusted,
        assurance_policy=AssurancePolicy() if policy else None,
    )
    return loop.run("verify", run_id=WORKER)


def test_loop_attests_only_the_trusted_spec_and_the_tier_is_specialist_verifier():
    case = Case(Bank(200), attestation=True)
    finding = case.finding()
    result = _loop_run(finding, trusted=case.tool, dispatched=case.tool)
    assert result.verified_bola_read_executions == (
        VerifiedBolaReadExecution(
            "verify", 0, Verdict.FAIL, "BOLA_CASE_READ_CONFIRMED", tuple(IDS)
        ),
    )
    (assessment,) = result.assessments
    assert (assessment.assurance_tier, assessment.reason_code, assessment.producer_tool) == (
        "specialist_verifier", "VERIFIER_ATTESTED", "bola_verify_case")

    other = bola_case_tools(case.traffic, case.auth, read_attestation=True)[0]
    refused = [
        dict(trusted=None, dispatched=case.tool),  # a run without the setting
        dict(trusted=case.tool, dispatched=other),  # a spec of the same name
        dict(trusted=case.tool, dispatched=case.tool, content="{}"),  # output differs
        dict(trusted=case.tool, dispatched=case.tool,
             arguments={"operation": "read", "transaction_ids": ["owner", "own", "other"]}),
        dict(trusted=case.tool, dispatched=case.tool,
             arguments={"operation": "write", "transaction_ids": list(IDS)}),
    ]
    for kwargs in refused:
        unattested = _loop_run(finding, **kwargs)
        assert unattested.verified_bola_read_executions == ()
        (lowered,) = unattested.assessments
        assert (lowered.assurance_tier, lowered.reason_code) == (
            "unassessed", "VERIFIER_OUTCOME_UNATTESTED")

    # A finding that does not state its own attestation (the legacy REVIEW, or a forged FAIL).
    forged = replace(finding, collection={"chain_evaluation": finding.reason_code})
    assert _loop_run(
        forged, trusted=case.tool, dispatched=case.tool
    ).verified_bola_read_executions == ()
    legacy = Case(Bank(200), attestation=False).finding()
    assert _loop_run(
        legacy, trusted=case.tool, dispatched=case.tool
    ).verified_bola_read_executions == ()


@pytest.mark.parametrize(("attestation", "expected"), [
    (True, ("FAIL", "specialist_verifier", "VERIFIER_ATTESTED")),
    (False, ("REVIEW", "unassessed", "AUTHENTICATION_UNVERIFIED")),
])
def test_registry_executor_and_loop_attest_the_real_tools_end_to_end(attestation, expected):
    """The spec the run registry holds is the one the executor dispatches and the loop trusts."""
    case = Case(Bank(200), attestation=attestation, requests=False)
    registry = ToolRegistry()
    registry.register_all([case.request, case.tool])
    executor = DefaultToolExecutor(
        registry, DefaultPolicyGuard(PolicyConfig(allowed_hosts=("bank.example",))), ToolLimits()
    )

    def calls(*items):
        return ModelResponse(Message("assistant", tool_calls=items), FinishReason.TOOL_CALLS)

    def get(call_id, account, context=None):
        arguments = {"url": url(account), **({"auth_context_id": context} if context else {})}
        return ToolCall(call_id, "http_request", arguments)

    model = ScriptedClient([
        calls(get("anon", "a")),
        calls(get("owner", "a", "ctx-a")),
        calls(get("own", "b", "ctx-b")),
        calls(get("cross", "a", "ctx-b")),
        calls(ToolCall("verify", "bola_verify_case", case.args)),
        ModelResponse(Message("assistant", "done"), FinishReason.STOP),
    ])
    loop = AgentLoop(
        model, registry, executor, _Sink(), LoopLimits(max_steps=8, max_tool_calls=10),
        # app.Harness passes the registry's spec only in a run with the setting.
        trusted_bola_read_verifier=registry.get("bola_verify_case") if attestation else None,
        assurance_policy=AssurancePolicy(),
    )
    result = loop.run("verify", run_id=WORKER)
    (finding,) = result.findings
    (assessment,) = result.assessments
    assert (finding.verdict.value, assessment.assurance_tier, assessment.reason_code) == expected
    assert bool(result.verified_bola_read_executions) is attestation
    assert [ref.call_id for ref in finding.evidence] == IDS


def _masked(case: Case, call_id: str, context_ref: str) -> dict:
    record = json.loads(json.dumps(case.record(call_id)))
    request = record["request"]
    request.pop("auth_context_id", None)
    if context_ref:
        request["context_ref"] = context_ref
    return record


def _artifact(case: Case, finding, *, proofs=None, control_ref="", change=None, order=None):
    """The accepted worker artifact as the engine holds it: real result, summary and records."""
    refs = {"anon": control_ref, "owner": "cr1-a", "own": "cr1-b", "cross": "cr1-b"}
    calls = order or ["anon", *IDS, "verify"]
    activities = tuple(
        ToolActivitySummary(
            call_id, "bola_verify_case" if call_id == "verify" else "http_request", ToolStatus.OK
        )
        for call_id in calls
    )
    if proofs is None:
        proofs = (VerifiedBolaReadExecution(
            "verify", 0, finding.verdict, finding.reason_code, tuple(IDS)
        ),)
    transactions = {call_id: _masked(case, call_id, ref) for call_id, ref in refs.items()}
    if change is not None:
        change(transactions)
    result = RunResult(
        WORKER, "t", StopReason.COMPLETED, "", (finding,), 1, 1, "", "",
        verified_bola_read_executions=proofs,
    )
    summary = IntentExecutionSummary(
        "intent", WORKER, 1, "x", "t", StopReason.COMPLETED, "", 1, 1,
        tool_activities=activities, evidence_ids=tuple(refs), transaction_ids=tuple(refs),
    )
    return WorkerExecutionArtifact(
        "intent", WORKER, result, "", "", summary=summary, masked_transactions=transactions,
    )


def _snapshots(finding, ids=IDS):
    return [
        SimpleNamespace(
            run_id="run", worker_run_id=WORKER, intent_id="intent", call_id=call_id,
            transaction_id=call_id, finding_check=finding.check, finding_target=finding.target,
        )
        for call_id in ids
    ]


def _accepted(artifact, finding, snapshots=None):
    return specialist_proof_accepted(
        "run", artifact, 0, "verify", _snapshots(finding) if snapshots is None else snapshots
    )


@pytest.mark.parametrize("cross", [200, 403])
def test_engine_proof_accepts_the_attested_occurrence_and_keeps_the_tier(cross):
    case = Case(Bank(cross), attestation=True)
    finding = case.finding()
    artifact = _artifact(case, finding)
    assert _accepted(artifact, finding)

    candidate = assess_finding(
        finding, policy=AssurancePolicy(), producer_tool="bola_verify_case",
        producer_call_id="verify", worker_run_id=WORKER, finding_index=0,
        verifier_attested=True,
    )
    records = {cid: artifact.masked_transactions[cid] for cid in IDS}
    final = finalize_assessment(
        finding, candidate, policy=AssurancePolicy(), worker_run_id=WORKER, finding_index=0,
        records=records, specialist_proof=True,
    )
    assert final.assurance_tier == "specialist_verifier"
    # Without the engine proof the same candidate is lowered to REVIEW.
    lowered = finalize_assessment(
        finding, candidate, policy=AssurancePolicy(), worker_run_id=WORKER, finding_index=0,
        records=records, specialist_proof=False,
    )
    assert (lowered.assurance_tier, lowered.reason_code) == (
        "unassessed", "VERIFIER_OUTCOME_UNATTESTED")


def test_engine_proof_rejects_a_record_that_no_longer_matches_the_artifact():
    case = Case(Bank(200), attestation=True)
    finding = case.finding()
    assert _accepted(_artifact(case, finding), finding)

    assert not _accepted(_artifact(case, finding, proofs=()), finding)  # no loop record
    wrong = VerifiedBolaReadExecution(
        "verify", 0, Verdict.PASS, "BOLA_CASE_DENIED_IN_SCOPE", tuple(IDS)
    )
    assert not _accepted(_artifact(case, finding, proofs=(wrong,)), finding)
    # The legacy REVIEW of a run without the setting has nothing to accept.
    legacy = Case(Bank(200), attestation=False).finding()
    assert not _accepted(_artifact(case, legacy), legacy)
    assert not _accepted(_artifact(case, finding), finding, _snapshots(finding, IDS[:2]))
    # An "anonymous control" that was sent under a context, or is not stored at all.
    assert not _accepted(_artifact(case, finding, control_ref="cr1-c"), finding)
    assert not _accepted(
        _artifact(case, finding, change=lambda records: records.pop("anon")), finding
    )

    def one_context(records):
        for call_id in ("own", "cross"):
            records[call_id]["request"]["context_ref"] = "cr1-a"

    assert not _accepted(_artifact(case, finding, change=one_context), finding)
    # A FAIL whose stored cross response is a refusal.
    assert not _accepted(
        _artifact(
            case, finding,
            change=lambda records: records["cross"]["response"].update(status=403),
        ),
        finding,
    )
    # The verifier call must come after the captures it cites.
    assert not _accepted(
        _artifact(case, finding, order=["verify", "anon", *IDS]), finding
    )


def test_loop_record_is_in_no_public_copy():
    case = Case(Bank(200), attestation=True)
    finding = case.finding()
    artifact = _artifact(case, finding)
    assert artifact.result.verified_bola_read_executions
    report = json.loads(JsonReporter().render(artifact.result))
    assert "verified_bola_read_executions" not in report["run"]
    engine_result = EngineRunResult(
        "r", ObjectiveSpec("o"), RunLifecycleStatus.COMPLETED,
        EngineStopReason.PLANNER_COMPLETED, ExplorationState("r"),
        worker_artifacts={"intent": artifact},
    )
    published = _serialize_result(engine_result)["worker_artifacts"]["intent"]["result"]
    assert "verified_bola_read_executions" not in published


# --------------------------------------------------------------------------- checklist item

TITLES = ("[전자금융] 거래 시 소유주 검증", "부적절한 이용자 인가", "SQL Injection")
READ_FAIL = "BOLA_CASE_READ_CONFIRMED"


def _bola(vid="v1", verdict=Verdict.FAIL, *, tool="bola_verify_case", code=READ_FAIL, **kw):
    record = attested(vid, "bola", verdict, tool=tool, **kw)
    return replace(record, finding=replace(record.finding, reason_code=code))


def test_attested_read_fail_fails_the_object_authorization_item_only():
    result = bound(_bola(), titles=TITLES)
    assert [item.item_id for item in catalog(TITLES).items] == ["I-1", "I-2", "I-3"]
    assert verifier_attributions(result, catalog(TITLES)) == {"v1": ("I-2",)}
    rows = by_item(checklist_matrix(result))
    assert (rows["I-2"]["verdict"], rows["I-2"]["assurance_tier"]) == (
        "FAIL", "specialist_verifier")
    # The transaction ownership item is not decided by a read of another user's object.
    assert (rows["I-1"]["verdict"], rows["I-3"]["verdict"]) == ("REVIEW", "REVIEW")


@pytest.mark.parametrize("record", [
    _bola(verdict=Verdict.PASS, code="BOLA_CASE_DENIED_IN_SCOPE"),  # one denial is not the item
    _bola(verdict=Verdict.REVIEW, code="AUTHENTICATION_UNVERIFIED"),
    _bola(tier="llm_assessed"),  # a model claim, not the verifier
    _bola(tool="report_finding"),
    _bola(code="BOLA_CASE_WRITE_CONFIRMED"),  # no attested write mode exists
])
def test_any_other_bola_finding_decides_no_item(record):
    result = bound(record, titles=TITLES)
    assert verifier_attributions(result, catalog(TITLES)) == {}
    assert {row["verdict"] for row in checklist_matrix(result)["rows"]} == {"REVIEW"}


def test_two_object_authorization_titles_bind_neither():
    titles = ("부적절한 이용자 인가", "부적절한 이용자 인가")
    assert verifier_attributions(bound(_bola(), titles=titles), catalog(titles)) == {}


# --------------------------------------------------------------------------- experiment JSON


def _experiment(tmp_path, **top):
    document = {
        "schema_version": "experiment-1", "name": "attest",
        "objective": "Check {base_url}",
        "target": {"base_url": "http://127.0.0.1:9/", "allowed_hosts": ["127.0.0.1"]},
        **top,
    }
    path = tmp_path / "experiment.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def test_setting_is_built_in_and_only_an_explicit_false_turns_it_off(tmp_path):
    default = load_experiment(_experiment(tmp_path))
    assert default.bola_read_attestation is True
    assert "bola_read_attestation" not in default.to_dict()
    on = load_experiment(_experiment(tmp_path, bola_read_attestation=True))
    assert on.bola_read_attestation is True
    assert "bola_read_attestation" not in on.to_dict()
    off = load_experiment(_experiment(tmp_path, bola_read_attestation=False))
    assert off.bola_read_attestation is False
    assert off.to_dict()["bola_read_attestation"] is False
    # Round trip: the serialized opt-out loads as the same opt-out.
    reloaded = load_experiment(_experiment(tmp_path, **{
        "bola_read_attestation": off.to_dict()["bola_read_attestation"],
    }))
    assert reloaded.bola_read_attestation is False
    for value in ("true", "false", 1, 0, None):
        with pytest.raises(ExperimentError, match="bola_read_attestation"):
            load_experiment(_experiment(tmp_path, bola_read_attestation=value))
    # An explicit `true` still declares a bola_idor run; the default and `false` do not.
    with pytest.raises(ExperimentError, match="requires bola_idor"):
        load_experiment(_experiment(
            tmp_path, bola_read_attestation=True, worker_profiles=["general"],
        ))
    assert load_experiment(
        _experiment(tmp_path, worker_profiles=["general"])
    ).bola_read_attestation is True
    assert load_experiment(_experiment(
        tmp_path, bola_read_attestation=False, worker_profiles=["general"],
    )).bola_read_attestation is False


@pytest.mark.parametrize("name", [
    "bank-full-checklist-basalt-qwen4-oracle.json",
    "bank-full-checklist-gpt-6-2-sol-oracle.json",
])
def test_bank_checklist_experiments_use_the_built_in_default(name):
    path = ROOT / "experiments" / name
    assert "bola_read_attestation" not in json.loads(path.read_text(encoding="utf-8"))
    cfg = load_experiment(path)
    assert cfg.bola_read_attestation is True
    if "group:authz_logic" in (cfg.worker_profiles_declared or ()):
        assert "bola_idor" in cfg.worker_profiles
    if "group:machine_oracle" in (cfg.worker_profiles_declared or ()):
        assert "file_download_proof" in cfg.worker_profiles


def test_body_digest_subresource_read_attests_fail_and_pass():
    case_fail = Case(Bank(200), attestation=True)
    case_fail.args.pop("object_pointer", None)
    case_fail.args["evidence_mode"] = "body_digest"
    finding_fail = case_fail.finding()
    assert outcome(finding_fail) == ("FAIL", "BOLA_CASE_FILE_READ_CONFIRMED")
    assert finding_fail.collection["chain_evaluation"] == "BOLA_CASE_FILE_READ_CONFIRMED"
    assert finding_fail.collection[ATTESTATION]["status"] == "attested"

    case_pass = Case(Bank(403), attestation=True)
    case_pass.args.pop("object_pointer", None)
    case_pass.args["evidence_mode"] = "body_digest"
    finding_pass = case_pass.finding()
    assert outcome(finding_pass) == ("PASS", "BOLA_CASE_DENIED_IN_SCOPE")
    assert finding_pass.collection[ATTESTATION]["status"] == "attested"

    # Checklist matrix attribution for BOLA_CASE_FILE_READ_CONFIRMED
    file_result = bound(_bola(code="BOLA_CASE_FILE_READ_CONFIRMED"), titles=TITLES)
    assert verifier_attributions(file_result, catalog(TITLES)) == {"v1": ("I-2",)}


# ------------------------------------------- Astra review: body_digest baselines must hold data


class _BodyBank(Bank):
    """Serves authorized object reads with a fixed body per object (empty, echo, or rich)."""

    def __init__(self, cross, bodies):
        super().__init__(cross)
        self.bodies = bodies

    def __call__(self, request: httpx.Request) -> httpx.Response:
        token = request.headers.get("Authorization", "").removeprefix("Bearer ")
        path = request.url.path
        if path != "/api/users/me" and token:
            object_id = path.rsplit("/", 1)[-1]
            if OWNERS[object_id] == token or self.cross == 200:
                return httpx.Response(
                    200,
                    headers={"Cache-Control": self.cache, "Content-Type": "application/json"},
                    content=self.bodies(object_id),
                )
        return super().__call__(request)


def _digest_case(bank: Bank) -> Case:
    case = Case(bank, attestation=True)
    case.args.pop("object_pointer", None)
    case.args["evidence_mode"] = "body_digest"
    return case


@pytest.mark.parametrize("cross", [200, 403])
@pytest.mark.parametrize("empty_owner", ["a", "b"])
@pytest.mark.parametrize("blank", [b"", b"  \n\t "])
def test_body_digest_empty_baseline_is_not_observable(cross, empty_owner, blank):
    def bodies(object_id: str) -> bytes:
        if OWNERS[object_id] == empty_owner:
            return blank
        return json.dumps({"id": object_id, "statement": "balance 900"}).encode()

    finding = _digest_case(_BodyBank(cross, bodies)).finding()
    assert finding.verdict is Verdict.REVIEW
    assert not_attested(finding) == "NOT_OBSERVABLE"


@pytest.mark.parametrize("cross", [200, 403])
@pytest.mark.parametrize(
    "echo",
    [
        lambda oid: {"id": oid},
        lambda oid: {"path": f"/api/accounts/{oid}", "id": oid, "ok": True},
        lambda oid: {"url": f"{ORIGIN}/api/accounts/{oid}", "items": [], "meta": {}},
        lambda oid: [oid, None],
    ],
)
def test_body_digest_json_that_only_echoes_the_request_stays_review(cross, echo):
    finding = _digest_case(
        _BodyBank(cross, lambda oid: json.dumps(echo(oid)).encode())
    ).finding()
    assert finding.verdict is Verdict.REVIEW
    assert not_attested(finding) == "OBJECT_PAYLOAD_UNOBSERVED"


@pytest.mark.parametrize(
    ("cross", "expected"),
    [
        (200, ("FAIL", "BOLA_CASE_FILE_READ_CONFIRMED")),
        (403, ("PASS", "BOLA_CASE_DENIED_IN_SCOPE")),
    ],
)
def test_body_digest_substantive_json_and_file_bodies_still_attest(cross, expected):
    rich = _digest_case(_BodyBank(
        cross, lambda oid: json.dumps({"id": oid, "statement": f"owner {OWNERS[oid]}"}).encode()
    )).finding()
    assert outcome(rich) == expected
    file_body = _digest_case(_BodyBank(
        cross, lambda oid: f"%PDF-1.4 statement for {OWNERS[oid]}".encode()
    )).finding()
    assert outcome(file_body) == expected


@pytest.mark.parametrize("cross", [200, 403])
@pytest.mark.parametrize(
    "envelope",
    [
        lambda oid: {"status": "ok", "items": [], "path": f"/api/accounts/{oid}"},
        lambda oid: {"success": True, "code": 200, "data": [], "id": oid},
        lambda oid: {"result": "success", "meta": {"requestId": f"r-{oid}"}, "items": []},
        lambda oid: {"status": "OK", "message": "done", "content": {}, "url": oid},
    ],
)
def test_body_digest_static_envelope_with_empty_collection_stays_review(cross, envelope):
    finding = _digest_case(
        _BodyBank(cross, lambda oid: json.dumps(envelope(oid)).encode())
    ).finding()
    assert finding.verdict is Verdict.REVIEW
    assert not_attested(finding) == "OBJECT_PAYLOAD_UNOBSERVED"


@pytest.mark.parametrize(
    ("cross", "expected"),
    [
        (200, ("FAIL", "BOLA_CASE_FILE_READ_CONFIRMED")),
        (403, ("PASS", "BOLA_CASE_DENIED_IN_SCOPE")),
    ],
)
def test_body_digest_envelope_with_object_data_still_attests(cross, expected):
    def body(oid: str) -> bytes:
        return json.dumps({
            "status": "ok", "path": f"/api/accounts/{oid}",
            "items": [{"memo": f"statement for {OWNERS[oid]}", "amount": 1500}],
        }).encode()

    assert outcome(_digest_case(_BodyBank(cross, body)).finding()) == expected


@pytest.mark.parametrize(
    ("cross", "expected"),
    [
        (200, ("FAIL", "BOLA_CASE_FILE_READ_CONFIRMED")),
        (403, ("PASS", "BOLA_CASE_DENIED_IN_SCOPE")),
    ],
)
@pytest.mark.parametrize(
    "shape",
    [
        lambda oid: {"result": [{"id": f"tx-{oid}", "amount": 100}]},
        lambda oid: {"status": "ok", "result": {"transactions": [{"memo": f"m-{oid}"}]}},
    ],
)
def test_body_digest_data_under_result_key_still_attests(cross, expected, shape):
    finding = _digest_case(
        _BodyBank(cross, lambda oid: json.dumps(shape(oid)).encode())
    ).finding()
    assert outcome(finding) == expected


@pytest.mark.parametrize("cross", [200, 403])
def test_body_digest_trivial_result_status_stays_review(cross):
    def body(oid: str) -> bytes:
        return json.dumps({"result": "ok", "success": True, "items": [], "id": oid}).encode()

    finding = _digest_case(_BodyBank(cross, body)).finding()
    assert not_attested(finding) == "OBJECT_PAYLOAD_UNOBSERVED"


# ------------------- Iter19 (d0731766): body_digest compares JSON without volatile keys


def _paged(items, *, cursor_key="nextCursor"):
    """A collection envelope whose cursor changes on every request, as in run d0731766."""
    served = iter(range(1_000))

    def body(oid: str) -> bytes:
        return json.dumps({"items": items(oid), cursor_key: f"cur-{next(served)}"}).encode()

    return body


def _transactions(oid: str) -> list[dict]:
    return [{"txId": f"tx-{OWNERS[oid]}-{n}", "memo": f"transfer {n}", "amount": 1500 + n}
            for n in range(3)]


@pytest.mark.parametrize(
    ("cross", "expected"),
    [
        (200, ("FAIL", "BOLA_CASE_FILE_READ_CONFIRMED")),
        (403, ("PASS", "BOLA_CASE_DENIED_IN_SCOPE")),
    ],
)
@pytest.mark.parametrize("cursor_key", ["nextCursor", "next_page_token", "requestId"])
def test_body_digest_identical_items_with_a_per_request_cursor_attest(cross, expected, cursor_key):
    case = _digest_case(_BodyBank(cross, _paged(_transactions, cursor_key=cursor_key)))
    owner, cross_record = case.record("owner"), case.record("cross")
    if cross == 200:
        # The raw bodies differ: before Iter19 this read stayed SUSPECTED_UNCONFIRMED.
        assert owner["response"]["body"]["text"] != cross_record["response"]["body"]["text"]
    finding = case.finding()
    assert outcome(finding) == expected
    assert finding.collection["chain_evaluation"] == expected[1]
    assert finding.collection[ATTESTATION]["status"] == "attested"


@pytest.mark.parametrize("cross", [200, 403])
@pytest.mark.parametrize("cursor_key", ["nextCursor", "requestId", "traceId"])
def test_body_digest_baselines_differing_only_in_volatile_keys_are_one_body(cross, cursor_key):
    # Both accounts get the same items; only the per-request cursor differs. Two guessed IDs
    # answered by one body are not two observed objects, cursor noise notwithstanding.
    shared = _paged(lambda oid: [{"txId": "tx-shared", "memo": "public notice"}],
                    cursor_key=cursor_key)
    finding = _digest_case(_BodyBank(cross, shared)).finding()
    assert finding.verdict is Verdict.REVIEW
    assert not_attested(finding) == "CONFLICTING_CONTEXT"
    assert "chain_evaluation" not in finding.collection


def test_body_digest_owner_body_of_only_volatile_keys_never_confirms_exposure():
    served = iter(range(1_000))

    def body(oid: str) -> bytes:
        if OWNERS[oid] == "a":
            return json.dumps({"nextCursor": f"cur-{next(served)}"}).encode()
        return json.dumps({"items": _transactions(oid)}).encode()

    finding = _digest_case(_BodyBank(200, body)).finding()
    assert finding.verdict is Verdict.REVIEW
    assert not_attested(finding) == "OBJECT_PAYLOAD_UNOBSERVED"
    assert finding.collection["chain_evaluation"] == "SUSPECTED_UNCONFIRMED"


@pytest.mark.parametrize(
    ("cross", "expected"),
    [
        (200, ("FAIL", "BOLA_CASE_FILE_READ_CONFIRMED")),
        (403, ("PASS", "BOLA_CASE_DENIED_IN_SCOPE")),
    ],
)
def test_body_digest_non_json_files_still_compare_exact_bytes(cross, expected):
    served = iter(range(1_000))

    def exact(oid: str) -> bytes:
        return f"%PDF-1.4 statement for {OWNERS[oid]}".encode()

    def stamped(oid: str) -> bytes:
        # A file whose bytes change per request is not shown to be the owner's file.
        return f"%PDF-1.4 statement for {OWNERS[oid]} /ID {next(served)}".encode()

    assert outcome(_digest_case(_BodyBank(cross, exact)).finding()) == expected
    finding = _digest_case(_BodyBank(cross, stamped)).finding()
    if cross == 200:
        assert not_attested(finding) == "SUSPECTED_UNCONFIRMED"
        assert finding.collection["chain_evaluation"] == "SUSPECTED_UNCONFIRMED"
    else:
        assert outcome(finding) == expected


# --------------- Astra 6.2: body_digest compares losslessly and strips only root envelope keys


def _served_texts(texts):
    """Serves object a's reads from `texts` in request order (owner, then cross)."""
    served = iter(texts)

    def body(oid: str) -> bytes:
        if OWNERS[oid] == "a":
            return next(served).encode()
        return json.dumps({"items": _transactions(oid)}).encode()

    return body


@pytest.mark.parametrize(("owner_text", "cross_text"), [
    # A nested domain timestamp is object data, not envelope noise.
    ('{"items":[{"memo":"statement a","createdAt":"2026-12-01T00:00:00Z"}]}',
     '{"items":[{"memo":"statement a","createdAt":"2026-12-02T00:00:00Z"}]}'),
    # json.loads keeps the last duplicate key: both would read as {"memo":..,"amount":9}.
    ('{"memo":"statement a","amount":1,"amount":9}',
     '{"memo":"statement a","amount":2,"amount":9}'),
    # Distinct decimals that one Python float cannot tell apart.
    ('{"items":[{"memo":"statement a","amount":1.0000000000000001}]}',
     '{"items":[{"memo":"statement a","amount":1.0}]}'),
])
def test_body_digest_distinct_bodies_are_never_a_false_attested_fail(owner_text, cross_text):
    finding = _digest_case(_BodyBank(200, _served_texts([owner_text, cross_text]))).finding()
    assert finding.verdict is Verdict.REVIEW
    assert not_attested(finding) == "SUSPECTED_UNCONFIRMED"
    assert finding.collection["chain_evaluation"] == "SUSPECTED_UNCONFIRMED"


@pytest.mark.parametrize("text", [
    '{"memo":"statement a","amount":1,"amount":9}',
    '{"items":[{"memo":"statement a","amount":1.0000000000000001}]}',
])
def test_body_digest_byte_identical_body_still_attests_after_a_strict_parse_fallback(text):
    # Paired allow: the strict parse refuses or keeps the body exactly, raw bytes still decide.
    finding = _digest_case(_BodyBank(200, _served_texts([text, text]))).finding()
    assert outcome(finding) == ("FAIL", "BOLA_CASE_FILE_READ_CONFIRMED")



# --------- Astra 6.2 R3: a requester baseline too deep to parse is never a distinct object


def _deep_requester(depth):
    def body(oid: str) -> bytes:
        page = {"items": _transactions(oid)}
        if OWNERS[oid] != "b":
            return json.dumps(page).encode()
        cursor = "[" * depth + "]" * depth
        return (json.dumps(page)[:-1] + ',"nextCursor":' + cursor + "}").encode()

    return body


def _serve_stored(case: Case, call_id: str, text: str, monkeypatch) -> None:
    """Replace one stored response body as the verifier reads it.

    The HTTP capture tool cannot store a body nested deeper than the JSON parser accepts
    (its secret redaction parses JSON bodies), so the deep body is put in place after capture.
    """
    original = case.traffic.get

    def get(run_id, transaction_id):
        record = original(run_id, transaction_id)
        if transaction_id == call_id and record is not None:
            data = text.encode()
            body = record["response"]["body"]
            body.update(text=text, bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
        return record

    monkeypatch.setattr(case.traffic, "get", get)


@pytest.mark.parametrize("cross", [200, 403])
def test_body_digest_requester_baseline_too_deep_to_parse_is_conflicting(cross, monkeypatch):
    case = _digest_case(_BodyBank(cross, _deep_requester(3)))
    deep = _deep_requester(10_000)("acct-b").decode()
    _serve_stored(case, "own", deep, monkeypatch)
    assert case.record("own")["response"]["body"]["text"] == deep
    finding = case.finding()
    assert finding.verdict is Verdict.REVIEW
    assert not_attested(finding) == "CONFLICTING_CONTEXT"
    assert "chain_evaluation" not in finding.collection


@pytest.mark.parametrize(
    ("cross", "expected"),
    [
        (200, ("FAIL", "BOLA_CASE_FILE_READ_CONFIRMED")),
        (403, ("PASS", "BOLA_CASE_DENIED_IN_SCOPE")),
    ],
)
def test_body_digest_requester_baseline_with_a_shallow_cursor_still_attests(cross, expected):
    # Paired allow: the same requester page with a cursor the parser reads is a distinct object.
    assert outcome(_digest_case(_BodyBank(cross, _deep_requester(3))).finding()) == expected



# --------------- Astra 6.2 R4: a denied cross body too deep to compare never attests a PASS


@pytest.mark.parametrize("cross", [403, 404])
def test_body_digest_denied_cross_body_too_deep_to_parse_withholds_the_pass(cross, monkeypatch):
    case = _digest_case(_BodyBank(cross, _deep_requester(3)))
    deep = '{"error":"denied","detail":' + "[" * 10_000 + "]" * 10_000 + "}"
    _serve_stored(case, "cross", deep, monkeypatch)
    assert case.record("cross")["response"]["status"] == cross
    finding = case.finding()
    assert finding.verdict is Verdict.REVIEW
    assert not_attested(finding) == "CONFLICTING"
    assert finding.collection["chain_evaluation"] == "CONFLICTING"


@pytest.mark.parametrize("cross", [403, 404])
def test_body_digest_denied_cross_with_a_normal_error_body_still_attests_pass(cross, monkeypatch):
    case = _digest_case(_BodyBank(cross, _deep_requester(3)))
    _serve_stored(case, "cross", '{"error":"denied","detail":[[]]}', monkeypatch)
    finding = case.finding()
    assert outcome(finding) == ("PASS", "BOLA_CASE_DENIED_IN_SCOPE")
    assert finding.collection["chain_evaluation"] == "BOLA_CASE_DENIED_IN_SCOPE"



# ------------- Astra 6.2 R5: a denied cross body identical to the owner's never attests a PASS


@pytest.mark.parametrize("cross", [403, 404])
def test_body_digest_denial_identical_to_the_owner_body_is_conflicting(cross, monkeypatch):
    case = _digest_case(_BodyBank(cross, _deep_requester(3)))
    owner_text = case.record("owner")["response"]["body"]["text"]
    _serve_stored(case, "cross", owner_text, monkeypatch)
    finding = case.finding()
    assert finding.verdict is Verdict.REVIEW
    assert not_attested(finding) == "CONFLICTING"
    assert finding.collection["chain_evaluation"] == "CONFLICTING"
