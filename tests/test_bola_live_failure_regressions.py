"""BUG-22: the BOLA manual pipeline failures recorded in live runs, replayed offline.

Contract owners: tools/builtin/bola/case.py (`bola_verify_case` citation gates),
tools/builtin/bola/inventory.py (`bola_register_inventory`) and
tools/builtin/bola/discovery_seed.py (`bola_seed_account_*`).

Inputs are the recorded failure shapes of runs 2837db70 / 73611f85 (Opus 5.5) and
27b5430f / 660f5810 (Qwen4); the worker directories are named per test. If this breaks, a
reader sees live workers spend their approval budget on calls that can never succeed, or a
real cross-user read reported as "needs review" because the host's own identity check sat
between the cited captures, or, in the other direction, a verifier that accepts captures it
must refuse.

The verifier evidence is produced by the real `http_request` and `auth_context_handoff` of
`default_tools` over a mock transport (`tests.test_auth_ensure.Kit`), so context IDs,
snapshots, published identities and store order are the ones the host records.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from base_harness.config import LoopLimits
from base_harness.loop import AgentLoop
from base_harness.tools import auth as auth_module
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.bola import discovery_seed
from base_harness.tools.builtin.bola.discovery_seed import (
    STAGE_ONE_UNAVAILABLE,
    AccountDiscoverySeedRegistry,
    ApprovedSeedList,
    bola_discovery_seed_tools,
)
from base_harness.tools.builtin.bola.inventory import (
    INVENTORY_NOT_CONFIGURED,
    bola_register_inventory_tool,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolCall, ToolContext, ToolStatus, Verdict
from tests.test_auth_ensure import BODY_MARKER, COOKIE_MARKER, ORIGIN, TOKEN, Kit, principal
from tests.test_bola_discovery_seed import (
    LIST_WORKER,
    ROOT,
    _list_review,
    _registry,
)
from tests.test_loop import ScriptedModel, Sink, response

WORKER = "bola-inq-r31"
OWNER_URL = ORIGIN + "/api/inquiries/inq-a"
OWN_URL = ORIGIN + "/api/inquiries/inq-b"
LIST_URL = ORIGIN + "/api/inquiries"


@pytest.fixture
def clock(monkeypatch):
    now = [auth_module.time.monotonic()]
    monkeypatch.setattr(auth_module.time, "monotonic", lambda: now[0])

    def advance(seconds: float) -> None:
        now[0] += seconds

    return advance


def _object(object_id: str, owner: str):
    """An inquiry route that returns the object to any authenticated caller (vulnerable) and
    refuses an anonymous one."""

    def respond(request: httpx.Request) -> httpx.Response:
        headers = {"Cache-Control": "no-store"}
        if not request.headers.get("Authorization"):
            return httpx.Response(401, json={"code": "UNAUTHORIZED"}, headers=headers)
        return httpx.Response(
            200, json={"id": object_id, "owner": owner, "subject": "inquiry of " + owner},
            headers=headers,
        )

    return respond


class Case:
    """Two published accounts (alice owns inq-a, bob owns inq-b) and one case worker."""

    def __init__(self) -> None:
        self.kit = Kit()
        self.kit.target.paths["/api/inquiries/inq-a"] = _object("inq-a", "alice")
        self.kit.target.paths["/api/inquiries/inq-b"] = _object("inq-b", "bob")
        self.kit.target.paths["/api/inquiries"] = lambda request: httpx.Response(
            200, json=[{"id": "inq-b"}], headers={"Cache-Control": "no-store"},
        )
        for account in ("alice", "bob"):
            self.kit.login(account)
            assert self.kit.ensure("login-worker", account).status is ToolStatus.OK
        self.ok: list[str] = []  # call IDs the loop would offer as evidence

    def call(self, name: str, arguments: dict[str, Any], call_id: str):
        result = self.kit.call(WORKER, name, arguments, call_id)
        if result.status is ToolStatus.OK:
            self.ok.append(call_id)
        return result

    def ensure(self, account: str, call_id: str) -> dict[str, Any]:
        result = self.call(
            "auth_context_handoff",
            {"action": "ensure", "origin": ORIGIN, "account_id": account}, call_id,
        )
        assert result.status is ToolStatus.OK, result.content
        return json.loads(result.content)

    def get(self, url: str, call_id: str, context: str | None = None):
        arguments = {"url": url, **({"auth_context_id": context} if context else {})}
        return self.call("http_request", arguments, call_id)

    def verify(self, ids: list[str], **changes: Any):
        args = {
            "operation": "read", "transaction_ids": ids,
            "owner_context_id": "ctx-alice", "requester_context_id": "ctx-bob",
            "object_pointer": "/id", "location": "path", "path_index": 2, **changes,
        }
        tool = self.kit.registry.get("bola_verify_case")
        return tool.handler(args, ToolContext(WORKER, "verify", frozenset(self.ok)))


def _quiet(text: str) -> None:
    """No credential, response body, cookie, principal or raw context ID reaches the text."""
    for value in (
        TOKEN, BODY_MARKER, COOKIE_MARKER, principal("alice"), principal("bob"),
        "ctx-alice", "ctx-bob", "inquiry of alice",
    ):
        assert value not in text


def _r31(case: Case, clock) -> None:
    """660f5810/bola-inq-r31: owner baseline, then the requester's ensure revalidated an
    expired lease (its identity GET is stored in this worker), then own and cross reads."""
    assert case.ensure("alice", "ensure-alice")["state"] == "fresh"
    assert case.get(OWNER_URL, "owner", "ctx-alice").status is ToolStatus.OK
    clock(301)
    revalidated = case.ensure("bob", "ensure-bob")
    assert revalidated["state"] == "revalidated"
    assert revalidated["identity_transaction_id"] == "ensure-bob"
    assert case.get(OWN_URL, "own", "ctx-bob").status is ToolStatus.OK
    assert case.get(OWNER_URL, "cross", "ctx-bob").status is ToolStatus.OK
    assert case.get(OWNER_URL, "anon").status is ToolStatus.OK


# --------------------------------------------------------------- bola_verify_case: accepted


def test_revalidation_identity_check_between_cited_reads_no_longer_blocks_the_case(clock):
    case = Case()
    _r31(case, clock)
    # The host stored its identity GET between the owner baseline and the requester's reads.
    assert case.kit.traffic.ids(WORKER) == ["owner", "ensure-bob", "own", "cross", "anon"]
    output = case.verify(["owner", "own", "cross"])
    assert not output.is_error, output.content
    (finding,) = output.findings
    assert (finding.verdict, finding.reason_code) == (Verdict.FAIL, "BOLA_CASE_READ_CONFIRMED")
    assert [ref.call_id for ref in finding.evidence] == ["owner", "own", "cross"]
    assert finding.collection["read_attestation"] == {
        "status": "attested",
        "principal_basis": "host_published_identity",
        "ownership_basis": "disjoint_authenticated_baselines",
        "anonymous_control_transaction_id": "anon",
        "anonymous_control_status": 401,
    }


def test_the_same_case_is_recorded_as_a_verified_read_by_the_real_agent_loop(clock):
    """The loop record the engine settles from (`verified_bola_read_executions`) accepts the
    case too: three http_request captures, verifier after them."""
    case = Case()
    owner_served = case.kit.target.paths["/api/inquiries/inq-a"]
    served: list[str] = []

    def owner_then_expire(request: httpx.Request) -> httpx.Response:
        served.append(request.headers.get("Authorization", ""))
        if len(served) == 1:
            clock(301)  # bob's lease runs out right after the owner baseline
        return owner_served(request)

    case.kit.target.paths["/api/inquiries/inq-a"] = owner_then_expire
    handoff = {"action": "ensure", "origin": ORIGIN}
    calls = [
        ToolCall("ensure-alice", "auth_context_handoff", {**handoff, "account_id": "alice"}),
        ToolCall("owner", "http_request", {"url": OWNER_URL, "auth_context_id": "ctx-alice"}),
        ToolCall("ensure-bob", "auth_context_handoff", {**handoff, "account_id": "bob"}),
        ToolCall("own", "http_request", {"url": OWN_URL, "auth_context_id": "ctx-bob"}),
        ToolCall("cross", "http_request", {"url": OWNER_URL, "auth_context_id": "ctx-bob"}),
        ToolCall("anon", "http_request", {"url": OWNER_URL}),
        ToolCall("verify", "bola_verify_case", {
            "operation": "read", "transaction_ids": ["owner", "own", "cross"],
            "owner_context_id": "ctx-alice", "requester_context_id": "ctx-bob",
            "object_pointer": "/id", "location": "path", "path_index": 2,
        }),
    ]
    case.kit.bind(WORKER)
    model = ScriptedModel([*(response(call) for call in calls), response(text="done")])
    result = AgentLoop(
        model, case.kit.registry, case.kit.executor, Sink(), LoopLimits(),
        # The composition root's exact spec object, as app.py passes it.
        trusted_bola_read_verifier=case.kit.registry.get("bola_verify_case"),
    ).run("task", run_id=WORKER)
    assert case.kit.traffic.ids(WORKER) == ["owner", "ensure-bob", "own", "cross", "anon"]
    (finding,) = result.findings
    assert (finding.verdict, finding.reason_code) == (Verdict.FAIL, "BOLA_CASE_READ_CONFIRMED")
    (proof,) = result.verified_bola_read_executions
    assert proof.verifier_call_id == "verify"
    assert proof.evidence_call_ids == ("owner", "own", "cross")


# --------------------------------------------------------------- bola_verify_case: refused


def test_identity_check_after_its_context_was_cited_still_breaks_the_order(clock):
    """Paired refusal: the requester's session is rechecked between its own two cited reads,
    so the cited reads may straddle a credential change."""
    case = Case()
    case.ensure("alice", "ensure-alice")
    case.ensure("bob", "ensure-bob-1")
    case.get(OWNER_URL, "owner", "ctx-alice")
    case.get(OWN_URL, "own", "ctx-bob")
    clock(301)
    assert case.ensure("bob", "ensure-bob-2")["state"] == "revalidated"
    case.get(OWNER_URL, "cross", "ctx-bob")
    case.get(OWNER_URL, "anon")
    output = case.verify(["owner", "own", "cross"])
    assert output.is_error and not output.findings
    assert "[not_consecutive]" in output.content
    assert "1 other capture(s) of this worker lie between the cited ones" in output.content
    _quiet(output.content)


def test_an_object_request_between_cited_reads_still_breaks_the_order(clock):
    """Paired refusal: only an identity check is tolerated, never another object or list
    request (27b5430f/bola_acct_detail_r13 cited a list GET as a baseline)."""
    case = Case()
    case.ensure("alice", "ensure-alice")
    case.ensure("bob", "ensure-bob")
    case.get(OWNER_URL, "owner", "ctx-alice")
    case.get(LIST_URL, "list", "ctx-bob")
    case.get(OWN_URL, "own", "ctx-bob")
    case.get(OWNER_URL, "cross", "ctx-bob")
    output = case.verify(["owner", "own", "cross"])
    assert output.is_error and not output.findings
    assert "[not_consecutive]" in output.content
    assert "list: GET /api/inquiries -> 200 (requester_context)" in output.content
    _quiet(output.content)


def test_out_of_order_ids_name_the_collection_order_instead_of_reordering(clock):
    """660f5810/bola-inq-r30 and 27b5430f/bolaacct24a listed back-to-back captures out of
    order. Roles follow collection order, so the host names that order and decides nothing."""
    case = Case()
    case.ensure("alice", "ensure-alice")
    case.ensure("bob", "ensure-bob")
    case.get(OWNER_URL, "owner", "ctx-alice")
    case.get(OWN_URL, "own", "ctx-bob")
    case.get(OWNER_URL, "cross", "ctx-bob")
    case.get(OWNER_URL, "anon")
    output = case.verify(["own", "owner", "cross"])
    assert output.is_error and not output.findings
    assert "[not_consecutive]" in output.content
    assert 'collection order, which is ["owner", "own", "cross"]' in output.content
    assert "[cited #1] owner: GET /api/inquiries/inq-a -> 200 (owner_context)" in output.content
    assert "[cited #0] own: GET /api/inquiries/inq-b -> 200 (requester_context)" in output.content
    assert "anon: GET /api/inquiries/inq-a -> 401 (no auth context)" in output.content
    _quiet(output.content)
    (finding,) = case.verify(["owner", "own", "cross"]).findings
    assert finding.verdict is Verdict.FAIL


def test_unusable_citations_name_the_position_without_echoing_the_id(clock):
    """660f5810/bola-inq-r29 and -cross-r27 cited `<call>.identity`; -final-r26 cited a worker
    run ID; 2837db70/R9_bola_transfers_limits cited a request that failed on an expired
    lease. Each is named by position; the invented strings are never echoed."""
    case = Case()
    case.ensure("alice", "ensure-alice")
    case.ensure("bob", "ensure-bob")
    case.get(OWNER_URL, "owner", "ctx-alice")
    case.get(OWN_URL, "own", "ctx-bob")
    clock(301)
    failed = case.get(OWNER_URL, "cross", "ctx-bob")
    assert failed.status is not ToolStatus.OK  # stored, but the tool call failed
    invented = "call_INVENTED<script>.identity"
    output = case.verify(["owner", invented, "cross"])
    assert output.is_error and not output.findings
    assert output.content.startswith(
        "Use successful HTTP transactions from this run only [unusable_transaction]: "
    )
    assert "transaction_ids[1] is no HTTP capture of this worker" in output.content
    assert "transaction_ids[2] did not finish as a successful tool call" in output.content
    assert "transaction_ids[0]" not in output.content
    assert invented not in output.content and "INVENTED" not in output.content
    _quiet(output.content)


def test_too_many_ids_name_the_case_shape_and_the_identity_check(clock):
    """660f5810/bola-inq-r30 cited identity, owner, cross, own, reverse and anonymous GETs."""
    case = Case()
    _r31(case, clock)
    output = case.verify(["owner", "ensure-bob", "own", "cross", "anon"])
    assert output.is_error and not output.findings
    assert "[transaction_count]" in output.content
    assert "(1) owner_baseline" in output.content and "(3) cross_read" in output.content
    assert "Do not cite identity, list, anonymous or failed requests" in output.content
    assert (
        "[cited #1] ensure-bob: GET /api/users/me -> 200 (requester_context, identity check)"
        in output.content
    )
    _quiet(output.content)


def test_account_labels_as_contexts_are_named_as_unknown(clock):
    """660f5810/bola-account-detail-r12b passed account labels as context IDs."""
    case = Case()
    _r31(case, clock)
    output = case.verify(["owner", "own", "cross"], owner_context_id="test1")
    assert output.is_error and not output.findings
    assert output.content.startswith(
        "Unknown authentication context [unknown_context]: owner_context_id must be"
    )
    assert "test1" not in output.content


# --------------------------------------------------------------- bola_register_inventory


def _inventory_capture(context_id: str) -> dict:
    return {
        "run_id": "run", "transaction_id": "list",
        "request": {
            "method": "GET", "url": "https://example.test/api/accounts",
            "auth_context_id": context_id, "headers": [], "body": {"text": ""},
        },
        "response": {
            "status": 200,
            "headers": [{"name": "Content-Type", "value": "application/json"}],
            "body": {
                "state": "captured", "truncated": False,
                "text": json.dumps([{"id": "acct-42"}]),
            },
        },
        "execution": {"error": None, "timeout": False},
    }


def test_unconfigured_inventory_says_so_up_front_and_in_every_call():
    """2837db70/R9_bola_inquiries_related and R9_bola_transfers_limits: the default tool set
    registers the tool with no operator confirmation, so 4 of 4 calls failed generically."""
    store, auth = TransactionStore(), AuthContextStore()
    auth.register("ctx-a", origin="https://example.test")
    store.add("run", _inventory_capture("ctx-a"))
    tool = bola_register_inventory_tool(store, auth)
    assert "Not available in this run" in tool.description
    assert "inventory_not_configured" in tool.description
    output = tool.handler(
        {"auth_context_id": "ctx-a", "transaction_ids": ["list"]},
        ToolContext("run", "register", frozenset({"list"})),
    )
    assert output.is_error and output.content == INVENTORY_NOT_CONFIGURED
    assert "Do not retry" in output.content
    assert "bola_verify_case does not need it" in output.content
    assert auth.object_access("ctx-a", "acct-42") == "unknown"
    configured = bola_register_inventory_tool(
        store, auth, confirmed_objects={("run", "list", "ctx-a"): frozenset({"acct-42"})},
    )
    assert "Not available" not in configured.description


@pytest.mark.parametrize(
    ("failure", "code", "position"),
    [
        ("unconfirmed", "not_operator_confirmed", 1),
        ("not_evidence", "not_direct_capture", 1),
        ("tampered", "capture_changed", 1),
        ("partial", "not_complete_json_get", 1),
        ("not_json", "not_complete_json_get", 1),
        ("unknown_id", "confirmed_ids_not_observed", 1),
        ("new_registration", "context_unavailable", None),
        ("arguments", "invalid_arguments", None),
    ],
)
def test_configured_inventory_rejection_names_code_and_position(failure, code, position):
    store, auth = TransactionStore(), AuthContextStore()
    auth.register("ctx-a", origin="https://example.test")
    approvals = {}
    for index, call_id in enumerate(("first", "second")):
        record = _inventory_capture("ctx-a")
        record["transaction_id"] = call_id
        if index == 1 and failure == "partial":
            record["response"]["body"]["truncated"] = True
        if index == 1 and failure == "not_json":
            record["response"]["headers"] = [{"name": "Content-Type", "value": "text/html"}]
        store.add("run", record)
        if index == 0 or failure != "unconfirmed":
            confirmed = "acct-43" if index == 1 and failure == "unknown_id" else "acct-42"
            approvals[("run", call_id, "ctx-a")] = frozenset({confirmed})
    tool = bola_register_inventory_tool(store, auth, confirmed_objects=approvals)
    if failure == "tampered":
        store.get("run", "second")["request"]["url"] += "/changed"
    if failure == "new_registration":
        auth.clear()
        auth.register("ctx-a", origin="https://example.test")
    evidence = {"first"} if failure == "not_evidence" else {"first", "second"}
    arguments: dict[str, Any] = {"auth_context_id": "ctx-a", "transaction_ids": ["first", "second"]}
    if failure == "arguments":
        arguments["context_ref"] = "cr1-" + "0" * 32
    output = tool.handler(arguments, ToolContext("run", "register", frozenset(evidence)))
    assert output.is_error
    assert output.content.startswith(
        f"Inventory requires operator-confirmed, complete authenticated evidence [{code}]: "
    )
    where = f"transaction_ids[{position}] " if position is not None else ""
    assert output.content.split(f"[{code}]: ", 1)[1].startswith(where)
    assert auth.object_access("ctx-a", "acct-42") == "unknown"  # all or nothing


# --------------------------------------------------------------- bola_seed_account_*


def test_seed_tools_state_the_stage_precondition_and_the_way_forward():
    """73611f85/bola_seed_accounts_r3 and 27b5430f/bola_account_seed_r5: the planner named
    the tool in ordinary bola_idor intents, where no discovery stage is open."""
    seen: list[dict] = []

    def no_stage(args: dict, context: ToolContext) -> None:
        seen.append(args)
        return None

    tools = bola_discovery_seed_tools(object(), no_stage, no_stage)  # type: ignore[arg-type]
    for spec in tools:
        assert "Works only in an intent the planner opened as this discovery stage" in (
            spec.description
        )
    args = {
        "account_id": "test1", "auth_context_id": "ctx-a",
        "js_source_worker_run_id": "421bfa01529d40c5b12ab6b58d793090",
        "js_transaction_id": "call_aa1bda9431014ac58b18ec6c",
        "identity_transaction_id": "call_ae52098fbf014371a2c42dc7",
        "list_transaction_id": "call_4330dab97d8348b388af9bae",
    }
    output = tools[0].handler(args, ToolContext("bola_seed_accounts_r3", "seed"))
    assert output.is_error and output.content == STAGE_ONE_UNAVAILABLE
    assert "[stage_not_open]" in output.content and "Do not retry" in output.content
    assert "A read case needs no seed receipt" in output.content
    assert not any(value in output.content for value in args.values())
    assert seen == [args]


def test_in_stage_list_rejection_names_its_code(tmp_path, monkeypatch):
    """27b5430f/bolaret36b passed one transaction ID as both identity and list GET."""
    registry, _store, _approvals = _registry(tmp_path, monkeypatch)
    review = _list_review()
    same = ApprovedSeedList(**{
        **{field: getattr(review, field) for field in review.__slots__},
        "list_transaction_id": review.identity_transaction_id,
    })
    list_tool = bola_discovery_seed_tools(
        registry, lambda args, context: same, lambda args, context: None,
    )[0]
    output = list_tool.handler({}, ToolContext(LIST_WORKER, "seed"))
    assert output.is_error
    assert output.content.startswith(
        "REVIEW: account list discovery evidence incomplete [same_transaction]: "
    )
    assert registry.list_receipts(ROOT) == ()
    # Paired acceptance: the correct review pins.
    ok = bola_discovery_seed_tools(
        registry, lambda args, context: review, lambda args, context: None,
    )[0].handler({}, ToolContext(LIST_WORKER, "seed"))
    assert not ok.is_error and json.loads(ok.content)["object_id"] == "account-a"


def test_unexplained_seed_rejection_keeps_the_bare_sentence(tmp_path, monkeypatch):
    registry, _store, _approvals = _registry(tmp_path, monkeypatch)
    review = _list_review()
    expired = ApprovedSeedList(**{
        **{field: getattr(review, field) for field in review.__slots__},
        "expires_at": datetime.now(UTC) - timedelta(seconds=1),
    })
    output = bola_discovery_seed_tools(
        registry, lambda args, context: expired, lambda args, context: None,
    )[0].handler({}, ToolContext(LIST_WORKER, "seed"))
    assert output.content == (
        "REVIEW: account list discovery evidence incomplete [scope_invalid]: "
        "The stage review is incomplete or expired. Do not retry with other IDs; "
        "report REVIEW naming this code."
    )

    class Boom(AccountDiscoverySeedRegistry):
        def pin_list(self, review):  # an auth-store refusal carries no fixed text
            raise auth_module.AuthContextError("internal detail")

    boom = Boom(registry.store, registry.auth, registry.approval_lookup)
    bare = bola_discovery_seed_tools(
        boom, lambda args, context: review, lambda args, context: None,
    )[0].handler({}, ToolContext(LIST_WORKER, "seed"))
    assert bare.content == "REVIEW: account list discovery evidence incomplete"


def test_every_static_seed_rejection_has_a_code_and_a_remedy():
    source = Path(discovery_seed.__file__).read_text(encoding="utf-8")
    body = source[: source.index("STAGE_ONE_UNAVAILABLE = (")]
    raised = {part.split('"')[1] for part in body.split("raise ValueError(")[1:]}
    # Type guards on the application's own review object; no model argument reaches them.
    internal = {"invalid stage-one review", "invalid stage-two review",
                "invalid transactions review"}
    table = discovery_seed._SEED_REJECTIONS
    assert raised - internal == set(table)
    assert all(
        code.replace("_", "").isalnum() and remedy.endswith(".")
        for code, remedy in table.values()
    )
