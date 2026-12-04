"""Offline bank for the BOLA read coverage ledger (stage 1b).

Every worker here runs the real AgentLoop over real tools (http_request, api_inventory,
bola_verify_case) against a mock transport, is summarized by the real `_summarize_worker`
through the real `_ForwardingEventSink`, and is settled by the real ExplorationEngine. Only the
model (scripted tool calls), the planner (scripted decisions) and the browser (a stub
`browser_login` returning the real tool's result shape) are stand-ins.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import httpx

from base_harness.app import (
    _ForwardingEventSink,
    _LoopIntentWorker,
    _summarize_worker,
    _write_engine_reports,
)
from base_harness.audit.jsonl import JsonlEventLog
from base_harness.config import LoopLimits, PolicyConfig, ToolLimits
from base_harness.engine import ExplorationEngine, RunManager
from base_harness.loop import AgentLoop
from base_harness.model import ScriptedClient
from base_harness.policy import DefaultPolicyGuard
from base_harness.run_db import NAME
from base_harness.settlement import (
    COVERAGE_COLUMNS,
    Criteria,
    Rule,
    SettlementStore,
    coverage_scope_attempt,
    coverage_unit_id,
)
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.bola.case import bola_case_tools
from base_harness.tools.builtin.common.api_inventory import api_inventory_tool
from base_harness.tools.builtin.common.auth_handoff import auth_context_handoff_tool
from base_harness.tools.builtin.common.http import http_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    EventType,
    FinishReason,
    IntentExecutionSummary,
    IntentTask,
    Message,
    ModelResponse,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    PlannerFinalization,
    RunResult,
    StopReason,
    ToolCall,
    ToolOutput,
    ToolSpec,
    ToolStatus,
    WorkerExecutionArtifact,
)
from base_harness.worker_profiles import load_snapshot

ORIGIN = "https://bank.test"
ROUTE = ORIGIN + "/api/accounts/{object}"
SCOPE = '{"bola":{"methods":["GET"]}}'
ATTEMPT = coverage_scope_attempt(SCOPE)
RULE = Rule(
    "coverage_bola", "csv", required=True, allow_empty=True, columns=COVERAGE_COLUMNS,
    attempts=(ATTEMPT,), producer="coverage_ledger",
)
UNIT = coverage_unit_id("bola", ["GET", ORIGIN, "/api/accounts/{object}", []])
POLICY = PolicyConfig(allowed_hosts=("bank.test",))
OBJECTS = {"a": "A1", "b": "B2", "c": "C3"}
PRINCIPALS = {
    "a": "11111111-1111-4111-8111-111111111111",
    "b": "22222222-2222-4222-8222-222222222222",
    "c": "33333333-3333-4333-8333-333333333333",
    "-": "00000000-0000-4000-8000-000000000000",
}
SCRIPT = '"GET /api/accounts/{object}";'
SHELL = '<html><body><script src="/app.js"></script></body></html>'

# Default for ScriptedPlanner: every profile on disk (resolved at construction).
_FULL_SNAPSHOT: Any = object()


def declared(objective: str = "Inspect the bank") -> ObjectiveSpec:
    """An objective that declares BOLA read coverage, as `apply_coverage_checks` builds it."""
    return ObjectiveSpec(
        objective, criteria=Criteria((RULE,)), metadata={"coverage_scope": SCOPE},
    )


class Bank:
    """Mock target plus the run-wide stores and tools of one harness run."""

    def __init__(
        self, *, cross_status: int = 200, no_store: bool = True, script: str = SCRIPT,
        shell_for_unknown: bool = False, public_objects: tuple[str, ...] = (),
        failing_logins: tuple[str, ...] = (), require_permissions: bool = False,
        read_gate=None, policy_reviewer=None, credentials=None,
    ) -> None:
        self.cross_status = cross_status
        self.no_store = no_store
        self.script = script
        self.shell_for_unknown = shell_for_unknown
        self.public_objects = public_objects
        self.failing_logins = failing_logins
        self.sent: list[tuple[str, str]] = []
        self.traffic = TransactionStore()
        self.auth = AuthContextStore()
        self.credentials = dict(credentials or {})
        self.guard = DefaultPolicyGuard(POLICY, require_http_permissions=require_permissions)
        self.read_gate = read_gate
        self.policy_reviewer = policy_reviewer
        self.transport = httpx.MockTransport(self.respond)
        # Called once a worker is bound, where the production worker arms its read gate.
        self.on_bound = lambda worker_run_id: None

    def respond(self, request: httpx.Request) -> httpx.Response:
        account = request.headers.get("Authorization", "Bearer -").split()[-1][-1]
        self.sent.append((account, str(request.url)))
        headers = {"Cache-Control": "no-store"} if self.no_store else {}
        path = request.url.path
        if path == "/app.js":
            return httpx.Response(
                200, headers={**headers, "Content-Type": "application/javascript"},
                text=self.script,
            )
        if path == "/api/users/me":
            return httpx.Response(200, headers=headers, json={"id": PRINCIPALS[account]})
        if path == "/api/accounts":
            return httpx.Response(
                200, headers=headers, json={"accounts": [{"id": OBJECTS[account]}]}
            )
        if path.startswith("/api/accounts/"):
            object_id = path.rsplit("/", 1)[-1]
            owner = next((who for who, value in OBJECTS.items() if value == object_id), None)
            if owner is not None:
                if owner != account and object_id not in self.public_objects and (
                    self.cross_status != 200
                ):
                    return httpx.Response(
                        self.cross_status, headers=headers, json={"error": "missing"}
                    )
                return httpx.Response(
                    200, headers=headers, json={"id": object_id, "owner": owner}
                )
            if not self.shell_for_unknown:
                return httpx.Response(404, headers=headers, json={"error": "missing"})
        # Every other path, the SPA way: the same shell.
        return httpx.Response(
            200, headers={**headers, "Content-Type": "text/html"}, text=SHELL
        )

    def registry(self) -> ToolRegistry:
        registry = ToolRegistry()
        registry.register(http_tools(
            self.traffic, ToolLimits(), auth_store=self.auth, transport=self.transport,
            **({"bola_read_gate": self.read_gate} if self.read_gate is not None else {}),
        )[0])
        registry.register(api_inventory_tool(self.traffic))
        registry.register(auth_context_handoff_tool(self.auth, self.traffic))
        registry.register(bola_case_tools(
            self.traffic, self.auth, read_gate=self.read_gate,
            operator_read_proof_reviewer=self.policy_reviewer,
        )[0])
        registry.register(ToolSpec(
            name="browser_login", description="Stub of the browser login tool",
            parameters={"type": "object", "properties": {
                name: {"type": "string"}
                for name in ("url", "page_url", "user_id", "password", "credential_id")
            }},
            handler=self._login, url_params=("url",),
        ))
        return registry

    def _login(self, args, context) -> ToolOutput:
        reference = self.credentials.get(args.get("credential_id"))
        account = reference.user_id if reference is not None else args["user_id"]
        if account in self.failing_logins:
            return ToolOutput("Browser login failed at login_submit", is_error=True)
        binding = self.traffic.get_worker_binding(context.run_id)
        run_id = binding[0] if binding is not None else "run"
        context_id = "ctx-" + account
        if not self.auth.exists(context_id):
            self.auth.register(
                context_id, origin=ORIGIN,
                headers={"Authorization": "Bearer session-token-for-" + account},
            )
            self.auth.begin_account_login(run_id, ORIGIN, account)
            self.auth.finish_account_login(run_id, ORIGIN, account, context_id)
        # The real tool attaches its transport observation; the result outgrows the
        # 240-character event preview.
        fields = [{"selector": f"#field-{index}", "verdict": "plain"} for index in range(12)]
        return ToolOutput(json.dumps({
            "authenticated": True, "auth_context_id": context_id, "field_verdicts": fields,
            "e2e_observation": {"url": ORIGIN + "/api/auth/login", "fields": fields},
        }))

    def account_ref(self, arguments):
        """The production account normalization, bound to this bank's configuration."""
        return _LoopIntentWorker._login_account_ref(
            SimpleNamespace(
                _candidate_policy=POLICY,
                _config=SimpleNamespace(login_credentials=self.credentials),
            ),
            arguments,
        )


class BankWorker:
    """IntentWorker: the scripted tool calls of an intent, through the real worker path."""

    def __init__(self, bank: Bank, scripts: dict[str, list[ToolCall]], log_dir) -> None:
        self.bank = bank
        self.scripts = scripts
        self.log_dir = log_dir
        self.artifacts: dict[str, WorkerExecutionArtifact] = {}

    def execute_intent(self, intent, *, run_id, round_index, **kwargs):
        bank = self.bank
        worker_run_id = intent.id + "-worker"
        calls = self.scripts[intent.id]
        model = ScriptedClient([
            *(ModelResponse(Message("assistant", tool_calls=(call,)), FinishReason.TOOL_CALLS)
              for call in calls),
            ModelResponse(Message("assistant", f"done {intent.id}"), FinishReason.STOP),
        ])
        registry = bank.registry()
        executor = DefaultToolExecutor(
            registry, bank.guard, ToolLimits(),
            **({"bola_read_gate": bank.read_gate} if bank.read_gate is not None else {}),
        )
        bank.traffic.bind_worker(worker_run_id, run_id, intent.id)
        bank.on_bound(worker_run_id)
        with JsonlEventLog(self.log_dir / f"{worker_run_id}.jsonl", worker_run_id) as log:
            sink = _ForwardingEventSink(
                log, worker_run_id, None, login_account_ref=bank.account_ref,
            )
            result = AgentLoop(
                model, registry, executor, sink, LoopLimits(max_steps=30, max_tool_calls=30),
            ).run(intent.task, run_id=worker_run_id)
        masked = bank.traffic.records(worker_run_id)
        bank.traffic.discard(worker_run_id)
        summary = _summarize_worker(
            intent=intent, worker_run_id=worker_run_id, round_index=round_index,
            result=result, records=sink.records, masked_transactions=masked,
            api_inventories=sink.api_inventories,
            api_inventory_failures=sink.api_inventory_failures,
            api_inventory_attempts=sink.api_inventory_attempts,
            api_inventory_omitted_count=sink.api_inventory_omitted_count,
            candidate_policy=POLICY, login_results=sink.login_results,
        )
        artifact = WorkerExecutionArtifact(
            intent.id, worker_run_id, result, "", "", summary=summary,
            masked_transactions=masked,
        )
        self.artifacts[intent.id] = artifact
        return artifact


class ScriptedPlanner:
    """Scripted planner exposing a capability snapshot, as the production Planner does.

    The default is every profile on disk. Pass `snapshot=None` for a planner without one: the
    engine then refuses a declared coverage ledger and never forces compulsory BOLA work."""

    def __init__(self, decisions, snapshot: Any = _FULL_SNAPSHOT) -> None:
        self.decisions = list(decisions)
        if snapshot is _FULL_SNAPSHOT:
            snapshot = load_snapshot()
        if snapshot is not None:
            self.snapshot = snapshot

    def decide(self, spec, state, **kwargs):
        return self.decisions.pop(0)

    def finalize(self, spec, state, **kwargs):
        return PlannerFinalization(text="synthesis")


def get(call_id: str, path: str, account: str | None = None) -> ToolCall:
    args = {"url": path if path.startswith("http") else ORIGIN + path}
    if account is not None:
        args["auth_context_id"] = "ctx-" + account
    return ToolCall(call_id, "http_request", args)


def login(call_id: str, account: str, **extra) -> ToolCall:
    return ToolCall(call_id, "browser_login", {
        "url": ORIGIN + "/api/auth/login", "page_url": ORIGIN + "/login",
        "user_id": account, "password": "pw-" + account, **extra,
    })


def signed_in(account: str, **extra) -> list[ToolCall]:
    """Log in, read the identity and publish the context, as a worker does for reuse."""
    return [
        login("login-" + account, account, **extra),
        get("me-" + account, "/api/users/me", account),
        ToolCall("publish-" + account, "auth_context_handoff", {
            "action": "publish", "origin": ORIGIN, "account_id": account,
            "auth_context_id": "ctx-" + account, "transaction_id": "me-" + account,
            "identity_field": "id",
        }),
    ]


def inventory(call_id: str = "inventory") -> ToolCall:
    return ToolCall(call_id, "api_inventory", {"origin": ORIGIN})


def verify(call_id: str, case_id: str, ids, owner: str = "a", requester: str = "b", **extra):
    return ToolCall(call_id, "bola_verify_case", {
        "operation": "read", "case_id": case_id, "transaction_ids": list(ids),
        "owner_context_id": "ctx-" + owner, "requester_context_id": "ctx-" + requester,
        "location": "path", "path_index": 2, "object_pointer": "/id", **extra,
    })


MAP = [
    *signed_in("a"), *signed_in("b"),
    get("home", "/"), get("bundle", "/app.js"), inventory(),
]


def case(case_id: str, owner: str = "a", requester: str = "b", **extra) -> list[ToolCall]:
    owner_path = "/api/accounts/" + OBJECTS[owner]
    return [
        get("owner", owner_path, owner),
        get("own", "/api/accounts/" + OBJECTS[requester], requester),
        get("cross", owner_path, requester),
        verify("verify", case_id, ("owner", "own", "cross"), owner, requester, **extra),
    ]


def lead_id(method: str = "GET", url: str = ROUTE) -> str:
    """Candidate ID the summarizer gives a JavaScript route lead."""
    import hashlib

    return "bola_" + hashlib.sha256((method + "\x00" + url).encode()).hexdigest()[:16]


def task(intent_id: str, candidate_id: str = "") -> IntentTask:
    return IntentTask(
        intent_id, f"i-{intent_id}", "task", "inst", (), 30, 30,
        bola_candidate_id=candidate_id,
    )


def decisions(*intents: IntentTask, completions: int = 3, outcome: str = "achieved"):
    """One round per intent, then terminal decisions. The engine turns a completion into
    another round while the ledger is open and still made progress, so several are queued."""
    return [
        *(PlannerDecision(0, PlannerAction.CONTINUE, "go", (intent,)) for intent in intents),
        *(PlannerDecision(0, PlannerAction.COMPLETE, "all done", proposed_outcome=outcome)
          for _ in range(completions)),
    ]


def run(
    tmp_path, bank: Bank, scripts, plan, spec: ObjectiveSpec | None = None,
    snapshot: Any = _FULL_SNAPSHOT,
):
    """Run the real engine and manager. Returns (result, stored decision, store, worker)."""
    worker = BankWorker(bank, scripts, tmp_path / "logs")
    manager = RunManager(
        ExplorationEngine(ScriptedPlanner(plan, snapshot), worker), out_dir=tmp_path / "out",
        on_run_complete=lambda r, p: (_write_engine_reports(r, p), ""),
    )
    try:
        result = manager.run(spec or declared(), run_id="run")
    finally:
        manager.shutdown()
    store = SettlementStore(tmp_path / "out" / "run" / NAME)
    return result, store.read("run"), store, worker


class _ReplayWorker:
    def __init__(self, artifacts) -> None:
        self.artifacts = artifacts

    def execute_intent(self, intent, *, run_id, round_index, **kwargs):
        return self.artifacts[intent.id]


def settle_executed_case(
    tmp_path, *, traffic, candidate, worker_run_id, intent_id, call_id, arguments, finding,
):
    """Settle, as a declared run in the real engine, a read case a fixture already executed.

    The fixture ran the real tools (gate, receipts, verifier) by hand. Its verifier call is
    passed through the real event sink and worker summarizer with the fixture's own masked
    captures, so the ledger reads what a worker would have recorded. Discovery is stated, not
    run: one inventory that examined a successful response and found the route lead.
    Returns (result, stored decision)."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    with JsonlEventLog(tmp_path / "replay.jsonl", worker_run_id) as log:
        sink = _ForwardingEventSink(log, worker_run_id, None)
        sink.emit(EventType.TOOL_CALL, step=1, call_id=call_id, name="bola_verify_case",
                  arguments=arguments)
        sink.emit(EventType.TOOL_RESULT, step=1, call_id=call_id, name="bola_verify_case",
                  status=ToolStatus.OK, duration_ms=0, truncated=False, content="{}",
                  synthetic=False)
        sink.emit(EventType.FINDING, call_id=call_id, finding=finding)
    masked = traffic.records(worker_run_id)
    intent = task(intent_id, candidate.candidate_id)
    result = RunResult(
        worker_run_id, intent.task, StopReason.COMPLETED, "done", (finding,), 4, 4, "", "",
    )
    summary = _summarize_worker(
        intent=intent, worker_run_id=worker_run_id, round_index=2, result=result,
        records=sink.records, masked_transactions=masked, candidate_policy=POLICY,
    )
    discovery = IntentExecutionSummary(
        "map", "map-worker", 1, "map", ORIGIN, StopReason.COMPLETED, "mapped", 1, 1,
        discovered_bola_candidates=(candidate,), bola_inventory_examined_ok_count=1,
        progressed=True,
    )
    artifacts = {
        "map": WorkerExecutionArtifact(
            "map", "map-worker",
            RunResult("map-worker", "task", StopReason.COMPLETED, "mapped", (), 1, 1, "", ""),
            "", "", summary=discovery,
        ),
        intent_id: WorkerExecutionArtifact(
            intent_id, worker_run_id, result, "", "", summary=summary,
            masked_transactions=masked,
        ),
    }
    manager = RunManager(
        ExplorationEngine(ScriptedPlanner(decisions(task("map"), intent)),
                          _ReplayWorker(artifacts)),
        out_dir=tmp_path / "out",
        on_run_complete=lambda r, p: (_write_engine_reports(r, p), ""),
    )
    try:
        run_result = manager.run(declared(), run_id="run")
    finally:
        manager.shutdown()
    return run_result, SettlementStore(tmp_path / "out" / "run" / NAME).read("run")
