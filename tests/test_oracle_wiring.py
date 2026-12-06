"""The oracle tool inside a run: who is served it, what its approval leaves in the audit log,
and that its verdict is finalized as a verifier's.

Contract owners: app.py (registration by HOST_VERIFIER_TOOLS, the authorize function, run
shutdown), tools/executor.py and the adapter (approval reporting, design 5.8 / O-2), and the
engine's finalization of a HostVerifierAttestation. If these break, a worker of another profile
can start the oracle, an oracle call spends an approval without an audit event, or a
verifier-confirmed FAIL is published as an unverified model claim (or the reverse).

Real here: the registry, executor, Policy Guard and loop; in the end-to-end case also the
engine, HttpForwardProxy, TrafficStore, a loopback target, the gateway and a child process.
Fake: the planner and worker models (scripted) and ptai's judgement (fixtures/oracle).
This is not a real-provider or real-ptai verification.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from oracle_support import (
    ALL_BUNDLES,
    BASE,
    CALL,
    WORKER,
    Kit,
    Sink,
    Target,
    fake_interpreter,
    install_oracle_profile,
    make_runner,
    run_in_loop,
    vulnerable,
)

from base_harness import app as app_module
from base_harness.app import Harness, _task_tooling
from base_harness.config import (
    Approval,
    HarnessConfig,
    LoopLimits,
    PentestOracleSettings,
    PolicyConfig,
    ToolLimits,
)
from base_harness.loop import AgentLoop
from base_harness.model import ScriptedClient
from base_harness.policy import DefaultPolicyGuard
from base_harness.prompts import load_prompt
from base_harness.report.exporter import render_report_json
from base_harness.run_db import NAME as RUN_DB_NAME
from base_harness.run_db import RunDB
from base_harness.run_plan import load_experiment, run_experiment
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.builtin.common.http import send_recorded
from base_harness.tools.builtin.oracle import OracleProcesses
from base_harness.tools.builtin.oracle.catalog import REFLECT_TOKEN
from base_harness.tools.transactions import TransactionStore
from base_harness.traffic import ProxyConfig, TrafficStore
from base_harness.types import (
    EventType,
    FinishReason,
    Message,
    ModelResponse,
    ObjectiveSpec,
    RunConstraints,
    RunLifecycleStatus,
    ScopeSpec,
    ToolCall,
    ToolContext,
    ToolOutput,
    ToolSpec,
    ToolStatus,
    Verdict,
)
from base_harness.verdict_tiers import VERIFIER_ATTESTED
from base_harness.worker_profiles import load_snapshot
from tests.test_experiment import mutated, write

TOOL = "pentest_oracle"
REF = "EXPERIMENT-ORACLE-GET"
SETTINGS = PentestOracleSettings(python="/usr/bin/false", ptai_version="1.6.2",
                                 bundles=ALL_BUNDLES)


def _audit(sink: Sink) -> list[tuple[Any, ...]]:
    """The approval and policy events of a worker log, without their free text."""
    return [
        (args[0], kwargs.get("name"), kwargs.get("call_id"), kwargs.get("approval_ref"))
        for args, kwargs in sink.events
        if args and args[0] in (EventType.APPROVAL_USED, EventType.POLICY_BLOCK)
    ]


def _tool_results(sink: Sink) -> list[dict[str, Any]]:
    return [kwargs for args, kwargs in sink.events if args and args[0] is EventType.TOOL_RESULT]


# --------------------------------------------------------------------------- approval (O-2)


def _executor_checked(target: Target, approvals: int) -> Sink:
    """The reference: a tool of the same name whose URL is an argument, so the executor asks
    the guard. Same guard configuration, same loop."""
    spec = ToolSpec(
        TOOL, "reference", {"type": "object", "properties": {
            "url": {"type": "string"}, "method": {"type": "string"}}},
        lambda arguments, context: "sent", mutating=True, url_params=("url",),
    )
    registry = ToolRegistry()
    registry.register(spec)
    guard = DefaultPolicyGuard(PolicyConfig(
        allowed_hosts=(f"127.0.0.1:{target.port}",),
        approvals=(Approval(REF, TOOL, "GET", f"{target.url}/*", max_calls=approvals),)
        if approvals else (),
    ))
    sink = Sink()
    client = ScriptedClient([
        ModelResponse(Message("assistant", "", tool_calls=(ToolCall(CALL, TOOL, {
            "method": "GET", "url": f"{target.url}/search"}),)), FinishReason.TOOL_CALLS),
        ModelResponse(Message("assistant", "done"), FinishReason.STOP),
    ])
    AgentLoop(
        client, registry, DefaultToolExecutor(registry, guard, ToolLimits(timeout_s=30.0)), sink,
        LoopLimits(max_steps=6, max_tool_calls=40, repeat_call_limit=50),
    ).run("task", run_id=WORKER)
    return sink


def test_handler_side_approval_leaves_the_same_audit_events_as_an_executor_check(
    tmp_path: Path,
) -> None:
    with Target(vulnerable) as target:
        # Allowed: one APPROVAL_USED naming the record, on a result that ran.
        (tmp_path / "allowed").mkdir()
        (tmp_path / "denied").mkdir()
        kit = Kit(tmp_path / "allowed", target, approvals=1)
        result, sink, _ = run_in_loop(kit, "reflection")
        assert result.findings[0].verdict is Verdict.FAIL
        assert _audit(sink) == [(EventType.APPROVAL_USED, TOOL, CALL, REF)]
        assert _audit(sink) == _audit(_executor_checked(target, approvals=1))

        # Denied: one POLICY_BLOCK, a blocked result, nothing sent and nothing attested.
        before = len(target.requests)
        denied = Kit(tmp_path / "denied", target, approvals=0)
        result, sink, _ = run_in_loop(denied, "reflection")
        assert _audit(sink) == [(EventType.POLICY_BLOCK, TOOL, CALL, None)]
        assert _audit(sink) == _audit(_executor_checked(target, approvals=0))
        (blocked,) = [kwargs for args, kwargs in sink.events
                      if args[0] is EventType.POLICY_BLOCK]
        assert blocked["reason"].startswith("ORACLE_NOT_APPROVED: APPROVAL_RECORD_MISSING: ")
        (tool_result,) = _tool_results(sink)
        assert tool_result["status"] == ToolStatus.BLOCKED
        assert result.findings == () and result.host_attestations == ()
        assert len(target.requests) == before + 1  # the denied kit's own recorded baseline
        assert not denied.artifact_root.exists()


def test_an_approval_spent_by_the_handler_is_reported_on_every_later_outcome(
    tmp_path: Path,
) -> None:
    """As for http_send: the record is named even when the call then fails (here the child
    exits with an error and the verdict is REVIEW)."""
    with Target(vulnerable) as target:
        kit = Kit(tmp_path, target, approvals=2, scenario={"exit": 2})
        result, sink, _ = run_in_loop(kit, "reflection")
        assert result.findings[0].verdict is Verdict.REVIEW
        assert _audit(sink) == [(EventType.APPROVAL_USED, TOOL, CALL, REF)]
        executed = DefaultToolExecutor(
            _registry(kit.tool), DefaultPolicyGuard(PolicyConfig()), ToolLimits(timeout_s=30.0)
        ).execute(ToolCall("o2", TOOL, {
            "baseline_call_id": BASE, "target_param": "q", "location": "query",
            "oracle_kind": "reflection"}), ToolContext(WORKER, "o2"))
        assert (executed.approval_ref, executed.approval_remaining) == (REF, 0)


def _registry(*tools: ToolSpec) -> ToolRegistry:
    registry = ToolRegistry()
    registry.register_all(tools)
    return registry


def test_worker_intent_binding_is_the_same_on_both_paths(tmp_path: Path) -> None:
    """A grant bound to one intent, asked for by a worker of that intent and by a worker of
    another: the handler's own check gives the decisions an executor check gives."""
    intents = {"worker-a": "intent-a", "worker-b": "intent-b"}

    def guard(target: Target) -> DefaultPolicyGuard:
        made = DefaultPolicyGuard(PolicyConfig(allowed_hosts=(f"127.0.0.1:{target.port}",)))
        made.set_worker_intent_resolver(intents.get)
        made.grant_approval(
            Approval(REF, TOOL, "GET", f"{target.url}/*", max_calls=2), intent_id="intent-a")
        return made

    internal = ToolSpec(
        TOOL, "", {"type": "object", "properties": {
            "url": {"type": "string"}, "method": {"type": "string"}}},
        lambda a, c: "ok", mutating=True, url_params=("url",),
    )
    with Target(vulnerable) as target:
        arguments = {"method": "GET", "url": f"{target.url}/search"}
        by_executor = guard(target)
        executor = DefaultToolExecutor(_registry(internal), by_executor, ToolLimits())
        reference = [
            (r.status is ToolStatus.OK, r.approval_ref)
            for r in (executor.execute(ToolCall(w, TOOL, dict(arguments)), ToolContext(w, w))
                      for w in intents)
        ]
        by_handler = guard(target)
        handled = [
            (d.allowed, d.approval_ref)
            for d in (by_handler.check(internal, dict(arguments), worker_run_id=w)
                      for w in intents)
        ]
        assert handled == reference == [(True, REF), (True, REF)]
        # Both paths spent the same two calls: a third is refused either way.
        third = by_handler.check(internal, dict(arguments), worker_run_id="worker-a")
        assert not third.allowed
        assert executor.execute(
            ToolCall("x", TOOL, dict(arguments)), ToolContext("worker-a", "x")
        ).status is ToolStatus.BLOCKED


# --------------------------------------------------------------------------- registration


def test_private_host_tools_are_served_to_their_bound_profile_only(
    tmp_path: Path, monkeypatch
) -> None:
    install_oracle_profile(tmp_path, monkeypatch)
    snapshot = load_snapshot()
    public = _registry(ToolSpec("http_request", "get", {"type": "object"}, lambda *_: "ok"))
    executor = DefaultToolExecutor(public, DefaultPolicyGuard(PolicyConfig()), ToolLimits())
    oracle = ToolSpec(TOOL, "oracle", {"type": "object"}, lambda *_: "ok")
    scan = ToolSpec("sqlmap_sqli_scan", "scan", {"type": "object"}, lambda *_: "ok")

    def served(profile_id: str, budget: int = 2) -> set[str]:
        catalog, _ = _task_tooling(
            snapshot, snapshot.profiles[profile_id], (), budget, public, executor, scan,
            derive_from_profile=True, private_oracle_tool=oracle,
        )
        return {name for name in (TOOL, "sqlmap_sqli_scan") if catalog.get(name) is not None}

    assert served("pentest_oracle") == {TOOL}
    assert served("sqli_proof") == {"sqlmap_sqli_scan"}
    assert served("general") == set() and served("xss_proof") == set()
    # No call left to spend: nothing is served.
    assert served("pentest_oracle", budget=0) == set()
    catalog, _ = _task_tooling(
        snapshot, snapshot.profiles["pentest_oracle"], (), 2, public, executor,
        derive_from_profile=True, private_oracle_tool=oracle,
    )
    assert catalog.get(TOOL) is oracle and catalog.get("http_request") is not None
    # The one-shot path (the task lists its tools) applies the same budget rule.
    for budget, expected in ((1, oracle), (0, None)):
        listed, _ = _task_tooling(
            snapshot, snapshot.profiles["pentest_oracle"], ("http_request",), budget, public,
            executor, private_oracle_tool=oracle,
        )
        assert listed.get(TOOL) is expected


def _config(tmp_path: Path, approvals: tuple[Approval, ...]) -> HarnessConfig:
    return HarnessConfig(
        capture_model_exchanges=False, log_dir=tmp_path,
        policy=PolicyConfig(allowed_hosts=("127.0.0.1:9",), approvals=approvals),
    )


def test_harness_refuses_an_oracle_it_could_never_run(tmp_path: Path) -> None:
    model = ScriptedClient([])
    approval = Approval(REF, TOOL, "GET", "http://127.0.0.1:9/*", max_calls=1)
    with pytest.raises(ValueError, match="approval records"):
        Harness(_config(tmp_path, ()), model=model, private_oracle=SETTINGS)
    with pytest.raises(ValueError, match="one URL pattern"):
        Harness(_config(tmp_path, (approval, Approval(
            "OTHER", TOOL, "GET", "http://127.0.0.1:9/b/*", max_calls=1))),
            model=model, private_oracle=SETTINGS)
    with pytest.raises(ValueError, match="llm_admission"):
        Harness(_config(tmp_path, ()), model=model, llm_admission="strict")
    with pytest.raises(ValueError, match="default tools"):
        Harness(_config(tmp_path, (approval,)), model=model, private_oracle=SETTINGS,
                tools=[ToolSpec("t", "t", {"type": "object"}, lambda *_: "ok")])
    Harness(_config(tmp_path, (approval,)), model=model, private_oracle=SETTINGS,
            llm_admission="review_only").close()


def test_harness_refuses_a_post_oracle_behind_the_forward_proxy(tmp_path: Path) -> None:
    """Contract: Harness.__init__. Behind the forward proxy an oracle POST would spend its
    approval and be refused by the proxy (or spend an http_send approval mirrored to it). The
    same POST approval without the proxy, and a GET approval with it, are accepted."""
    model = ScriptedClient([])
    post = Approval("EXPERIMENT-ORACLE-POST", TOOL, "POST", "http://127.0.0.1:9/*", max_calls=1)
    get = Approval(REF, TOOL, "GET", "http://127.0.0.1:9/*", max_calls=1)
    for approvals in ((post,), (get, post)):
        with pytest.raises(ValueError, match="forward proxy"):
            Harness(_config(tmp_path, approvals), model=model, private_oracle=SETTINGS,
                    use_http_proxy=True)
    Harness(_config(tmp_path, (get, post)), model=model, private_oracle=SETTINGS).close()
    Harness(_config(tmp_path, (get,)), model=model, private_oracle=SETTINGS,
            use_http_proxy=True).close()


def test_closing_the_harness_stops_oracle_children_still_running(tmp_path: Path) -> None:
    approval = Approval(REF, TOOL, "GET", "http://127.0.0.1:9/*", max_calls=1)
    harness = Harness(_config(tmp_path, (approval,)), model=ScriptedClient([]),
                      private_oracle=SETTINGS)
    child = subprocess.Popen(["/bin/sleep", "60"], start_new_session=True)  # noqa: S603
    try:
        registry = OracleProcesses()
        registry.add(child)
        harness._oracle_processes.append(registry)
        harness.close()
        assert child.wait(timeout=10) != 0
    finally:
        child.kill()


# --------------------------------------------------------------------------- experiment runner


def test_experiment_run_hands_the_oracle_to_its_profile_under_the_stated_policy(
    tmp_path: Path, monkeypatch
) -> None:
    """run_experiment -> Harness -> worker loop: the oracle profile's loop trusts exactly the
    spec its catalog serves, bound to the engine run, and the run is published under the
    admission mode of the experiment."""
    install_oracle_profile(tmp_path, monkeypatch)
    seen: list[tuple[Any, Any, Any]] = []

    class RecordingLoop(AgentLoop):
        def __init__(self, model, catalog, *args, **kwargs):
            seen.append((kwargs.get("trusted_host_verifiers"), kwargs.get("host_run_id"),
                         catalog.get(TOOL)))
            super().__init__(model, catalog, *args, **kwargs)

    monkeypatch.setattr(app_module, "AgentLoop", RecordingLoop)
    guidance: list[Any] = []
    echoed: list[str] = []
    data = mutated(
        llm_admission="review_only",
        private_tools={TOOL: {
            "python": str(fake_interpreter(tmp_path)), "ptai_version": "1.6.2",
            "approval_url": "http://127.0.0.1:9/*", "bundles": ["xss"], "max_calls": 2,
        }},
    )

    class Model:
        def complete(self, messages, tools):
            try:
                state = json.loads(messages[-1].content)
            except ValueError:
                state = None
            if isinstance(state, dict) and "round_index" in state:
                guidance.append(state.get("oracle_guidance"))
                echoed.append(json.dumps(state.get("objective")))
            if isinstance(state, dict) and state.get("mode") == "finalize":
                answer: Any = {"summary": "nothing verified", "objective_outcome": "incomplete"}
            elif isinstance(state, dict) and state.get("round_index") == 1:
                answer = {"action": "continue", "summary": "oracle", "intents": [{
                    "id": "oracle", "profile_id": "pentest_oracle", "intent": "verify",
                    "task": "inspect available tools", "instructions": "no call",
                    "max_steps": 2, "max_tool_calls": 1,
                }]}
            elif isinstance(state, dict) and "round_index" in state:
                answer = {"action": "complete", "proposed_outcome": "achieved",
                          "summary": "done", "intents": []}
            else:
                answer = "done"
            return _text(json.dumps(answer) if isinstance(answer, dict) else answer)

    outcome = run_experiment(load_experiment(write(tmp_path, data)), model=Model(),
                             auto_approve_in_scope=True, capture_model_exchanges=False)
    workers = [entry for entry in seen if entry[2] is not None]
    assert len(workers) == 1
    trusted, host_run, served = workers[0]
    assert set(trusted) == {TOOL} and trusted[TOOL] is served and served.name == TOOL
    assert host_run == outcome.run_id != ""
    # Enabled kinds come from the declared bundles only.
    assert served.parameters["properties"]["oracle_kind"]["enum"] == ["reflection"]
    # Every planner round of this run carried the oracle guidance naming those kinds, and the
    # metadata switch itself was not shown to the model.
    assert guidance and all(
        text == load_prompt("planner/oracle_guidance.md", kinds="reflection") for text in guidance)
    assert not any("oracle_kinds" in text for text in echoed)

    recorded = json.loads(Path(outcome.effective_config_path).read_text("utf-8"))
    assert recorded["llm_admission"] == "review_only"
    assert recorded["private_tools"][TOOL]["max_calls"] == 2
    archive = RunDB(Path(outcome.run_dir) / RUN_DB_NAME)
    policy = json.loads(archive.report(archive.run_id(), "json", 0))["assurance_policy"]
    assert (policy["policy_version"], policy["llm_admission"]) == ("assurance-2", "review_only")


# --------------------------------------------------------------------------- end to end


class _Model:
    """Planner: one oracle worker, then one general worker, then complete. Oracle worker: read
    the page, then call the oracle on that capture. General worker: nothing."""

    def __init__(self, base_url: str, kind: str = "reflection") -> None:
        self.base_url = base_url
        self.kind = kind
        self.tools_seen: dict[str, set[str]] = {}

    def complete(self, messages, tools) -> ModelResponse:
        first = messages[0].content
        if "iterative exploration planner" in first:
            state = json.loads(messages[-1].content)
            if state.get("mode") == "finalize":
                return _text(json.dumps({"summary": "done", "objective_outcome": "achieved"}))
            rounds = {1: ("w_oracle", "pentest_oracle"), 2: ("w_general", "general")}
            if state["round_index"] in rounds:
                intent_id, profile_id = rounds[state["round_index"]]
                return _text(json.dumps({
                    "action": "continue", "summary": intent_id, "stop_reason": "",
                    "intents": [{
                        "id": intent_id, "intent": f"task of {intent_id}",
                        "task": f"marker:{intent_id}", "instructions": "use the assigned tools",
                        "profile_id": profile_id, "max_steps": 5, "max_tool_calls": 4,
                        "target": self.base_url,
                    }],
                }))
            return _text(json.dumps({
                "action": "complete", "summary": "done", "stop_reason": "done", "intents": [],
                "proposed_outcome": "achieved",
            }))
        text = "\n".join(str(message.content) for message in messages)
        worker = "w_oracle" if "marker:w_oracle" in text else "w_general"
        self.tools_seen.setdefault(worker, set()).update(
            tool["function"]["name"] if "function" in tool else tool["name"] for tool in tools
        )
        results = [message for message in messages if message.role == "tool"]
        if worker == "w_general" or len(results) >= 2:
            return _text("done")
        if not results:
            return _calls(("h1", "http_request", {
                "url": f"{self.base_url}/search?q=books&page=2"}))
        return _calls(("o1", TOOL, {
            "baseline_call_id": "h1", "target_param": "q", "location": "query",
            "oracle_kind": self.kind}))


def _text(content: str) -> ModelResponse:
    return ModelResponse(Message("assistant", content), FinishReason.STOP)


def _calls(*items: tuple[str, str, dict[str, Any]]) -> ModelResponse:
    return ModelResponse(
        Message("assistant", tool_calls=tuple(ToolCall(*item) for item in items)),
        FinishReason.TOOL_CALLS,
    )


def test_oracle_fail_is_finalized_as_a_verifier_verdict_through_the_proxy_and_traffic_store(
    tmp_path: Path, monkeypatch
) -> None:
    install_oracle_profile(tmp_path, monkeypatch)
    python = fake_interpreter(tmp_path, make_runner(tmp_path, None))
    with Target(vulnerable) as target:
        authority = f"127.0.0.1:{target.port}"
        model = _Model(target.url)
        config = HarnessConfig(
            capture_model_exchanges=False, log_dir=tmp_path / "runs",
            policy=PolicyConfig(allowed_hosts=(authority,), approvals=(
                Approval(REF, TOOL, "GET", f"{target.url}/*", max_calls=1),)),
        )
        with Harness(
            config, model=model, use_http_proxy=True,
            proxy_config=ProxyConfig(max_concurrent_clients=4),
            private_oracle=PentestOracleSettings(
                python=str(python), ptai_version="1.6.2", bundles=ALL_BUNDLES, timeout_s=30.0),
            llm_admission="review_only",
        ) as harness:
            result = harness.run_iterative(ObjectiveSpec(
                "Verify the search input", scope=ScopeSpec(target_urls=(f"{target.url}/",)),
                constraints=RunConstraints(max_rounds=3),
            ))

        assert result.status is RunLifecycleStatus.COMPLETED
        # Registration: the oracle profile's worker was offered the tool, the other was not.
        assert TOOL in model.tools_seen["w_oracle"]
        assert TOOL not in model.tools_seen["w_general"] and model.tools_seen["w_general"]

        # Finalization: the engine accepted the host attestation of this run and published the
        # verdict in the verifier tier, under the policy the harness was given.
        assert (result.assurance_policy.llm_admission, result.assurance_policy.policy_version) == (
            "review_only", "assurance-2")
        (row,) = result.vulnerabilities
        assert (row.finding.check, row.finding.verdict) == ("unescaped_reflection", Verdict.FAIL)
        assert (row.assessment.assurance_tier, row.assessment.reason_code,
                row.assessment.producer_kind) == (
            "specialist_verifier", VERIFIER_ATTESTED, "verifier")
        # Cited: the baseline replay and the three attack captures, all made by this call.
        assert [ref.call_id for ref in row.finding.evidence] == [
            "o1", "o1.http.0001", "o1.http.0002", "o1.http.0003"]

        # What the target received: the worker's read, the baseline replay, three attack
        # requests rebuilt by the gateway.
        assert target.values("q") == ["books", "books"] + [REFLECT_TOKEN] * 3

        # Durable traffic: every one of them went through the proxy for this worker's intent.
        run_dir = Path(result.reports["traffic_db"]).parent
        expected_ids = ["h1", "o1", "o1.http.0001", "o1.http.0002", "o1.http.0003"]
        with TrafficStore(result.reports["traffic_db"]) as traffic:
            entries = traffic.search(run_id=result.run_id)
            assert [entry.transaction_id for entry in entries] == expected_ids
            assert {entry.source for entry in entries} == {"proxy"}
            assert {entry.intent_id for entry in entries} == {"w_oracle"}
            worker_run = {entry.worker_run_id for entry in entries}
        assert len(worker_run) == 1

        # Private artifacts of the call, under the run directory.
        artifacts = run_dir / "oracle" / next(iter(worker_run)) / "o1"
        manifest = json.loads((artifacts / "manifest.json").read_text("utf-8"))
        assert manifest["verdict"] == "FAIL" and (artifacts / "capsule.portable.json").is_file()

        # Audit: the worker log names the approval record the call spent.
        events = [
            json.loads(line)
            for path in (run_dir / "workers" / "w_oracle").glob("*.events.jsonl")
            for line in path.read_text("utf-8").splitlines()
        ]
        used = [event for event in events if event.get("event") == "approval_used"]
        assert [(event["data"]["name"], event["data"]["approval_ref"]) for event in used] == [
            (TOOL, REF)]
        assert not [event for event in events if event.get("event") == "policy_block"]

        # Detached copy of the closed archive: the published report bytes carry the same row.
        published = render_report_json(result).encode()  # the expectation, from the result
        copy = tmp_path / "elsewhere" / RUN_DB_NAME
        copy.parent.mkdir()
        shutil.copy2(run_dir / RUN_DB_NAME, copy)
        archive = RunDB(copy)
        stored = archive.report(archive.run_id(), "json", 0)
        assert stored == published
        (public,) = json.loads(stored)["vulnerabilities"]
        assert (public["finding"]["check"], public["finding"]["verdict"],
                public["assessment"]["assurance_tier"], public["assessment"]["reason_code"]) == (
            "unescaped_reflection", "FAIL", "specialist_verifier", VERIFIER_ATTESTED)
        # The private attestation and the artifact digest are in no public byte (O-3).
        assert b"artifact_sha256" not in stored and b"host_attestations" not in stored


# --------------------------------------------------------------------------- self_authorizing
#
# Review finding P2-6: the executor took the approval fields of any handler's ToolOutput. Only
# a spec that declares it asks the guard itself may report an approval use or a guard denial.


def _claiming(output: ToolOutput, *, self_authorizing: bool) -> tuple[Any, Sink]:
    """One loop run of a tool whose handler returns `output»; no guard decision is involved."""
    spec = ToolSpec(
        "claims", "returns approval fields", {"type": "object", "properties": {}},
        lambda arguments, context: output, self_authorizing=self_authorizing,
    )
    registry = _registry(spec)
    sink = Sink()
    client = ScriptedClient([
        ModelResponse(Message("assistant", "", tool_calls=(ToolCall("c1", "claims", {}),)),
                      FinishReason.TOOL_CALLS),
        ModelResponse(Message("assistant", "done"), FinishReason.STOP),
    ])
    AgentLoop(
        client, registry,
        DefaultToolExecutor(registry, DefaultPolicyGuard(PolicyConfig()), ToolLimits()), sink,
        LoopLimits(max_steps=4, max_tool_calls=4),
    ).run("task", run_id=WORKER)
    executed = DefaultToolExecutor(
        registry, DefaultPolicyGuard(PolicyConfig()), ToolLimits()
    ).execute(ToolCall("c2", "claims", {}), ToolContext(WORKER, "c2"))
    return executed, sink


def test_only_a_self_authorizing_spec_can_report_an_approval_use() -> None:
    claim = ToolOutput("sent", approval_ref="FORGED-REF", approval_remaining=7)
    executed, sink = _claiming(claim, self_authorizing=False)
    assert (executed.status, executed.content) == (ToolStatus.OK, "sent")
    assert (executed.approval_ref, executed.approval_remaining) == ("", None)
    assert _audit(sink) == []
    assert "approval_ref" not in _tool_results(sink)[0] or not _tool_results(sink)[0][
        "approval_ref"]
    # Paired: the declared spec's fields are kept and audited, as for the oracle tool.
    executed, sink = _claiming(claim, self_authorizing=True)
    assert (executed.approval_ref, executed.approval_remaining) == ("FORGED-REF", 7)
    assert _audit(sink) == [(EventType.APPROVAL_USED, "claims", "c1", "FORGED-REF")]


def test_only_a_self_authorizing_spec_can_report_a_guard_denial() -> None:
    claim = ToolOutput("DENIED: nothing was sent", is_error=True, policy_blocked=True)
    executed, sink = _claiming(claim, self_authorizing=False)
    # An ordinary tool error: no policy block is recorded that the guard never decided.
    assert executed.status is ToolStatus.ERROR
    assert _audit(sink) == []
    executed, sink = _claiming(claim, self_authorizing=True)
    assert executed.status is ToolStatus.BLOCKED
    assert [event[0] for event in _audit(sink)] == [EventType.POLICY_BLOCK]


def test_the_oracle_tool_is_the_declared_self_authorizing_spec(tmp_path: Path) -> None:
    with Target(vulnerable) as target:
        assert Kit(tmp_path, target).tool.self_authorizing is True
    assert ToolSpec("t", "", {}, lambda arguments, context: "").self_authorizing is False


def test_harness_builds_the_tool_for_the_methods_its_approval_records_name(
    tmp_path: Path,
) -> None:
    """Contract: app.Harness._private_oracle_tool. The methods the tool admits are those of the
    run's pentest_oracle approval records, so a run without a POST record offers no body
    location and refuses a recorded POST before anything is asked of the guard or sent."""
    def build(name: str, methods: tuple[str, ...], target: Target):
        policy = PolicyConfig(allowed_hosts=(f"127.0.0.1:{target.port}",), approvals=tuple(
            Approval(f"EXPERIMENT-ORACLE-{method}", TOOL, method, f"{target.url}/*", max_calls=1)
            for method in methods
        ))
        harness = Harness(
            HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path / name, policy=policy),
            model=ScriptedClient([]), private_oracle=SETTINGS, llm_admission="review_only",
        )
        store = TransactionStore()
        send_recorded(
            {"method": "POST", "url": f"{target.url}/search",
             "headers": {"Content-Type": "application/json"}},
            '{"q": "books", "page": 2}', ToolContext(WORKER, BASE, timeout_s=5.0),
            store=store, limits=ToolLimits(), transport=None, proxy=None, auth_store=None,
        )
        tool, _ = harness._private_oracle_tool(
            store, DefaultPolicyGuard(policy), tmp_path / name / "run", auth_store=None,
            proxy=None,
        )
        return harness, tool

    arguments = {"baseline_call_id": BASE, "target_param": "q", "location": "json_body",
                 "oracle_kind": "reflection"}
    with Target(vulnerable) as target:
        harness, tool = build("get", ("GET",), target)
        try:
            assert tool.parameters["properties"]["location"]["enum"] == ["query"]
            output = tool.handler(dict(arguments), ToolContext(WORKER, CALL, timeout_s=30.0))
            assert output.is_error and output.content.startswith("BASELINE_METHOD_UNSUPPORTED: ")
            assert (output.approval_ref, output.policy_blocked) == ("", False)
            assert len(target.requests) == 1 and not (tmp_path / "get" / "run").exists()
        finally:
            harness.close()
        # Paired: with a POST record of the same URL pattern the same call is admitted and
        # asks the guard for a POST (the interpreter of SETTINGS cannot run, so it ends REVIEW).
        harness, tool = build("both", ("GET", "POST"), target)
        try:
            assert tool.parameters["properties"]["location"]["enum"] == [
                "query", "json_body", "form_body"]
            output = tool.handler(dict(arguments), ToolContext(WORKER, CALL, timeout_s=30.0))
            assert not output.is_error and output.findings[0].verdict is Verdict.REVIEW
            assert (output.approval_ref, output.approval_remaining) == (
                "EXPERIMENT-ORACLE-POST", 0)
            assert [r["method"] for r in target.requests[1:]] == ["POST", "POST"]
            assert target.requests[2]["fields"] == {"q": "books", "page": 2}
        finally:
            harness.close()
