"""SQLi coverage end to end on the real path: engine, worker loop, tools, fixture target, ledger.

Contracts (design 12.1 A1/A1', 12.1 A2b at harness level, 12.4 T-P4, 14 on worker catalogs): a
run that declares `coverage_checks.sqli` is achieved only when the code-owned `sqli_verify` ran
inside a worker loop against a real local target and its PASS/FAIL chain survives the loop
attestation (`ToolResult.dispatched_spec` identity), the unmasked store and the archive checks.
Nothing here replays a prebuilt artifact: the Harness builds the engine, a scripted model drives the
real built-in tools over HTTP to a loopback fixture, and the settlement store decides.
Offline: 127.0.0.1 only; no model, no provider.
"""

import json
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from sqli_fixture import running_fixture
from test_sqli_coverage_engine import receipt_rows

from base_harness.app import Harness
from base_harness.config import HarnessConfig, LoopLimits, PolicyConfig
from base_harness.coverage import SQLI_ARTIFACT
from base_harness.model import ScriptedClient
from base_harness.run_db import NAME
from base_harness.settlement import (
    COVERAGE_COLUMNS,
    Criteria,
    Rule,
    SettlementStore,
    canonical,
    coverage_scope_attempt,
)
from base_harness.tools.builtin.sqli import probe_urls
from base_harness.types import (
    EngineRunResult,
    FinishReason,
    Message,
    ModelResponse,
    ObjectiveSpec,
    RunConstraints,
    RunLifecycleStatus,
    ScopeSpec,
    ToolCall,
    ToolSpec,
)


def _text(value: str) -> ModelResponse:
    return ModelResponse(Message("assistant", value), FinishReason.STOP)


def _calls(*items: ToolCall) -> ModelResponse:
    return ModelResponse(Message("assistant", tool_calls=items), FinishReason.TOOL_CALLS)


def _decision(action: str, intents: list[dict] | None = None) -> ModelResponse:
    payload = {"action": action, "summary": action, "intents": intents or []}
    if action != "continue":
        payload["proposed_outcome"] = "achieved"
    return _text(json.dumps(payload))


def _intent(intent_id: str, profile_id: str, target: str) -> dict:
    return {
        "id": intent_id,
        "intent": f"Check {target}",
        "task": f"Run the SQLi procedure for {target}, parameter id",
        "instructions": "Follow the procedure",
        "profile_id": profile_id,
        "max_steps": 14,
        "max_tool_calls": 12,
        "target": target,
    }


def _scope(path: str) -> dict:
    return {
        "locations": ["query"],
        "verifiers": ["sqli_verify"],
        "targets": [{"method": "GET", "path": path, "parameters": ["id"]}],
    }


def _spec(origin: str, path: str, host: str) -> ObjectiveSpec:
    text = canonical({"sqli": _scope(path)})
    rule = Rule(
        SQLI_ARTIFACT,
        "csv",
        required=True,
        allow_empty=True,
        columns=COVERAGE_COLUMNS,
        attempts=(coverage_scope_attempt(text),),
        producer="coverage_ledger",
    )
    return ObjectiveSpec(
        "Check the declared parameter for SQL injection",
        criteria=Criteria((rule,)),
        metadata={"coverage_scope": text},
        scope=ScopeSpec(allowed_hosts=(host,), target_urls=(origin + "/",)),
        constraints=RunConstraints(max_rounds=4, max_concurrency=1),
    )


def _worker_script(url: str, *, verify: bool = True) -> ScriptedClient:
    script = [_calls(ToolCall("plan", "sqli_plan", {"url": url, "parameter": "id"}))]
    for i, request_url in enumerate(probe_urls(url, "id")):
        script.append(
            _calls(
                ToolCall(
                    f"h{i}",
                    "http_request",
                    {"url": request_url, "headers": {"Cache-Control": "no-cache"}},
                )
            )
        )
    if verify:
        script.append(
            _calls(
                ToolCall(
                    "verify",
                    "sqli_verify",
                    {"parameter": "id", "transaction_ids": [f"h{i}" for i in range(9)]},
                )
            )
        )
    script.append(_text("done"))
    return ScriptedClient(script)


def _run(tmp_path: Path, route: str, *, profile: str, verify: bool = True):
    """Run the declared objective through Harness.run_iterative against the fixture."""
    with running_fixture() as server:
        host = f"127.0.0.1:{server.server_port}"
        origin = f"http://{host}"
        url = f"{origin}{route}?id={'1' if route == '/a' else 'alpha'}"
        harness = Harness(
            HarnessConfig(
                capture_model_exchanges=False,
                log_dir=tmp_path / "logs",
                policy=PolicyConfig(allowed_hosts=(host,)),
                loop=LoopLimits(
                    max_steps=16, max_tool_calls=20, repeat_call_limit=7, stop_after_findings=1
                ),
            ),
            model=_worker_script(url, verify=verify),
        )
        planner = ScriptedClient(
            [
                _decision("continue", [_intent("w1", profile, url)]),
                _decision("complete"),
                _decision("complete"),
            ]
        )
        result = harness.run_iterative(
            _spec(origin, route, host), planner_model=planner, out_dir=tmp_path / "out"
        )
        records = list(server.records)
    return result, records


def _closed_copy(result: EngineRunResult, tmp_path: Path) -> SettlementStore:
    """AGENTS.md: read a closed run.sqlite3 only from a copy made in another directory."""
    source = Path(result.events_path)
    with closing(sqlite3.connect(source)) as db:
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    detached = tmp_path / "detached" / NAME
    detached.parent.mkdir(exist_ok=True)
    shutil.copy2(source, detached)
    return SettlementStore(detached)


def _rows(store: SettlementStore, run_id: str) -> list[list[str]]:
    return receipt_rows(store, run_id)


def _check_chain(result: EngineRunResult, route: str, verdict: str, records) -> None:
    artifact = result.worker_artifacts["w1"]
    # The nine requests really reached the target, once each, then the verifier ran.
    assert len(records) == 9
    assert {item["url_path"].split("?")[0] for item in records} == {route}
    attested = artifact.result.verified_sqli_executions
    assert attested
    assert attested[0].parameter == "id"
    assert attested[0].evidence_call_ids == tuple(f"h{i}" for i in range(9))
    summary = result.state.summaries[0]
    (record,) = summary.sqli_chain_records
    assert record.verdict == verdict
    assert record.chain_exact is True and record.bodies_complete is True
    assert record.path == route and record.parameter == "id"
    assert record.verifier_call_id == attested[0].verifier_call_id == "verify"
    assert list(record.transaction_ids) == [f"h{i}" for i in range(9)]
    assert all(status in (200, 400, 500) for status in record.response_statuses)


@pytest.mark.parametrize(
    ("route", "verdict", "state"),
    [("/a", "PASS", "pass"), ("/f", "FAIL", "fail")],
    ids=["A1-clean", "A1prime-vulnerable"],
)
def test_real_path_proves_the_declared_unit_and_settles_achieved(tmp_path, route, verdict, state):
    result, records = _run(tmp_path, route, profile="sqli_proof")
    assert result.status is RunLifecycleStatus.COMPLETED, result.error
    _check_chain(result, route, verdict, records)

    store = _closed_copy(result, tmp_path)
    run_id = Path(result.events_path).parent.name
    decision = store.read(run_id)
    assert (decision["assessment"], decision["objective_outcome"]) == ("complete", "achieved")
    assert decision["coverage"]["sqli"][state] == 1
    assert decision["coverage"]["sqli"]["unassessed"] == 0
    assert not decision.get("unfinished")
    rows = _rows(store, run_id)
    assert [row[1] for row in rows if row[1] != "out_of_scope"] == [state]
    assert decision["validations"]["coverage_sqli"] == "valid"
    assert result.state.incomplete_work == ()


def test_tp4_without_the_proving_worker_the_unit_stays_open(tmp_path):
    # Only an observing worker (general profile has no sqli tools and sends no verifier call).
    result, records = _run(tmp_path, "/a", profile="general", verify=False)
    assert result.status is RunLifecycleStatus.COMPLETED, result.error
    artifact = result.worker_artifacts["w1"]
    assert not artifact.result.verified_sqli_executions
    assert not result.state.summaries[0].sqli_chain_records

    store = _closed_copy(result, tmp_path)
    run_id = Path(result.events_path).parent.name
    decision = store.read(run_id)
    assert (decision["assessment"], decision["reason"]) == ("incomplete", "coverage_unfinished")
    rows = _rows(store, run_id)
    (unit_id,) = [row[0] for row in rows if row[1] == "unassessed"]
    assert decision["unfinished"] == ["sqli:" + unit_id]
    assert decision["coverage"]["sqli"]["pass"] == 0
    live = SettlementStore(Path(result.events_path))
    with pytest.raises(ValueError, match="unfinished mandatory work|unverified coverage"):
        live.correct(run_id, decision["id"], reason="promote", assessment="complete")


def test_a2_custom_tools_cannot_declare_sqli_coverage(tmp_path):
    harness = Harness(
        HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path),
        model=ScriptedClient([]),
        tools=[ToolSpec("noop", "No-op", {"type": "object", "properties": {}}, lambda a, c: "ok")],
    )
    with pytest.raises(ValueError, match="coverage_sqli requires the built-in verifier tools"):
        harness.run_iterative(
            _spec("http://127.0.0.1:9", "/a", "127.0.0.1:9"),
            planner_model=ScriptedClient([]),
        )
