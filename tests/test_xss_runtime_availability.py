"""XSS capabilities that a run did not opt in to are never advertised or dispatched.

Contracts: xss_workflow owns whether a declared xss_chain can run with the run's registered
tools (every goal kind, not only xss_execution); default_tools owns which tools exist (managed
fire tools only with a configured collector); run_plan owns the CLI browser opt-in, which is
off by default and, when given, writes the same run metadata the UI jobs server writes so the
composition-root gates in app.py apply unchanged.
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_planner_defects import _complete, _continue, _FakeWorker, _task

import base_harness.run_plan as exp
from base_harness.app import _run_xss_browser_configuration
from base_harness.config import PolicyConfig, ToolLimits
from base_harness.engine import ExplorationEngine
from base_harness.errors import XssWorkflowPlanError
from base_harness.planner import Planner, PlannerError
from base_harness.tools import ToolRegistry
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationResult,
    playwright_browser_observer,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    EngineEventType,
    EngineStopReason,
    ExplorationState,
    IntentTask,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    RunConstraints,
    RunLifecycleStatus,
    ScopeSpec,
    ToolSpec,
)
from base_harness.xss_fire import XssFireStore
from base_harness.xss_workflow import (
    CHAIN_TOOLS,
    DELAYED_FIRE_TOOLS,
    without_unavailable_xss_chains,
    xss_chain_availability_issue,
    xss_workflow_issue,
)

TARGET = "https://example.test/search"
CHECKLIST_SPEC = ObjectiveSpec("Checklist audit", scope=ScopeSpec(target_urls=(TARGET,)))
SUPPORT = {"xss_probe_feedback", "http_extract", "report_finding", "http_request"}
BROWSER_TOOLS = {
    "xss_browser_probe", "xss_browser_probe_post", "xss_browser_observe_stored_generic",
    "xss_browser_observe", "xss_spa_inspect", "xss_api_spa_plan", "xss_api_spa_verify",
}


def _intent(chain: str, tools: tuple[str, ...] = ()) -> IntentTask:
    return IntentTask(
        id="proof", intent="Prove XSS", task="Prove", instructions="Run the chain", tools=tools,
        target=TARGET, profile_id="xss_proof", max_steps=8, max_tool_calls=7, xss_chain=chain,
    )


def _decision(intent: IntentTask) -> PlannerDecision:
    return PlannerDecision(
        round_index=1, action=PlannerAction.CONTINUE, summary="s", intents=(intent,),
    )


def _stamped(chain: str, catalog: set[str]) -> tuple[str, ...]:
    """What planner stamping produces: (chain tools | support tools) & run catalog."""
    return tuple(sorted((CHAIN_TOOLS[chain] | SUPPORT) & catalog))


# --- B1: chain availability, with the XSS review stop only for xss_execution -------------


@pytest.mark.parametrize("chain", [c for c, tools in CHAIN_TOOLS.items() if tools])
def test_chain_missing_a_browser_tool_is_unavailable(chain):
    full = set().union(*CHAIN_TOOLS.values()) | SUPPORT
    without_browser = full - BROWSER_TOOLS
    missing = CHAIN_TOOLS[chain] & BROWSER_TOOLS
    issue = xss_chain_availability_issue(
        _decision(_intent(chain, _stamped(chain, without_browser)))
    )
    assert missing, "every verification chain needs a browser tool today"
    assert issue is not None
    assert issue[:2] == ("proof", "xss_chain_unavailable")
    assert all(name in issue[2] for name in missing)
    assert "browser observation is not enabled" in issue[2]
    # Paired allow: the full stamped set is available.
    assert xss_chain_availability_issue(
        _decision(_intent(chain, _stamped(chain, full)))
    ) is None


def test_dom_get_with_dropped_browser_probe_is_unavailable_like_the_diagnosed_run():
    # r11 of the diagnosed run: dom_get stamped with xss_probe_plan + xss_verify_dom only.
    stamped = ("http_extract", "http_request", "report_finding", "xss_probe_feedback",
               "xss_probe_plan", "xss_verify_dom")
    issue = xss_chain_availability_issue(_decision(_intent("dom_get", stamped)))
    assert issue is not None and issue[1] == "xss_chain_unavailable"
    assert "xss_browser_probe" in issue[2]


def test_workflow_issue_reports_unavailable_chain_only_for_xss_execution():
    stamped = ("http_request", "xss_probe_plan", "xss_verify_dom")
    decision = _decision(_intent("dom_get", stamped))
    xss_spec = ObjectiveSpec(
        "XSS", scope=ScopeSpec(target_urls=(TARGET,)), metadata={"goal_kind": "xss_execution"},
    )
    issue = xss_workflow_issue(xss_spec, decision)
    assert issue is not None and issue[1] == "xss_chain_unavailable"
    # A checklist run never gets a whole-run XSS issue; the engine drops the intent instead.
    assert xss_workflow_issue(CHECKLIST_SPEC, decision) is None


def test_discovery_intent_without_chain_is_unaffected_by_missing_browser_tools():
    intent = _intent("", ("http_request", "xss_discover_inputs"))
    assert xss_chain_availability_issue(_decision(intent), available_tools={"http_request"}) \
        is None


def test_delayed_fire_is_accepted_only_against_a_known_catalog_with_fire_tools():
    decision = _decision(_intent("delayed_fire"))
    base = set().union(*CHAIN_TOOLS.values()) | SUPPORT
    issue = xss_chain_availability_issue(decision, available_tools=base)
    assert issue is not None and issue[1] == "xss_chain_unavailable"
    assert "fire collector is not configured" in issue[2]
    assert xss_chain_availability_issue(decision, available_tools=base | DELAYED_FIRE_TOOLS) \
        is None
    # Unknown availability is never accepted for delayed_fire (it stamps no tools).
    unknown = xss_chain_availability_issue(decision)
    assert unknown is not None and "availability is unknown" in unknown[2]


def test_drop_keeps_other_intents_and_renumbers_their_permissions():
    proof = _intent("dom_get", ("http_request", "xss_probe_plan", "xss_verify_dom"))
    other = IntentTask(
        id="other", intent="Map routes", task="t", instructions="i", tools=(),
        target=TARGET, profile_id="general", max_steps=4, max_tool_calls=3,
    )
    get = {"tool": "http_request", "method": "GET", "url": TARGET, "max_calls": 2}
    shared = {**get, "url": TARGET + "/shared"}
    decision = PlannerDecision(
        round_index=1, action=PlannerAction.CONTINUE, summary="s", intents=(proof, other),
        permission_requests=(get, shared, {**get, "url": TARGET + "/other"}),
        permission_intents={0: ("proof",), 1: ("proof", "other"), 2: ("other",)},
    )
    kept, dropped = without_unavailable_xss_chains(decision)
    assert [intent.id for intent in kept.intents] == ["other"]
    assert [intent_id for intent_id, _ in dropped] == ["proof"]
    assert kept.permission_requests == (shared, {**get, "url": TARGET + "/other"})
    assert dict(kept.permission_intents) == {0: ("other",), 1: ("other",)}
    # Paired allow: nothing unavailable leaves the decision untouched.
    assert without_unavailable_xss_chains(replace(decision, intents=(other,)))[0] \
        == replace(decision, intents=(other,))


def _planner(names: set[str]) -> Planner:
    registry = ToolRegistry()
    for name in sorted(names):
        registry.register(ToolSpec(name, name, {"type": "object"}, lambda *_: "ok"))
    return Planner(None, registry)


def _payload(chain: str | None) -> str:
    item = {
        "id": "proof", "profile_id": "xss_proof", "intent": "i", "task": "t",
        "instructions": "i", "max_steps": 8, "max_tool_calls": 7, "target": TARGET,
    }
    if chain is not None:
        item["xss_chain"] = chain
    return json.dumps({"action": "continue", "summary": "s", "intents": [item]})


@pytest.mark.parametrize("chain", ["dom_get", "reflected_get", "delayed_fire"])
def test_planner_rejects_unavailable_chain_only_for_xss_execution(chain):
    full = set().union(*CHAIN_TOOLS.values()) | SUPPORT | DELAYED_FIRE_TOOLS
    limited = full - BROWSER_TOOLS - DELAYED_FIRE_TOOLS
    xss_spec = ObjectiveSpec(
        "XSS", scope=ScopeSpec(target_urls=(TARGET,)), metadata={"goal_kind": "xss_execution"},
    )
    with pytest.raises(XssWorkflowPlanError, match="xss_chain_unavailable"):
        _planner(limited).parse_decision(xss_spec, _payload(chain), ExplorationState(run_id="r"))
    # A checklist run's planner returns the decision; the engine drops the intent.
    (intent,) = _planner(limited).parse_decision(
        ObjectiveSpec("Goal"), _payload(chain), ExplorationState(run_id="r"),
    ).intents
    assert intent.xss_chain == chain


# Engine-level: a checklist run keeps running past an unavailable chain.


class _CatalogPlanner:
    def __init__(self, decisions, names):
        self._decisions = list(decisions)
        self.catalog = SimpleNamespace(names=lambda: tuple(sorted(names)))
        self.calls = 0

    def decide(self, spec, state, **kwargs):
        self.calls += 1
        return replace(self._decisions.pop(0), planner_steps=1)

    def finalize(self, spec, state, **kwargs):
        from base_harness.types import PlannerFinalization

        return PlannerFinalization(text="synthesis")


ENGINE_LIMITS = RunConstraints(
    max_rounds=4, max_total_steps=40, max_total_intents=8, max_total_tool_calls=60,
    max_run_seconds=None,
)
LIMITED = (set().union(*CHAIN_TOOLS.values()) | SUPPORT) - BROWSER_TOOLS


def _unavailable_proof(chain: str = "dom_get") -> IntentTask:
    return replace(
        _intent(chain, _stamped(chain, LIMITED) if CHAIN_TOOLS[chain] else ()),
        max_steps=3, max_tool_calls=1,
    )


def _engine_run(decisions, *, metadata=None, names=LIMITED, constraints=ENGINE_LIMITS):
    worker = _FakeWorker()
    planner = _CatalogPlanner(decisions, names)
    events = []
    result = ExplorationEngine(planner, worker).run(
        ObjectiveSpec("Goal", constraints=constraints, metadata=metadata or {}),
        on_event=events.append,
    )
    return result, worker, events


@pytest.mark.parametrize("chain", ["dom_get", "delayed_fire"])
def test_checklist_run_drops_unavailable_chain_and_runs_independent_work(chain):
    result, worker, events = _engine_run(
        [_continue(1, _unavailable_proof(chain), _task("other")), _complete()]
    )
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED
    assert result.status is RunLifecycleStatus.COMPLETED
    assert [intent.id for intent in worker.executed] == ["other"]
    assert [(item.intent_id, item.reason) for item in result.incomplete_work] == [
        ("proof", "xss_chain_unavailable")
    ]
    skipped = [e for e in events if e.event == EngineEventType.INTENT_SKIPPED.value]
    assert [e.data.get("reason") for e in skipped] == ["xss_chain_unavailable"]


def test_checklist_run_continues_after_a_decision_with_only_unavailable_work():
    result, worker, _ = _engine_run(
        [_continue(1, _unavailable_proof()), _continue(2, _task("other")), _complete()]
    )
    assert result.stop_reason is not EngineStopReason.XSS_REVIEW
    assert [intent.id for intent in worker.executed] == ["other"]


def test_repeated_unavailable_only_decisions_end_as_incomplete_completion_not_xss_review():
    result, worker, _ = _engine_run(
        [_continue(1, _unavailable_proof()), _continue(2, _unavailable_proof()), _complete()]
    )
    assert (result.status, result.stop_reason) == (
        RunLifecycleStatus.COMPLETED, EngineStopReason.PLANNER_COMPLETED,
    )
    assert worker.executed == []


def test_productive_round_resets_the_unavailable_only_count():
    """Two non-consecutive unavailable-only decisions never end a checklist run early."""
    result, worker, _ = _engine_run(
        [
            _continue(1, _unavailable_proof()),
            _continue(2, _task("a")),
            _continue(3, _unavailable_proof()),
            _continue(4, _task("b")),
            _complete(),
        ],
        constraints=replace(ENGINE_LIMITS, max_rounds=6),
    )
    assert [intent.id for intent in worker.executed] == ["a", "b"]
    assert (result.status, result.stop_reason) == (
        RunLifecycleStatus.COMPLETED, EngineStopReason.PLANNER_COMPLETED,
    )


def test_xss_execution_run_keeps_the_xss_review_stop():
    result, worker, _ = _engine_run(
        [_continue(1, _unavailable_proof()), _continue(2, _unavailable_proof()), _complete()],
        metadata={"goal_kind": "xss_execution"},
    )
    assert result.stop_reason is EngineStopReason.XSS_REVIEW
    assert worker.executed == []


def test_engine_accepts_delayed_fire_when_the_catalog_holds_the_fire_tools():
    result, worker, _ = _engine_run(
        [_continue(1, _unavailable_proof("delayed_fire")), _complete()],
        names=LIMITED | DELAYED_FIRE_TOOLS,
    )
    assert [intent.id for intent in worker.executed] == ["proof"]
    assert not any(item.reason == "xss_chain_unavailable" for item in result.incomplete_work)


# --- B2: managed fire tools only with a configured collector ------------------------------


def _names(**kwargs) -> set[str]:
    return {tool.name for tool in default_tools(TransactionStore(), ToolLimits(), **kwargs)}


def test_fire_tools_are_hidden_without_a_configured_collector(tmp_path):
    store = XssFireStore(tmp_path / "fires.sqlite3")
    assert not _names() & DELAYED_FIRE_TOOLS
    assert not _names(xss_fire_store=store) & DELAYED_FIRE_TOOLS
    assert not _names(xss_fire_public_base_url="https://collector.example.test") \
        & DELAYED_FIRE_TOOLS
    assert _names(
        xss_fire_store=store, xss_fire_public_base_url="https://collector.example.test"
    ) >= DELAYED_FIRE_TOOLS


# --- B3: CLI browser observer opt-in ------------------------------------------------------

BROWSER = {
    "enabled": True,
    "repeat_safe_get_confirmed": True,
    "target_urls": ["http://127.0.0.1:9/"],
    "static_paths": ["/assets/app.js"],
    "repeat_safe_query_paths": [{"path": "/api/notices/search", "parameter_names": ["keyword"]}],
}
BASE = {
    "schema_version": "experiment-1",
    "name": "t1",
    "objective": "Audit {base_url}/",
    "target": {"base_url": "http://127.0.0.1:9/", "allowed_hosts": ["127.0.0.1:9"]},
    "budgets": {"max_rounds": 3, "max_intents_per_round": 1, "max_concurrency": 1},
    "provider_file": "prov/p.json",
    "output": {"dir": "out"},
}


def _cfg(tmp_path, **changes):
    path = tmp_path / "exp.json"
    path.write_text(json.dumps({**BASE, **changes}), encoding="utf-8")
    return exp.load_experiment(path)


def test_cli_observer_is_off_by_default_and_needs_both_opt_ins(tmp_path):
    with_block = _cfg(tmp_path, scan_profiles=["xss_proof"], xss_browser=BROWSER)
    without_block = _cfg(tmp_path)
    assert exp.cli_xss_browser_observer(without_block, False) is None
    with pytest.raises(exp.ExperimentError, match="--enable-xss-browser"):
        exp.cli_xss_browser_observer(with_block, False)
    with pytest.raises(exp.ExperimentError, match="requires an xss_browser block"):
        exp.cli_xss_browser_observer(without_block, True)
    assert exp.cli_xss_browser_observer(with_block, True) is playwright_browser_observer


def test_cli_observer_fails_fast_without_playwright(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path, scan_profiles=["xss_proof"], xss_browser=BROWSER)
    real = exp.importlib.util.find_spec
    monkeypatch.setattr(
        exp.importlib.util, "find_spec",
        lambda name, *a: None if name == "playwright" else real(name, *a),
    )
    with pytest.raises(exp.ExperimentError, match="Playwright"):
        exp.cli_xss_browser_observer(cfg, True)


def test_cli_parser_flag_defaults_off(tmp_path):
    parser = exp.build_parser()
    assert parser.parse_args(["run", "exp.json"]).enable_xss_browser is False
    assert parser.parse_args(["run", "exp.json", "--enable-xss-browser"]).enable_xss_browser


def test_cli_metadata_passes_the_existing_browser_gates_unchanged(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path, scan_profiles=["xss_proof"], xss_browser={
        **BROWSER, "local_signer_status": True,
    })
    metadata = exp.xss_browser_metadata(cfg)
    assert metadata["xss_browser"] == "enabled"
    assert metadata["xss_repeat_safe_get"] == "confirmed"
    assert json.loads(metadata["xss_repeat_safe_query_paths"]) == BROWSER[
        "repeat_safe_query_paths"]
    spec = ObjectiveSpec(
        "x", scope=ScopeSpec(allowed_hosts=("127.0.0.1:9",),
                             target_urls=cfg.xss_browser.target_urls),
        metadata=metadata,
    )
    policy = PolicyConfig(allowed_hosts=("127.0.0.1:9",))

    def observer(_request):
        return BrowserObservationResult(False, "unknown", False, False, False, False,
                                        None, None, None)

    # The local signer request keeps its separate server opt-in on the CLI path too.
    monkeypatch.setenv("HARNESS_UI_XSS_LOCAL_SIGNER_STATUS_ENABLED", "0")
    with pytest.raises(PlannerError, match="server opt-in"):
        _run_xss_browser_configuration(spec, policy, observer)
    plain = dict(metadata)
    plain.pop("xss_local_signer_status")
    configured = _run_xss_browser_configuration(
        ObjectiveSpec("x", scope=spec.scope, metadata=plain), policy, observer
    )
    assert configured is not None
    assert configured[0].allowed_hosts == ("127.0.0.1:9",)
    # Without a bound observer the same metadata is refused, never silently widened.
    with pytest.raises(PlannerError, match="observer"):
        _run_xss_browser_configuration(
            ObjectiveSpec("x", scope=spec.scope, metadata=plain), policy, None
        )


class _Stop(Exception):
    pass


def _capture_run(tmp_path, monkeypatch, cfg, **kwargs):
    captured: dict = {}

    class FakeHarness:
        def __init__(self, config, **options):
            captured["options"] = options

        def create_manager(self, **_kwargs):
            return SimpleNamespace(shutdown=lambda: None)

        def close(self):
            pass

    def lifecycle(_manager, spec, *_args, **_kwargs):
        captured["spec"] = spec
        raise _Stop

    monkeypatch.setattr(exp, "Harness", FakeHarness)
    monkeypatch.setattr(exp, "_run_lifecycle", lifecycle)
    with pytest.raises(_Stop):
        exp.run_experiment(cfg, model=object(), out_dir=tmp_path / "runs", **kwargs)
    return captured


def test_cli_run_binds_observer_scope_and_metadata_only_with_the_flag(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path, scan_profiles=["xss_proof"], xss_browser=BROWSER)
    opted = _capture_run(tmp_path, monkeypatch, cfg, xss_browser_enabled=True)
    assert opted["options"]["xss_browser_observer"] is playwright_browser_observer
    assert opted["spec"].scope.target_urls == ("http://127.0.0.1:9/",)
    assert {
        key: value for key, value in opted["spec"].metadata.items() if key.startswith("xss_")
    } == exp.xss_browser_metadata(cfg)

    plain = _capture_run(tmp_path, monkeypatch, _cfg(tmp_path))
    assert plain["options"]["xss_browser_observer"] is None
    assert not any(key.startswith("xss_") for key in plain["spec"].metadata)


def test_ui_jobs_and_cli_share_one_metadata_builder():
    import base_harness.ui_jobs as ui_jobs

    assert ui_jobs.xss_browser_metadata is exp.xss_browser_metadata
    source = Path(ui_jobs.__file__).read_text(encoding="utf-8")
    # No second inline copy of the metadata keys can drift from the shared helper.
    assert '"xss_repeat_safe_query_paths"' not in source
    assert '"xss_static_paths"' not in source
