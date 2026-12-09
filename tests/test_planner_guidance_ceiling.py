"""Planner guidance capability ceiling and objective-prose retirement.

Contract (reports/planner-guidance-keyword-injection-design.md §4.1, review revisions):
a guidance family reaches the planner only when the run can dispatch the family's specialist
profile AND a structured signal (declaration, scan selection, structural configuration) or
earlier work of the run requests it. Objective prose is never parsed. Compulsory BOLA work in
the engine needs a known profile set that can dispatch bola_idor. A declared coverage ledger
whose closing profile is absent is refused before planning.

Owners: `types.run_planner_guidance` / `planner_guidance_dispatchable` /
`require_dispatchable_coverage`, `planner/iterative.build_decision_messages`,
`engine/runtime._selected_bola_assessment_active`, `app.Harness.run_iterative`.
Offline only: scripted models, fake planners and workers.
"""

from __future__ import annotations

import json
from dataclasses import replace

import lineage_fakes as fx
import pytest
from test_bola_coverage_ledger import DECLARED as BOLA_COVERAGE_SPEC
from test_intent_lineage_w2a import LINEAGE_PROMPTS, LSPEC, ORACLE_OVERRIDE, _pair
from test_planner_conditional_guidance import (
    _XSS_CANDIDATE,
    DOMAIN_KEYS,
    NEUTRAL,
    _decision,
    _registry,
    _state,
    _summary,
)
from test_planner_defects import (
    BOLA_DECLARED,
    BOLA_SNAPSHOT,
    _complete,
    _continue,
    _FakePlanner,
    _FakeWorker,
    _run,
    _task,
)
from test_sqli_coverage_archives import _spec as _sqli_coverage_spec

from base_harness.config import HarnessConfig, LoopLimits
from base_harness.engine import ExplorationEngine
from base_harness.engine.runtime import _selected_bola_assessment_active
from base_harness.errors import PlannerError
from base_harness.model import ScriptedClient
from base_harness.planner.iterative import (
    build_decision_messages,
    build_finalize_messages,
    compute_budgets,
)
from base_harness.prompts import load_prompt
from base_harness.types import (
    PLANNER_GUIDANCE_PROFILE,
    BolaApiCandidate,
    BolaJsCapture,
    EngineStopReason,
    IntentExecutionSummary,
    ObjectiveSpec,
    RunConstraints,
    StopReason,
    ToolActivitySummary,
    ToolStatus,
    Verdict,
    XssCandidateAssessment,
    planner_guidance_dispatchable,
    require_dispatchable_coverage,
    run_planner_guidance,
)
from base_harness.worker_profiles import load_snapshot, restrict_snapshot

FULL = load_snapshot()
GENERAL_ONLY = restrict_snapshot(FULL, ("general",))
MIXED = restrict_snapshot(
    FULL, ("general", "bola_idor", "xss_proof", "sqli_proof", "file_download_proof"),
)
FAMILIES = tuple(PLANNER_GUIDANCE_PROFILE)
GATES = {
    "bola": "planner/domain_bola.md",
    "xss": "planner/domain_xss.md",
    "sqli": "planner/domain_sqli.md",
    "file_download": "planner/domain_file_download.md",
}
GUIDANCE_KEY = {family: f"{family}_guidance" for family in FAMILIES}

# Objectives that the retired regexes matched, including negation and profile ids in prose.
PROSE_OBJECTIVES = (
    "전체 점검을 수행하되 SQLi 제외, without SQL injection",
    "BOLA 제외하고 공개 페이지만 확인한다",
    "XSS는 범위 밖이다. non-SQLi checks only",
    "Run the checks with the general worker; do not use bola_idor, xss_proof or "
    "file_download_proof (profiles listed for reference only).",
    "Check BOLA, IDOR, XSS, SQL injection, attachment download and path traversal",
    "검색 기능의 SQL 인젝션 점검, 첨부 파일 다운로드, 교차 사이트 스크립팅",
)

# One state per family that earlier work of a run produces (no declaration).
STATE_SIGNALS = {
    "bola": _state(decisions=(_decision(profile_id="bola_idor"),)),
    "xss": _state(input_candidates=(_XSS_CANDIDATE,)),
    "sqli": _state(decisions=(_decision(profile_id="sqli_proof"),)),
    "file_download": _state(summaries=(_summary("file_download_verify"),)),
}


def _messages(spec, state, snapshot, round_index=2):
    return build_decision_messages(
        spec, state, _registry(), LoopLimits(), round_index,
        compute_budgets(spec, state, None, None, None), snapshot=snapshot,
    )


def _payload(spec, state, snapshot):
    return json.loads(_messages(spec, state, snapshot)[1].content)


def _base_system(snapshot):
    """messages[0] of a neutral round with the same snapshot (the schema embeds the profiles)."""
    return _messages(ObjectiveSpec(NEUTRAL), _state(), snapshot)[0].content


def _declared(family: str) -> ObjectiveSpec:
    return ObjectiveSpec(NEUTRAL, metadata={"planner_guidance": family})


# --- (a) run-fixed system prefix, messages[0] ---------------------------------------------------


@pytest.mark.parametrize("family", FAMILIES)
def test_declared_family_gate_needs_a_dispatchable_profile(family):
    gate = load_prompt(GATES[family])
    with_profile = restrict_snapshot(FULL, ("general", PLANNER_GUIDANCE_PROFILE[family]))
    assert gate in _messages(_declared(family), _state(), with_profile)[0].content
    general_system = _messages(_declared(family), _state(), GENERAL_ONLY)[0].content
    assert general_system == _base_system(GENERAL_ONLY)
    assert gate not in general_system


@pytest.mark.parametrize("family", FAMILIES)
def test_state_signal_never_changes_the_system_prefix(family):
    """A state-only activation is per round: messages[0] equals the neutral round's prefix
    built with the same snapshot, on both a mixed-profile and a general-only run."""
    for snapshot in (MIXED, GENERAL_ONLY):
        system = _messages(ObjectiveSpec(NEUTRAL), STATE_SIGNALS[family], snapshot)[0].content
        assert system == _base_system(snapshot), family
        assert load_prompt(GATES[family]) not in system


# --- (b) per-round user payload, messages[1] ----------------------------------------------------


@pytest.mark.parametrize("family", FAMILIES)
def test_declared_family_pack_needs_a_dispatchable_profile(family):
    with_profile = restrict_snapshot(FULL, ("general", PLANNER_GUIDANCE_PROFILE[family]))
    key = GUIDANCE_KEY[family]
    assert _payload(_declared(family), _state(), with_profile)[key] == load_prompt(
        f"planner/{key}.md"
    )
    assert not set(DOMAIN_KEYS) & set(_payload(_declared(family), _state(), GENERAL_ONLY))


# --- (c) state-only activation: mixed-profile vs general-only -----------------------------------


@pytest.mark.parametrize("family", FAMILIES)
def test_state_only_activation_follows_the_snapshot(family):
    state = STATE_SIGNALS[family]
    mixed = _payload(ObjectiveSpec(NEUTRAL), state, MIXED)
    assert GUIDANCE_KEY[family] in mixed
    general = _payload(ObjectiveSpec(NEUTRAL), state, GENERAL_ONLY)
    assert not set(DOMAIN_KEYS) & set(general), family


def test_general_only_discovery_state_never_loads_specialist_guidance():
    """R3: general.json carries api_inventory, xss_surface_map and file_download_discover_urls;
    their output must not load a pack the run cannot act on (run probe-sol-discovery-efe05031).
    The discovery counts stay visible."""
    inventory = replace(
        _summary("api_inventory"), bola_inventory_partial_count=1,
        observed_js_captures=(BolaJsCapture("t1", "https://t.test/app.js"),),
    )
    state = _state(
        summaries=(inventory, replace(_summary("xss_surface_map"), intent_id="i2"),
                   replace(_summary("file_download_discover_urls"), intent_id="i3")),
        input_candidates=(_XSS_CANDIDATE,),
    )
    general = _payload(ObjectiveSpec(NEUTRAL), state, GENERAL_ONLY)
    assert not set(DOMAIN_KEYS) & set(general)
    assert general["bola_inventory_gaps"] == []
    assert general["prior_summaries"][0]["bola_inventory_partial_count"] == 1
    assert [item["candidate_id"] for item in general["input_candidates"]] == ["xss-1"]
    full = _payload(ObjectiveSpec(NEUTRAL), state, FULL)
    assert {"bola_guidance", "xss_guidance", "file_download_guidance"} <= set(full)


def test_xss_assessment_without_a_displayed_candidate():
    """An assessment whose candidate is not in input_candidates is still XSS work of the run:
    it engages the pack when xss_proof is dispatchable and never otherwise. The assessment
    projection lists only displayed candidates."""
    state = _state(candidate_assessments=(
        XssCandidateAssessment("xss-hidden", "i1", "w1", Verdict.REVIEW, "XSS_REVIEW"),
    ))
    full = _payload(ObjectiveSpec(NEUTRAL), state, FULL)
    assert full["xss_guidance"] == load_prompt("planner/xss_guidance.md")
    assert full["candidate_assessments"] == []
    general = _payload(ObjectiveSpec(NEUTRAL), state, GENERAL_ONLY)
    assert "xss_guidance" not in general
    assert general["candidate_assessments"] == []


@pytest.mark.parametrize(("snapshot", "expected"), [
    (FULL, {"sqli_guidance", "sqli_input_queue"}),
    (GENERAL_ONLY, set()),
    (restrict_snapshot(FULL, ("general", "sqli_exposure")), set()),
], ids=["full", "general_only", "exposure_without_proof"])
def test_lineage_sqli_input_queue_inherits_the_capability_ceiling(snapshot, expected):
    """Iteration 16 P1: the lineage-only sqli_input_queue rides inside the sqli guidance branch,
    so a run that cannot dispatch sqli_proof never gets it, even with earlier SQLi work."""
    state = fx.state_round6()
    x, h = _pair()
    payload = json.loads(build_decision_messages(
        LSPEC, state, fx.fixture_registry(), LoopLimits(), 6,
        compute_budgets(LSPEC, state, None, None, None), snapshot=snapshot,
        intent_context=x, lineage_handoff=h, payload_builder=fx.FakePayloadBuilder(),
        prompt_names=LINEAGE_PROMPTS, card_overrides=ORACLE_OVERRIDE,
    )[1].content)
    assert {"sqli_guidance", "sqli_input_queue"} & set(payload) == expected
    # Legacy mode never carries the queue (I1), whatever the snapshot.
    assert "sqli_input_queue" not in _payload(fx.SPEC, state, snapshot)


def test_sqli_exposure_without_sqli_proof_does_not_make_sqli_dispatchable():
    snapshot = restrict_snapshot(FULL, ("general", "sqli_exposure"))
    state = _state(decisions=(_decision(profile_id="sqli_exposure"),))
    assert "sqli_guidance" not in _payload(_declared("sqli"), state, snapshot)
    system = _messages(_declared("sqli"), state, snapshot)[0].content
    assert load_prompt(GATES["sqli"]) not in system


# --- (e) objective prose never activates guidance -----------------------------------------------


@pytest.mark.parametrize("objective", PROSE_OBJECTIVES)
@pytest.mark.parametrize("snapshot", [FULL, GENERAL_ONLY], ids=["full", "general_only"])
def test_objective_prose_never_loads_guidance(objective, snapshot):
    messages = _messages(ObjectiveSpec(objective), _state(), snapshot)
    assert not set(DOMAIN_KEYS) & set(json.loads(messages[1].content))
    assert messages[0].content == _base_system(snapshot)


@pytest.mark.parametrize("objective", PROSE_OBJECTIVES)
def test_prose_neither_adds_nor_vetoes_state_activation(objective):
    """Hold the state constant and change only the prose: the guidance keys do not move."""
    state = _state(
        input_candidates=(_XSS_CANDIDATE,),
        decisions=(_decision(profile_id="sqli_proof"),),
    )
    neutral = _payload(ObjectiveSpec(NEUTRAL), state, MIXED)
    worded = _payload(ObjectiveSpec(objective), state, MIXED)
    assert set(DOMAIN_KEYS) & set(worded) == set(DOMAIN_KEYS) & set(neutral) == {
        "xss_guidance", "sqli_guidance",
    }


def test_run_planner_guidance_truth_table():
    spec = ObjectiveSpec("Check BOLA and SQLi", metadata={"planner_guidance": "bola,sqli"})
    assert run_planner_guidance(spec, FULL.profiles) == {"bola", "sqli"}
    assert run_planner_guidance(spec, GENERAL_ONLY.profiles) == frozenset()
    assert run_planner_guidance(spec, None) == frozenset()
    assert run_planner_guidance(spec, frozenset()) == frozenset()
    assert run_planner_guidance(ObjectiveSpec("Check BOLA and SQLi"), FULL.profiles) == set()
    scan = ObjectiveSpec(NEUTRAL, metadata={
        "scan_profiles": "xss_proof,bola_idor", "planner_guidance": "sqli,file_download",
    })
    assert run_planner_guidance(scan, FULL.profiles) == {"xss", "bola"}
    structural = ObjectiveSpec(NEUTRAL, metadata={
        "goal_kind": "xss_execution", "file_download": "configured",
    })
    assert run_planner_guidance(structural, FULL.profiles) == {"xss", "file_download"}
    assert run_planner_guidance(BOLA_COVERAGE_SPEC, FULL.profiles) == {"bola"}
    # None (unknown) and an explicitly empty set both refuse; neither is "every profile".
    for family in FAMILIES:
        assert not planner_guidance_dispatchable(family, {}, None)
        assert not planner_guidance_dispatchable(family, {}, frozenset())
        assert planner_guidance_dispatchable(family, {}, FULL.profiles)


def test_scan_only_selection_loads_selected_families_without_label_text():
    spec = ObjectiveSpec(NEUTRAL, metadata={
        "scan_profiles": "xss_proof,bola_idor", "planner_guidance": "sqli,file_download",
    })
    messages = _messages(spec, _state(), FULL)
    payload = json.loads(messages[1].content)
    assert {"xss_guidance", "bola_guidance"} <= set(payload)
    assert not {"sqli_guidance", "file_download_guidance"} & set(payload)
    assert load_prompt(GATES["xss"]) in messages[0].content
    assert load_prompt(GATES["sqli"]) not in messages[0].content


# --- D2: planner_guidance is filtered from the decision copy only --------------------------------


def test_planner_guidance_is_not_echoed_in_decision_messages_but_kept_elsewhere():
    metadata = {"planner_guidance": "bola", "experiment": "keep-me"}
    spec = ObjectiveSpec("Map the site", metadata=metadata)
    payload = _payload(spec, _state(), FULL)
    assert payload["metadata"] == {"experiment": "keep-me"}
    assert payload["bola_guidance"] == load_prompt("planner/bola_guidance.md")
    assert dict(spec.metadata) == metadata  # the stored spec is untouched
    finalize = json.loads(build_finalize_messages(spec, _state(), remaining_steps=1)[1].content)
    assert finalize["metadata"] == metadata  # final synthesis keeps the declaration


# --- (d) ledger: an undispatchable coverage declaration is refused -------------------------------


def _sqli_spec():
    return _sqli_coverage_spec("http://127.0.0.1:9", "/a", "127.0.0.1:9")


_LEDGER_CASES = [
    (lambda: BOLA_COVERAGE_SPEC, "coverage_bola", "bola_idor", "bola_coverage_guidance"),
    (_sqli_spec, "coverage_sqli", "sqli_proof", "sqli_coverage_guidance"),
]


@pytest.mark.parametrize(
    ("make_spec", "artifact", "profile", "key"), _LEDGER_CASES, ids=["bola", "sqli"],
)
def test_builder_refuses_a_coverage_ledger_the_snapshot_cannot_close(
    make_spec, artifact, profile, key,
):
    spec = make_spec()
    with pytest.raises(PlannerError, match=f"needs {profile}"):
        _messages(spec, _state(), GENERAL_ONLY)
    with pytest.raises(ValueError, match=f"needs {profile}"):
        require_dispatchable_coverage(spec, GENERAL_ONLY.profiles)
    allowed = restrict_snapshot(FULL, ("general", profile))
    require_dispatchable_coverage(spec, allowed.profiles)
    payload = _payload(spec, _state(), allowed)
    # Exactly the declared family's coverage pack, never the other family's.
    coverage_keys = {"bola_coverage_guidance", "sqli_coverage_guidance"}
    assert coverage_keys & set(payload) == {key}
    assert payload[key] == load_prompt(f"planner/{key}.md")


@pytest.mark.parametrize(
    ("make_spec", "artifact", "profile", "key"), _LEDGER_CASES, ids=["bola", "sqli"],
)
def test_engine_refuses_a_ledger_when_the_planner_exposes_no_snapshot(
    make_spec, artifact, profile, key, tmp_path,
):
    """Final review P1: an unknown profile set (None) is no evidence of the closing profile.
    The engine refuses before the first planner decision is consumed; with a snapshot that
    can dispatch the profile the same spec is admitted and planned."""
    from base_harness.settlement import SettlementStore

    spec = make_spec()
    planner = _FakePlanner([_complete(), _complete()])
    assert not hasattr(planner, "snapshot")
    store = SettlementStore(tmp_path / "settlement.sqlite3")
    with pytest.raises(ValueError, match=f"no capability snapshot.*{artifact} needs {profile}"):
        ExplorationEngine(planner, _FakeWorker()).run(spec, settlement_store=store)
    assert planner._decisions == [_complete(), _complete()]  # no decision consumed
    with pytest.raises(ValueError, match=f"{artifact} needs {profile}"):
        require_dispatchable_coverage(spec, None)
    admitted = _FakePlanner([_complete(), _complete()])
    admitted.snapshot = restrict_snapshot(FULL, ("general", profile))
    result = ExplorationEngine(admitted, _FakeWorker()).run(spec)
    assert len(admitted._decisions) < 2  # the planner was consulted
    assert result.settlement["objective_outcome"] != "achieved"


def test_engine_refuses_an_undispatchable_ledger_before_planning(tmp_path):
    from base_harness.settlement import SettlementStore

    planner = _FakePlanner([_complete()])
    planner.snapshot = GENERAL_ONLY
    store_path = tmp_path / "settlement.sqlite3"
    with pytest.raises(ValueError, match="coverage_bola needs bola_idor"):
        ExplorationEngine(planner, _FakeWorker()).run(
            BOLA_COVERAGE_SPEC, settlement_store=SettlementStore(store_path),
        )
    assert planner._decisions == [_complete()]  # never asked to plan
    # The paired allowed run plans and does not settle the ledger as satisfied.
    allowed = _FakePlanner([_complete(), _complete()])
    allowed.snapshot = BOLA_SNAPSHOT
    result = ExplorationEngine(allowed, _FakeWorker()).run(BOLA_COVERAGE_SPEC)
    assert result.settlement["objective_outcome"] != "achieved"
    assert any(item.startswith("bola:") for item in result.settlement["unfinished"])


def test_harness_refuses_an_undispatchable_ledger_before_creating_a_run(tmp_path):
    from base_harness.app import Harness

    out = tmp_path / "out"
    harness = Harness(
        HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path / "logs"),
        model=ScriptedClient([]), worker_profile_ids=("general",),
    )
    with pytest.raises(ValueError, match="coverage_bola needs bola_idor"):
        harness.run_iterative(
            BOLA_COVERAGE_SPEC, planner_model=ScriptedClient([]), out_dir=out,
        )
    assert not out.exists() or not any(out.iterdir())


# --- (d) terminal: compulsory BOLA work needs a known, capable profile set -----------------------


def test_engine_bola_gate_distinguishes_unknown_empty_and_capable_profile_sets():
    declared = ObjectiveSpec(NEUTRAL, metadata=BOLA_DECLARED)
    worded = ObjectiveSpec("Check IDOR and BOLA")
    scan = ObjectiveSpec(NEUTRAL, metadata={"scan_profiles": "bola_idor"})
    excluded = ObjectiveSpec(NEUTRAL, metadata={"scan_profiles": "xss_proof", **BOLA_DECLARED})
    capable = frozenset({"general", "bola_idor"})
    bola_work = _state(decisions=(_decision(profile_id="bola_idor"),))
    assert _selected_bola_assessment_active(declared, _state(), capable)
    assert _selected_bola_assessment_active(scan, _state(), capable)
    assert _selected_bola_assessment_active(ObjectiveSpec(NEUTRAL), bola_work, capable)
    assert not _selected_bola_assessment_active(ObjectiveSpec(NEUTRAL), _state(), capable)
    assert not _selected_bola_assessment_active(worded, _state(), capable)
    assert not _selected_bola_assessment_active(excluded, bola_work, capable)
    for unable in (None, frozenset(), frozenset({"general"})):
        assert not _selected_bola_assessment_active(declared, bola_work, unable), unable


def _candidate_worker():
    route = BolaApiCandidate(
        "bola_1111111111111111", "GET", "https://bank.example/api/accounts/{object}/limit",
        "javascript", "discover", "w-discover", "inventory", "bundle",
    )

    class Worker(_FakeWorker):
        def execute_intent(self, intent, **kwargs):
            artifact = super().execute_intent(intent, **kwargs)
            return replace(
                artifact,
                summary=replace(artifact.summary, discovered_bola_candidates=(route,)),
            )

    return Worker()


_BOLA_REASONS = {
    "bola_candidate_unassessed", "bola_post_lead_review", "bola_inventory_unfinished",
    "bola_inventory_partial", "bola_candidate_limit", "bola_inventory_secret_blocked",
}


@pytest.mark.parametrize(
    "snapshot", [None, GENERAL_ONLY], ids=["unknown_profiles", "general_only"],
)
def test_unable_run_does_not_replan_or_record_bola_work(snapshot):
    """Declared BOLA with candidates reported, then COMPLETE: without a known bola_idor the
    engine neither converts the completion into a replan nor records BOLA omissions."""
    planner = _FakePlanner([_continue(1, _task("discover")), _complete(), _complete()])
    result, _ = _run(
        planner, _candidate_worker(), RunConstraints(max_rounds=3),
        objective="Check BOLA", metadata=BOLA_DECLARED, snapshot=snapshot,
    )
    if snapshot is None:
        assert not hasattr(planner, "snapshot")
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED
    assert len(planner._decisions) == 1  # the second COMPLETE was accepted, not replanned
    assert not {item.reason for item in result.state.incomplete_work} & _BOLA_REASONS
    assert result.state.bola_candidates  # discovery stays in the state and the report


def test_capable_run_replans_and_records_the_unassessed_route():
    planner = _FakePlanner([_continue(1, _task("discover")), _complete(), _complete()])
    result, _ = _run(
        planner, _candidate_worker(), RunConstraints(max_rounds=3),
        objective="Map the site", metadata=BOLA_DECLARED, snapshot=BOLA_SNAPSHOT,
    )
    assert planner._decisions == []  # the first COMPLETE was converted into a replan
    assert "bola_candidate_unassessed" in {item.reason for item in result.state.incomplete_work}


@pytest.mark.parametrize(
    ("snapshot", "stops_early"),
    [(None, False), (GENERAL_ONLY, False), (BOLA_SNAPSHOT, True)],
    ids=["unknown_profiles", "general_only", "bola_capable"],
)
def test_two_blocked_inventory_rounds_stop_only_a_capable_run(snapshot, stops_early):
    class Worker(_FakeWorker):
        def execute_intent(self, intent, **kwargs):
            artifact = super().execute_intent(intent, **kwargs)
            return replace(artifact, summary=replace(
                artifact.summary, final_text="", bola_inventory_secret_blocked=True,
                observed_js_captures=(BolaJsCapture("bundle", "https://bank.example/app.js"),),
            ))

    planner = _FakePlanner([_continue(i, _task(f"inventory_{i}")) for i in range(1, 5)])
    worker = Worker()
    result, _ = _run(
        planner, worker, RunConstraints(max_rounds=4, max_no_progress_rounds=4),
        objective="Check BOLA", metadata=BOLA_DECLARED, snapshot=snapshot,
    )
    reasons = {item.reason for item in result.state.incomplete_work}
    if stops_early:
        assert [item.id for item in worker.executed] == ["inventory_1", "inventory_2"]
        assert "bola_inventory_secret_blocked" in reasons
    else:
        assert len(worker.executed) > 2
        assert not reasons & _BOLA_REASONS


# --- equivalent CLI and UI configurations --------------------------------------------------------

_TARGET = {"base_url": "http://127.0.0.1:18080/", "allowed_hosts": ["127.0.0.1:18080"]}
_FILE_DOWNLOAD = {"target_path": "/etc/passwd", "max_depth": 2, "expected_markers": ["root:"]}
_NEGATED = "Inspect {base_url}; SQLi 제외, no bola_idor or xss_proof or file_download_proof work."

# (name, extra config, expected first-round guidance keys)
CONFIG_CASES = [
    ("omitted-profiles", {}, set()),
    ("omitted-profiles-declared", {"planner_guidance": ["sqli"]}, {"sqli_guidance"}),
    ("general-only", {"worker_profiles": ["general"]}, set()),
    ("scan-only-unused-download", {"worker_profiles": ["xss_proof"],
                                   "file_download": _FILE_DOWNLOAD}, {"xss_guidance"}),
    ("exposure-without-proof", {"worker_profiles": ["general", "sqli_exposure"]}, set()),
]


def _config(name, extra, out_dir):
    return {
        "schema_version": "experiment-1", "name": name, "objective": _NEGATED,
        "target": _TARGET, "output": {"dir": str(out_dir)}, **extra,
    }


def _first_planner_payload(model) -> dict:
    for messages, *_ in model.calls:
        try:
            payload = json.loads(messages[-1].content)
        except ValueError:
            continue
        if isinstance(payload, dict) and payload.get("round_index") == 1:
            return payload
    raise AssertionError("no planner decision request was captured")


@pytest.mark.parametrize(("name", "extra", "expected"), CONFIG_CASES,
                         ids=[case[0] for case in CONFIG_CASES])
def test_cli_experiment_first_round_guidance(tmp_path, name, extra, expected):
    from base_harness.run_plan import load_experiment, run_experiment

    source = tmp_path / f"{name}.json"
    source.write_text(json.dumps(_config(name, extra, tmp_path / "runs")), encoding="utf-8")
    model = ScriptedClient([])
    run_experiment(
        load_experiment(source), model=model, capture_model_exchanges=False,
        auto_approve_in_scope=True,
    )
    payload = _first_planner_payload(model)
    assert set(DOMAIN_KEYS) & set(payload) == expected
    assert "planner_guidance" not in payload["metadata"]
    assert "file_download" not in payload["metadata"]


@pytest.mark.parametrize(("name", "extra", "expected"), CONFIG_CASES,
                         ids=[case[0] for case in CONFIG_CASES])
def test_ui_job_first_round_guidance_matches_cli(tmp_path, name, extra, expected):
    from base_harness.ui_jobs import UiJobService

    experiments = tmp_path / "experiments"
    experiments.mkdir()
    config = _config(name, extra, tmp_path / "unused")
    config.pop("output")
    (experiments / f"{name}.json").write_text(json.dumps(config), encoding="utf-8")
    models: list[ScriptedClient] = []

    def factory(_cfg):
        models.append(ScriptedClient([]))
        return models[-1]

    service = UiJobService(
        experiments_dir=experiments, providers_dir=tmp_path / "providers",
        out_dir=tmp_path / "runs", model_factory=factory, auto_approve_in_scope=True,
    )
    try:
        status, started = service.start_job("local", name, "req-guidance-0001")
        assert status == 201, started
        service.wait_run(started["run_id"], timeout_s=10.0)
    finally:
        service.close()
    payload = _first_planner_payload(models[0])
    assert set(DOMAIN_KEYS) & set(payload) == expected
    assert "planner_guidance" not in payload["metadata"]


def test_cli_rejects_a_declaration_without_its_profile(tmp_path):
    from base_harness.errors import ConfigError
    from base_harness.run_plan import load_experiment

    source = tmp_path / "bad.json"
    source.write_text(json.dumps(_config(
        "bad", {"worker_profiles": ["general", "sqli_exposure"], "planner_guidance": ["sqli"]},
        tmp_path / "runs",
    )), encoding="utf-8")
    with pytest.raises(ConfigError, match="must include sqli_proof"):
        load_experiment(source)


def test_stored_report_keeps_the_declaration_the_model_no_longer_sees(tmp_path):
    from base_harness.run_db import RunDB
    from base_harness.run_plan import load_experiment, run_experiment

    source = tmp_path / "declared.json"
    source.write_text(json.dumps(_config(
        "declared", {"worker_profiles": ["general", "sqli_proof"], "planner_guidance": ["sqli"]},
        tmp_path / "runs",
    )), encoding="utf-8")
    model = ScriptedClient([])
    result = run_experiment(
        load_experiment(source), model=model, capture_model_exchanges=False,
        auto_approve_in_scope=True,
    )
    payload = _first_planner_payload(model)
    assert "sqli_guidance" in payload
    assert "planner_guidance" not in payload["metadata"]
    report = json.loads(RunDB(result.run_dir / "run.sqlite3").report(result.run_id, "json"))
    assert report["objective"]["metadata"]["planner_guidance"] == "sqli"


def test_summaries_helpers_are_real_summaries():
    # Guard against the shared helpers drifting: the state signals above rely on them.
    summary = _summary("file_download_verify")
    assert isinstance(summary, IntentExecutionSummary)
    assert summary.stop_reason is StopReason.COMPLETED
    assert summary.tool_activities == (ToolActivitySummary(
        call_id="c1", tool_name="file_download_verify", status=ToolStatus.OK, preview="{}",
    ),)


def test_coverage_profile_mapping_matches_the_ledger_artifacts():
    from base_harness.coverage import BOLA_ARTIFACT, SQLI_ARTIFACT
    from base_harness.types import COVERAGE_REQUIRED_PROFILE

    assert dict(COVERAGE_REQUIRED_PROFILE) == {
        BOLA_ARTIFACT: "bola_idor", SQLI_ARTIFACT: "sqli_proof",
    }
    assert set(PLANNER_GUIDANCE_PROFILE.values()) <= set(FULL.profiles)

