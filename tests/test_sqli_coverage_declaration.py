"""SQLi declaration surfaces and the bytes that must not change.

Contracts (design 4.1, 12.3 T-G1/T-G2/T-G3/T-G4, 12.5 T-B1): an experiment can declare
`coverage_checks.sqli` in the canonical scope grammar only, in any file order, and the pinned scope
hash is the sorted form; a config that conflicts with the declaration is rejected at load; the
shipped experiments load exactly as before; settlement of undeclared and BOLA-only runs, and of
runs whose objects predate the SQLi fields, is byte-identical. Offline.
"""

import hashlib
import json
import shutil
from pathlib import Path

import pytest
from support.bola_coverage_bank import ScriptedPlanner, decisions, task
from test_sqli_coverage_ledger import SCOPE

from base_harness.errors import ConfigError
from base_harness.run_db import NAME, RunDB
from base_harness.run_plan import (
    apply_coverage_checks,
    coverage_metadata,
    load_experiment,
)
from base_harness.settlement import (
    COVERAGE_COLUMNS,
    Criteria,
    Rule,
    SettlementStore,
    canonical,
    coverage_scope_attempt,
    coverage_unit_id,
)
from base_harness.types import (
    IntentExecutionSummary,
    ObjectiveSpec,
    RunResult,
    ScopeSpec,
    StopReason,
    WorkerExecutionArtifact,
)

ROOT = Path(__file__).resolve().parents[1]
BASE = {
    "schema_version": "experiment-1",
    "name": "job",
    "objective": "Inspect {base_url}",
    "target": {"base_url": "http://127.0.0.1:8080/", "allowed_hosts": ["127.0.0.1:8080"]},
}
CHECKS = {"sqli": SCOPE}


def load(tmp_path, name="e.json", **extra):
    path = tmp_path / name
    path.write_text(json.dumps({**BASE, **extra}), encoding="utf-8")
    return load_experiment(path)


def sqli_target(path="/api/items", parameters=("category",)):
    return {"method": "GET", "path": path, "parameters": list(parameters)}


def checks_with(*targets):
    return {
        "sqli": {"locations": ["query"], "verifiers": ["sqli_verify"], "targets": list(targets)}
    }


# --- T-G1: the loader pins the sorted form ------------------------------------------------------


def test_declared_sqli_experiment_pins_the_canonical_scope_and_a_bound_rule(tmp_path):
    cfg = load(tmp_path, coverage_checks=CHECKS)
    assert cfg.coverage_checks == CHECKS
    applied = apply_coverage_checks(cfg)
    [rule] = applied.criteria.rules
    assert rule.artifact == "coverage_sqli" and rule.producer == "coverage_ledger"
    metadata = coverage_metadata(applied)
    assert metadata == {"coverage_scope": canonical(CHECKS)}
    assert rule.attempts == (coverage_scope_attempt(metadata["coverage_scope"]),)
    assert applied.to_dict()["coverage_checks"] == CHECKS
    spec = ObjectiveSpec("x", criteria=applied.criteria, metadata=metadata)
    assert spec.criteria.rules == (rule,)


def test_file_order_never_changes_the_pinned_scope_hash(tmp_path):
    ordered = checks_with(sqli_target("/a", ("x", "y")), sqli_target("/b", ("z",)))
    shuffled = checks_with(sqli_target("/b", ("z",)), sqli_target("/a", ("y", "x")))
    first = apply_coverage_checks(load(tmp_path, "one.json", coverage_checks=ordered))
    second = apply_coverage_checks(load(tmp_path, "two.json", coverage_checks=shuffled))
    assert coverage_metadata(first) == coverage_metadata(second)
    assert first.criteria.rules == second.criteria.rules
    assert first.coverage_checks == second.coverage_checks == ordered


def test_a_bola_and_sqli_declaration_share_one_scope_hash(tmp_path):
    both = {"bola": {"methods": ["GET"]}, **CHECKS}
    applied = apply_coverage_checks(load(tmp_path, coverage_checks=both))
    assert sorted(rule.artifact for rule in applied.criteria.rules) == [
        "coverage_bola",
        "coverage_sqli",
    ]
    assert len({rule.attempts for rule in applied.criteria.rules}) == 1
    assert coverage_metadata(applied)["coverage_scope"] == canonical(both)


# --- T-G2 / T-G3 / T-G4 --------------------------------------------------------------------------

BAD_SQLI = {
    "no_parameters": checks_with({"method": "GET", "path": "/a"}),
    "empty_parameters": checks_with(sqli_target("/a", ())),
    "duplicate_name": checks_with(sqli_target("/a", ("x", "x"))),
    "post": checks_with({**sqli_target(), "method": "POST"}),
    "query_in_path": checks_with(sqli_target("/a?x=1")),
    "overlap": checks_with(sqli_target("/a/b"), sqli_target("/a/{x}")),
    "same_path_twice": checks_with(sqli_target("/a"), sqli_target("/a", ("z",))),
    "bracket_name": checks_with(sqli_target("/a", ("x[]",))),
    "no_targets": checks_with(),
    "empty": {"sqli": {}},
    "extra_key": {"sqli": {**SCOPE, "note": "x"}},
    "locations": {"sqli": {**SCOPE, "locations": ["query", "path"]}},
    "verifiers": {"sqli": {**SCOPE, "verifiers": ["blind_sqli_verify"]}},
    "not_object": {"sqli": ["/a"]},
}


@pytest.mark.parametrize("name", sorted(BAD_SQLI))
def test_invalid_sqli_declaration_is_a_configuration_error(tmp_path, name):
    with pytest.raises(ConfigError, match="coverage_checks.sqli"):
        load(tmp_path, coverage_checks=BAD_SQLI[name])
    assert load(tmp_path, coverage_checks=CHECKS).coverage_checks == CHECKS


def test_duplicates_are_rejected_not_deduplicated(tmp_path):
    with pytest.raises(ConfigError, match="must not repeat a name"):
        load(tmp_path, coverage_checks=checks_with(sqli_target("/a", ("x", "x", "y"))))
    with pytest.raises(ConfigError, match="overlaps"):
        load(tmp_path, coverage_checks=checks_with(sqli_target("/a"), sqli_target("/a")))


def test_bola_declaration_errors_keep_their_text(tmp_path):
    with pytest.raises(
        ConfigError, match=r"coverage_checks\.bola\.methods: must be exactly \[\"GET\"\]"
    ):
        load(tmp_path, coverage_checks={"bola": {"methods": ["POST"]}})
    with pytest.raises(ConfigError, match=r"coverage_checks\.bola: must be exactly"):
        load(tmp_path, coverage_checks={"bola": {}})
    with pytest.raises(ConfigError, match="not supported yet"):
        load(tmp_path, coverage_checks={"bola": {"methods": ["GET"]}, "xss": {}})
    assert load(tmp_path, coverage_checks={"bola": {"methods": ["GET"]}}).coverage_checks


def test_sqli_declaration_cannot_be_combined_with_sqlmap_or_auto_criteria(tmp_path):
    sqlmap = tmp_path / "sqlmap.py"
    sqlmap.write_text("", encoding="utf-8")
    private = {
        "sqlmap_sqli_scan": {
            "executable": str(sqlmap),
            "approval_url": "http://127.0.0.1:8080/item",
            "methods": ["GET"],
        }
    }
    with pytest.raises(ConfigError, match="sqlmap_sqli_scan"):
        load(tmp_path, coverage_checks=CHECKS, private_tools=private)
    with pytest.raises(ConfigError, match="auto_criteria"):
        load(tmp_path, coverage_checks=CHECKS, auto_criteria=True)
    with pytest.raises(ConfigError, match="same coverage artifact"):
        load(
            tmp_path,
            coverage_checks=CHECKS,
            criteria={
                "rules": [{"artifact": "coverage_sqli", "kind": "csv", "columns": ["unit_id"]}]
            },
        )
    # Controls: each field alone is accepted.
    assert load(tmp_path, private_tools=private).private_sqlmap is not None
    assert load(tmp_path, auto_criteria=True).auto_criteria


def test_worker_profiles_must_include_sqli_proof_when_sqli_is_declared(tmp_path):
    with pytest.raises(ConfigError, match="must include sqli_proof because coverage_checks.sqli"):
        load(tmp_path, coverage_checks=CHECKS, worker_profiles=["general"])
    ok = load(tmp_path, coverage_checks=CHECKS, worker_profiles=["general", "sqli_proof"])
    assert ok.worker_profiles == ("general", "sqli_proof")
    # BOLA keeps its own requirement and the two stack.
    both = {"bola": {"methods": ["GET"]}, **CHECKS}
    with pytest.raises(ConfigError, match="must include bola_idor"):
        load(tmp_path, coverage_checks=both, worker_profiles=["general", "sqli_proof"])
    with pytest.raises(ConfigError, match="must include sqli_proof"):
        load(tmp_path, coverage_checks=both, worker_profiles=["general", "bola_idor"])
    load(tmp_path, coverage_checks=both, worker_profiles=["general", "bola_idor", "sqli_proof"])


def test_http_start_requests_still_cannot_declare_coverage():
    from base_harness.server.api import _HttpApiError, _parse_start_run

    with pytest.raises(_HttpApiError):
        _parse_start_run({"objective": "x", "coverage_checks": CHECKS})


# --- shipped experiments load exactly as before ------------------------------------------------

# Digests of `ExperimentConfig.to_dict()` as loaded by main@d6ad7fe (paths of the tmp tree masked).
# basalt and spark later gained `planner_guidance: ["file_download"]` when objective keyword
# matching was retired; their digest is taken without that one key, which is checked separately.
ADDED_GUIDANCE = {
    "bank-file-download-basalt": ["file_download"],
    "bank-file-download-spark": ["file_download"],
}
SHIPPED = {
    "bank-file-download-basalt": "c3ef1334bcaf41d8",
    "bank-file-download-spark": "92c3a24ff3b0360d",
    "bank-idor-bola": "c3986bd5c42e8f1c",
    "bank-idor-bola-coverage": "21f0666d7bd99d04",
    "bank-sqli": "cb4a97f178f9a7e2",
}


@pytest.mark.parametrize("name", sorted(SHIPPED))
def test_shipped_experiments_load_exactly_as_before(tmp_path, name):
    (tmp_path / "experiments").mkdir()
    (tmp_path / ".local-tools" / "sqlmap").mkdir(parents=True)
    (tmp_path / ".local-tools" / "sqlmap" / "sqlmap.py").write_text("")
    copy = tmp_path / "experiments" / f"{name}.json"
    shutil.copyfile(ROOT / "experiments" / f"{name}.json", copy)
    cfg = load_experiment(copy)
    data = cfg.to_dict()
    if name in ADDED_GUIDANCE:
        assert data.pop("planner_guidance") == ADDED_GUIDANCE[name]
    dumped = json.dumps(data, sort_keys=True).replace(str(tmp_path), "<tmp>")
    assert hashlib.sha256(dumped.encode()).hexdigest()[:16] == SHIPPED[name]
    declared = cfg.coverage_checks is not None
    assert declared is (name == "bank-idor-bola-coverage")
    assert declared or (apply_coverage_checks(cfg) is cfg and coverage_metadata(cfg) == {})
    assert "sqli" not in (cfg.coverage_checks or {})


# --- T-B1: settlement bytes of undeclared and BOLA-only runs do not move -------------------------

BOLA_SCOPE = '{"bola":{"methods":["GET"]}}'
BOLA_ATTEMPT = coverage_scope_attempt(BOLA_SCOPE)
BOLA_UNIT = "bola_0123456789abcdef"


def _bola_rule():
    return Rule(
        "coverage_bola",
        "csv",
        required=True,
        allow_empty=True,
        columns=COVERAGE_COLUMNS,
        attempts=(BOLA_ATTEMPT,),
        producer="coverage_ledger",
    )


def _bola_counts(**changes):
    return {
        "bola": {
            "pass": 0,
            "fail": 0,
            "review_verifier": 0,
            "unassessed": 0,
            "gaps": 0,
            "out_of_scope": 0,
            "details": [],
            **changes,
        }
    }


def _settle(tmp_path, criteria, coverage=None, **kwargs):
    store = SettlementStore(tmp_path / NAME)
    RunDB(store.path).initialize("job")
    store.start("job", criteria)
    if coverage is not None:
        store.collect_outputs("job", criteria, {}, (), coverage=coverage)
    return store.settle("job", "completed", "planner_completed", **kwargs)


def _digest(decision):
    return hashlib.sha256(canonical(decision).encode()).hexdigest()[:16]


def test_decision_bytes_of_undeclared_and_bola_only_runs_are_unchanged(tmp_path):
    """Golden digests computed with main@d6ad7fe."""
    h = BOLA_ATTEMPT.removeprefix("scope:")
    cases = {
        "undeclared": (Criteria(()), None, {}, "9d62a173fec2eb83"),
        "table": (
            Criteria((Rule("table", "csv", columns=("name",)),)),
            None,
            {},
            "ceddcf4f6192606b",
        ),
        "bola_closed": (
            Criteria((_bola_rule(),)),
            {"coverage_bola": (h, [(BOLA_UNIT, "review", "verifier_review", "w", "c")])},
            {"coverage_counts": _bola_counts(review_verifier=1, details=[["CONFLICTING", 1]])},
            "827c3b6489f0876c",
        ),
        "bola_open": (
            Criteria((_bola_rule(),)),
            {"coverage_bola": (h, [(BOLA_UNIT, "unassessed", "not_dispatched", "", "")])},
            {
                "coverage_unfinished": ("bola:" + BOLA_UNIT,),
                "coverage_counts": _bola_counts(
                    unassessed=1, details=[["unassessed_not_dispatched", 1]]
                ),
            },
            "58a9050067b5342d",
        ),
        "bola_unverified": (Criteria((_bola_rule(),)), None, {}, "4b78af85007fb313"),
    }
    for index, (name, (criteria, coverage, kwargs, expected)) in enumerate(cases.items()):
        (tmp_path / str(index)).mkdir()
        decision = _settle(tmp_path / str(index), criteria, coverage, **kwargs)
        assert _digest(decision) == expected, name
        assert not any("sqli" in key for key in decision), name
        assert "sqli" not in decision.get("coverage", {}), name


def test_old_shaped_results_and_summaries_still_settle(tmp_path):
    """Objects built without the SQLi fields (defaults) settle, declared or not."""
    summary = IntentExecutionSummary(
        "old",
        "old-run",
        1,
        "i",
        "",
        StopReason.COMPLETED,
        "text",
        1,
        0,
    )
    assert summary.sqli_chain_records == () and summary.sqli_review_records == ()
    result = RunResult("old-run", "task", StopReason.COMPLETED, "text", (), 1, 0, "", "")
    assert result.verified_sqli_executions == () and result.attested_sqli_reviews == ()

    class OldWorker:
        def execute_intent(self, intent, *, run_id, round_index, **kwargs):
            return WorkerExecutionArtifact(intent.id, "old-run", result, "", "", summary=summary)

    from base_harness.app import _write_engine_reports
    from base_harness.engine import ExplorationEngine, RunManager

    for label, spec in (
        ("undeclared", ObjectiveSpec("Check things")),
        (
            "declared",
            ObjectiveSpec(
                "Check SQLi",
                criteria=Criteria(
                    (
                        Rule(
                            "coverage_sqli",
                            "csv",
                            required=True,
                            allow_empty=True,
                            columns=COVERAGE_COLUMNS,
                            producer="coverage_ledger",
                            attempts=(coverage_scope_attempt(canonical({"sqli": SCOPE})),),
                        ),
                    )
                ),
                metadata={"coverage_scope": canonical({"sqli": SCOPE})},
                scope=ScopeSpec(target_urls=("https://shop.example/",)),
            ),
        ),
    ):
        manager = RunManager(
            ExplorationEngine(ScriptedPlanner(decisions(task("old"), completions=2)), OldWorker()),
            out_dir=tmp_path / label,
            on_run_complete=lambda r, p: (_write_engine_reports(r, p), ""),
        )
        try:
            outcome = manager.run(spec, run_id="job")
        finally:
            manager.shutdown()
        decision = SettlementStore(tmp_path / label / "job" / NAME).read("job")
        if label == "undeclared":
            assert "coverage" not in decision and "unfinished" not in decision
        else:
            assert (decision["assessment"], decision["reason"]) == (
                "incomplete",
                "coverage_unfinished",
            )
            assert decision["coverage"]["sqli"]["unassessed"] == 3
        assert outcome.settlement is not None


# --- mixed BOLA + SQLi declaration (T-G5) ---------------------------------------------------------


def test_mixed_declaration_prefixes_and_one_shared_attempt(tmp_path):
    both_text = canonical({"bola": {"methods": ["GET"]}, "sqli": SCOPE})
    attempt = coverage_scope_attempt(both_text)
    rules = tuple(
        Rule(
            artifact,
            "csv",
            required=True,
            allow_empty=True,
            columns=COVERAGE_COLUMNS,
            attempts=(attempt,),
            producer="coverage_ledger",
        )
        for artifact in ("coverage_bola", "coverage_sqli")
    )
    criteria = Criteria(rules)
    spec = ObjectiveSpec("x", criteria=criteria, metadata={"coverage_scope": both_text})
    assert all(rule.attempts == (attempt,) for rule in spec.criteria.rules)
    h = attempt.removeprefix("scope:")
    sqli_unit = coverage_unit_id(
        "sqli", ["GET", "https://shop.example", "/a", "query", "x", "sqli_verify"]
    )
    bola_open = [(BOLA_UNIT, "unassessed", "not_dispatched", "", "")]
    bola_closed = [(BOLA_UNIT, "review", "verifier_review", "w", "c")]
    sqli_closed = [(sqli_unit, "pass", "", "w", "c")]
    sqli_open = [(sqli_unit, "unassessed", "not_attempted", "", "")]
    sqli_counts = {
        "sqli": {
            "pass": 1,
            "fail": 0,
            "review_verifier": 0,
            "unassessed": 0,
            "gaps": 0,
            "out_of_scope": 0,
            "details": [],
        }
    }
    sqli_open_counts = {
        "sqli": {
            **sqli_counts["sqli"],
            "pass": 0,
            "unassessed": 1,
            "details": [["unassessed_not_attempted", 1]],
        }
    }
    cases = [
        (bola_closed, sqli_open, ("sqli:" + sqli_unit,), sqli_open_counts, "incomplete"),
        (bola_open, sqli_closed, ("bola:" + BOLA_UNIT,), sqli_counts, "incomplete"),
        (bola_closed, sqli_closed, (), sqli_counts, "complete"),
    ]
    for index, (bola_rows, sqli_rows, unfinished, counts, assessment) in enumerate(cases):
        (tmp_path / str(index)).mkdir()
        decision = _settle(
            tmp_path / str(index),
            criteria,
            {"coverage_bola": (h, bola_rows), "coverage_sqli": (h, sqli_rows)},
            coverage_unfinished=unfinished,
            coverage_counts={**_bola_counts(), **counts},
        )
        assert decision["assessment"] == assessment
        assert tuple(decision.get("unfinished", ())) == unfinished
