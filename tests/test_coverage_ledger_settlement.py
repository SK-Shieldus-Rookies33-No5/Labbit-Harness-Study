"""Coverage settlement stage 1a: the coverage_ledger contract, with no input surface.

Contracts (design "탐색형 점검 커버리지 정산 설계" 2절·4.1절, review conditions I-1a-1..4,
defect register 12월 3일 required_work 항목 결정 3):
- a coverage_ledger rule is a fixed, required CSV bound to one scope hash;
- its receipt verifies only when every row is well formed and closed;
- ObjectiveSpec binds the rules to the scope text pinned in metadata;
- a run whose coverage rule has no verified receipt settles incomplete on its own and cannot be
  corrected to complete;
- no experiment JSON, UI job or HTTP request can make such a run achieve, and runs without the
  rule settle to the same bytes as before.
Offline only: no model, network, target or experiment run.
"""

import hashlib
import json
import shutil
import sqlite3
from contextlib import closing
from types import SimpleNamespace

import pytest
from test_time_budgets import FakePlanner, FakeWorker, _continue, _task

import base_harness.settlement as settlement
from base_harness.app import _write_engine_reports
from base_harness.engine import ExplorationEngine, RunManager
from base_harness.errors import ConfigError
from base_harness.redaction import sanitize_output, sanitize_output_text
from base_harness.run_db import NAME, RunDB, publish_correction
from base_harness.run_plan import load_experiment
from base_harness.server.api import _HttpApiError, _parse_start_run
from base_harness.settlement import (
    COVERAGE_ARTIFACTS,
    COVERAGE_COLUMNS,
    COVERAGE_CRITERIA_UNSUPPORTED,
    Criteria,
    Rule,
    SettlementStore,
    canonical,
    coverage_scope_attempt,
    coverage_unit_id,
    digest,
)
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    ExplorationState,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    RunLifecycleStatus,
)
from base_harness.ui_jobs import UiJobApiError, list_jobs, save_job
from base_harness.worker_profiles import load_snapshot

SCOPE = '{"bola":{"methods":["GET"]}}'
ATTEMPT = coverage_scope_attempt(SCOPE)
SCOPE_HASH = ATTEMPT.removeprefix("scope:")
HEADER = ",".join(COVERAGE_COLUMNS) + "\r\n"
UNIT = "bola_0123456789abcdef"
OTHER = "bola_fedcba9876543210"
REVIEW_ROW = (UNIT, "review", "verifier_review", "worker-1", "call-1")
TABLE = Rule("table", "csv", columns=("name",))
UNVERIFIED = "coverage:coverage_bola:unverified"


def ledger_rule(artifact="coverage_bola", **changes):
    fields = dict(
        artifact=artifact, kind="csv", required=True, allow_empty=True,
        columns=COVERAGE_COLUMNS, attempts=(ATTEMPT,), producer="coverage_ledger",
    )
    return Rule(**(fields | changes))


RULE = ledger_rule()
CRITERIA = Criteria((RULE,))
META = {"coverage_scope": SCOPE}


def ledger(*rows):
    return (HEADER + "".join(",".join(row) + "\r\n" for row in rows)).encode()


def start(tmp_path, criteria=CRITERIA):
    store = SettlementStore(tmp_path / NAME)
    RunDB(store.path).initialize("job")
    store.start("job", criteria)
    return store


def send(store, data, artifact="coverage_bola", **options):
    defaults = dict(origin="job", attempt=ATTEMPT, sha256=digest(data), completed=True)
    return store.receive("job", artifact, data=data, **(defaults | options))


def settle(store, **kwargs):
    return store.settle("job", "completed", "planner_completed", **kwargs)


def stored(store, seq=1):
    with closing(sqlite3.connect(store.path)) as db:
        return bytes(db.execute(
            "SELECT data FROM receipts WHERE run='job' AND seq=?", (seq,)
        ).fetchone()[0])


# --- 2.1 Rule invariants (I-1a-1) ---------------------------------------------------------------


@pytest.mark.parametrize("changes", [
    {"required": False},
    {"allow_empty": False},
    {"artifact": "coverage_anything"},
    {"artifact": "table"},
    {"kind": "summary", "source": "table", "columns": ()},
    {"columns": ("unit_id", "state", "reason", "worker_run_id")},
    {"columns": (*COVERAGE_COLUMNS, "note")},
    {"columns": tuple(reversed(COVERAGE_COLUMNS))},
    {"attempts": ()},
    {"attempts": (ATTEMPT, "scope:" + "0" * 64)},
    {"attempts": ("scope:" + "0" * 63,)},
    {"attempts": ("scope:" + "A" * 64,)},
    {"attempts": (SCOPE_HASH,)},
    {"attempts": ("verifier",)},
])
def test_ledger_rule_rejects_any_relaxed_field(changes):
    with pytest.raises(ValueError):
        ledger_rule(**changes)


@pytest.mark.parametrize("artifact", COVERAGE_ARTIFACTS)
def test_ledger_rule_accepts_the_fixed_shape_for_each_check(artifact):
    rule = ledger_rule(artifact)
    assert (rule.required, rule.allow_empty, rule.columns) == (True, True, COVERAGE_COLUMNS)
    # The frozen criteria round-trips through the stored JSON form.
    assert Criteria.parse(json.loads(canonical(
        {"rules": [rule.__dict__ | {"columns": list(rule.columns),
                                    "attempts": list(rule.attempts)}], "selection": "unique"}
    ))).rules == (rule,)


def test_other_producers_cannot_borrow_the_coverage_artifact_to_skip_invariants():
    # A plain receipt rule named coverage_bola is not a coverage rule: nothing self-lowers for
    # it and it carries no closed-row check, so it is the same trust level as any receipt rule.
    plain = Rule("coverage_bola", "csv", required=False, columns=COVERAGE_COLUMNS)
    assert plain.producer == "receipt"
    with pytest.raises(ValueError, match="unknown public artifact producer"):
        Rule("coverage_bola", "csv", columns=COVERAGE_COLUMNS, producer="coverage")


# --- 2.3 / 2.4 ObjectiveSpec binds rules to the pinned scope (I-1a-4) ---------------------------


def scoped(scope_text, artifact="coverage_bola", attempt=None):
    rule = ledger_rule(artifact, attempts=(attempt or coverage_scope_attempt(scope_text),))
    return dict(criteria=Criteria((rule,)), metadata={"coverage_scope": scope_text})


@pytest.mark.parametrize("kwargs,message", [
    (dict(criteria=CRITERIA), "require coverage_scope metadata"),
    (dict(criteria=CRITERIA, metadata={"coverage_scope": ""}), "canonical JSON"),
    (scoped('{"bola": {"methods": ["GET"]}}'), "canonical JSON"),          # not canonical
    (scoped('{"bola":{"methods":["GET"]},"bola":{"methods":["GET"]}}'), "canonical JSON"),
    (scoped("[]"), "canonical JSON"),
    (scoped("{}"), "canonical JSON"),
    (scoped('{"bola":{"methods":[]}}'), "must be exactly"),
    (scoped('{"bola":{"methods":["DELETE"]}}'), "must be exactly"),
    (scoped('{"bola":{"methods":["GET","POST"]}}'), "must be exactly"),
    (scoped('{"bola":{}}'), "must be exactly"),
    (scoped('{"bola":{"methods":["GET"],"paths":["/a"]}}'), "must be exactly"),
    (scoped('{"bola":{"methods":"GET"}}'), "must be exactly"),
    (scoped('{"xss":{}}', "coverage_xss"), "not supported yet"),
    (scoped('{"bola":{"methods":["GET"]},"ssrf":{}}'), "not supported yet"),
    (scoped(SCOPE, attempt="scope:" + "0" * 64), "coverage_scope hash"),
    (scoped(SCOPE, "coverage_xss"), "one to one"),
    (dict(criteria=CRITERIA, metadata={**META, "goal_kind": "xss_execution"}), "xss_execution"),
])
def test_objective_rejects_coverage_rules_not_bound_to_a_supported_scope(kwargs, message):
    with pytest.raises(ValueError, match=message):
        ObjectiveSpec("offline", **kwargs)


def test_objective_accepts_the_matching_scope_and_leaves_other_specs_alone():
    spec = ObjectiveSpec("offline", criteria=CRITERIA, metadata=META)
    assert spec.criteria.rules == (RULE,)
    assert "scope:" + hashlib.sha256(SCOPE.encode()).hexdigest() == ATTEMPT
    # Specs without a coverage rule are not asked for the metadata and may carry any metadata.
    assert ObjectiveSpec("offline", criteria=Criteria((TABLE,))).criteria.rules == (TABLE,)
    assert ObjectiveSpec("offline", metadata={"goal_kind": "xss_execution"}).criteria.rules


def test_a_check_cannot_be_both_a_ledger_and_a_verifier_criterion(monkeypatch):
    # Unreachable through the current grammar (bola only); pinned for the checks that follow.
    monkeypatch.setitem(settlement._COVERAGE_SCOPE_GRAMMAR, "file_download", {})
    scope = '{"file_download":{}}'
    rules = (
        ledger_rule("coverage_file_download", attempts=(coverage_scope_attempt(scope),)),
        Rule(settlement.FILE_DOWNLOAD_VERIFICATION_ARTIFACT, "csv",
             columns=settlement.FILE_DOWNLOAD_VERIFICATION_COLUMNS,
             producer="file_download_verifier"),
    )
    with pytest.raises(ValueError, match="both a coverage ledger and a verifier"):
        ObjectiveSpec("offline", criteria=Criteria(rules), metadata={"coverage_scope": scope})
    assert ObjectiveSpec("offline", criteria=Criteria(rules[:1]),
                         metadata={"coverage_scope": scope})


# --- 2.2 receipt row checks (I-1a-2) -------------------------------------------------------------


@pytest.mark.parametrize("rows,validation,rows_expected", [
    ((REVIEW_ROW,), "valid", 1),
    ((REVIEW_ROW, (OTHER, "out_of_scope", "", "", "")), "valid", 2),
    (((UNIT, "pass", "", "worker-1", "call-1"), (OTHER, "fail", "", "worker-2", "call-9")),
     "valid", 2),
    (((UNIT, "out_of_scope", "method_not_declared", "", ""),), "valid", 1),
    ((), "valid_empty", 0),
])
def test_closed_ledger_verifies_the_rule(tmp_path, rows, validation, rows_expected):
    store = start(tmp_path)
    data = ledger(*rows)
    send(store, data)
    decision = settle(store)
    assert decision["validations"] == {"coverage_bola": validation}
    assert decision["selected"] == {"coverage_bola": digest(data)}
    assert (decision["assessment"], decision["reason"]) == ("complete", "verified")
    assert decision["objective_outcome"] == "achieved"
    assert "unfinished" not in decision
    assert decision["coverage_unfinished"] == []
    assert stored(store) == data
    assert len(data.splitlines()) - 1 == rows_expected


OPEN_ROWS = [
    ((UNIT, "unassessed", "permission_denied", "", ""),),
    (REVIEW_ROW, (OTHER, "unassessed", "budget", "", "")),
    (("gap_discovery_not_run", "gap", "", "", ""),),
    (REVIEW_ROW, ("gap_inventory_0123456789abcdef", "gap", "", "", "")),
]
MALFORMED_ROWS = [
    ((UNIT, "review", "permission_denied", "worker-1", "call-1"),),   # verifier never ran
    ((UNIT, "review", "", "worker-1", "call-1"),),
    ((UNIT, "review", "verifier_review", "", "call-1"),),            # no worker
    ((UNIT, "review", "verifier_review", "worker-1", " "),),         # no verifier call
    ((UNIT, "pass", "", "", ""),),
    ((UNIT, "fail", "", "worker-1", ""),),
    ((UNIT, "done", "", "worker-1", "call-1"),),                     # unknown state
    ((UNIT, "PASS", "", "worker-1", "call-1"),),
    (("/api/accounts/{object}", "out_of_scope", "", "", ""),),      # raw path as unit ID
    (("bola_0123456789ABCDEF", "out_of_scope", "", "", ""),),
    (("bola_0123456789abcde", "out_of_scope", "", "", ""),),
    (("xss_0123456789abcdef", "out_of_scope", "", "", ""),),         # another check's unit
    (REVIEW_ROW, REVIEW_ROW),                                        # duplicate unit
    (REVIEW_ROW, (UNIT, "out_of_scope", "", "", "")),
    (("gap_discovery_not_run", "out_of_scope", "", "", ""),),        # gap ID on a closed row
    ((UNIT, "gap", "", "", ""),),                                    # gap state on a unit ID
    ((UNIT, "out_of_scope", "Not Tested", "", ""),),                 # free text reason
]


@pytest.mark.parametrize("rows", OPEN_ROWS)
def test_open_ledger_is_kept_but_never_verifies(tmp_path, rows):
    store = start(tmp_path)
    data = ledger(*rows)
    send(store, data)
    decision = settle(store)
    assert decision["validations"] == {"coverage_bola": "invalid"}
    assert decision["selected"] == {}
    assert (decision["assessment"], decision["reason"]) == ("incomplete", "coverage_unfinished")
    assert decision["objective_outcome"] == "incomplete"
    assert decision["unfinished"] == [UNVERIFIED]
    assert stored(store) == data  # the record of what stayed open is preserved


@pytest.mark.parametrize("rows", MALFORMED_ROWS)
def test_malformed_ledger_is_dropped_and_never_verifies(tmp_path, rows):
    store = start(tmp_path)
    send(store, ledger(*rows))
    decision = settle(store)
    assert decision["validations"] == {"coverage_bola": "invalid"}
    assert decision["objective_outcome"] == "incomplete"
    assert decision["unfinished"] == [UNVERIFIED]
    assert stored(store) == b""


def test_evaluate_rejects_open_and_malformed_rows_without_the_receive_filter():
    # evaluate() is the judge for bytes already in a file, however they got there.
    def verdict(data):
        return settlement.evaluate(CRITERIA, [
            (1, "coverage_bola", "job", "job", ATTEMPT, digest(data), 1, data)
        ])["validations"]["coverage_bola"]

    assert verdict(ledger(REVIEW_ROW)) == "valid"
    assert verdict(ledger()) == "valid_empty"
    for rows in (*OPEN_ROWS, *MALFORMED_ROWS):
        assert verdict(ledger(*rows)) == "invalid", rows
    assert verdict(b"unit_id,state\r\n") == "invalid"
    assert verdict(ledger(REVIEW_ROW).replace(b"\r\n", b",extra\r\n", 2)) == "invalid"


def test_review_reasons_are_fixed_per_check_and_empty_for_unreleased_checks(tmp_path):
    for artifact, check in (("coverage_xss", "xss"), ("coverage_sqli", "sqli"),
                            ("coverage_file_download", "file_download")):
        rule = ledger_rule(artifact)
        unit = f"{check}_0123456789abcdef"
        review = [[unit, "review", "verifier_review", "worker-1", "call-1"]]
        assert settlement.coverage_ledger_status(rule, review) == "malformed"
        # Paired allow: the same unit closes with a verifier verdict, including a check whose
        # name carries an underscore.
        assert settlement.coverage_ledger_status(
            rule, [[unit, "fail", "", "worker-1", "call-1"]]
        ) == "closed"
    assert settlement.coverage_ledger_status(RULE, [list(REVIEW_ROW)]) == "closed"


# --- forged and reused receipts, scope hash -------------------------------------------------------


def test_receipt_under_another_scope_hash_is_refused(tmp_path):
    store = start(tmp_path)
    data = ledger(REVIEW_ROW)
    other_scope = "scope:" + "0" * 64
    send(store, data, attempt=other_scope)
    assert stored(store) == b""
    decision = settle(store)
    assert decision["validations"] == {"coverage_bola": "invalid"}
    assert decision["unfinished"] == [UNVERIFIED]
    # Paired allow: the same bytes under the pinned scope hash verify (fresh run).
    (tmp_path / "ok").mkdir()
    fresh = start(tmp_path / "ok")
    send(fresh, data)
    assert settle(fresh)["objective_outcome"] == "achieved"


@pytest.mark.parametrize("options", [
    {"origin": "another-run"},
    {"sha256": "0" * 64},
    {"completed": False},
    {"attempt": "verifier"},
    {"attempt": SCOPE_HASH},
])
def test_forged_receipt_does_not_verify(tmp_path, options):
    store = start(tmp_path)
    send(store, ledger(REVIEW_ROW), **options)
    decision = settle(store)
    assert decision["validations"] == {"coverage_bola": "invalid"}
    assert decision["objective_outcome"] == "incomplete"
    assert decision["unfinished"] == [UNVERIFIED]


def test_ledger_reused_from_a_run_with_another_scope_does_not_verify(tmp_path):
    # Run A is pinned to another scope hash; its accepted ledger and attempt name are replayed
    # into run B, which is pinned to SCOPE.
    scope_a = "scope:" + "a" * 64
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    run_a = start(tmp_path / "a", Criteria((ledger_rule(attempts=(scope_a,)),)))
    data = ledger(REVIEW_ROW)
    send(run_a, data, attempt=scope_a)
    assert settle(run_a)["objective_outcome"] == "achieved"
    replayed = run_a.receipt_history("job")[0]
    run_b = start(tmp_path / "b")
    send(run_b, run_a.open_receipt("job", 1), attempt=replayed["attempt"])
    decision = settle(run_b)
    assert decision["validations"] == {"coverage_bola": "invalid"}
    assert decision["unfinished"] == [UNVERIFIED]


def test_late_ledger_after_settlement_does_not_change_the_decision(tmp_path):
    store = start(tmp_path)
    first = settle(store)
    assert first["unfinished"] == [UNVERIFIED]
    assert send(store, ledger(REVIEW_ROW))[1] == "late_receipt"
    assert settle(store) == first
    assert store.read("job") == first


def test_two_different_closed_ledgers_do_not_verify_under_unique_selection(tmp_path):
    store = start(tmp_path)
    send(store, ledger(REVIEW_ROW))
    send(store, ledger())
    decision = settle(store)
    assert decision["selected"] == {}
    assert decision["objective_outcome"] == "incomplete"
    assert decision["unfinished"] == [UNVERIFIED]


# --- 2.5 the settlement lowers itself (I-1a-3) ----------------------------------------------------


def test_no_receipt_settles_incomplete_without_any_caller_input(tmp_path):
    store = start(tmp_path)
    decision = settle(store)
    assert decision["validations"] == {"coverage_bola": "missing"}
    assert (decision["assessment"], decision["reason"]) == ("incomplete", "coverage_unfinished")
    assert decision["objective_outcome"] == "incomplete"
    assert decision["unfinished"] == [UNVERIFIED]
    assert decision["coverage_unfinished"] == [UNVERIFIED]
    assert decision["file_download_unfinished"] == []
    assert decision["coverage"] == {}
    with pytest.raises(ValueError, match="unfinished mandatory work"):
        store.correct("job", decision["id"], reason="review", assessment="complete")


def test_open_items_of_the_check_stand_in_for_the_unverified_marker(tmp_path):
    # The engine names open units `bola:<unit_id>`; the marker is added only when the check
    # contributes nothing itself (review R3-N1).
    store = start(tmp_path)
    decision = settle(store, coverage_unfinished=(f"bola:{UNIT}",))
    assert decision["unfinished"] == [f"bola:{UNIT}"]
    assert decision["coverage_unfinished"] == [f"bola:{UNIT}"]
    (tmp_path / "other").mkdir()
    other = start(tmp_path / "other")
    # Items of another naming (the artifact name, a legacy candidate ID) are not this check's.
    decision = settle(other, coverage_unfinished=("coverage_bola:x", "bola-candidate-cap:w"))
    assert decision["unfinished"] == ["bola-candidate-cap:w", UNVERIFIED, "coverage_bola:x"]


def test_verified_ledger_with_open_gate_items_stays_incomplete(tmp_path):
    store = start(tmp_path)
    send(store, ledger(REVIEW_ROW))
    decision = settle(store, coverage_unfinished=(f"bola:{OTHER}",))
    assert decision["validations"] == {"coverage_bola": "valid"}
    assert decision["objective_outcome"] == "incomplete"
    assert decision["unfinished"] == [f"bola:{OTHER}"]


def test_unfinished_sources_are_recorded_separately_for_coverage_runs(tmp_path):
    store = start(tmp_path)
    send(store, ledger(REVIEW_ROW))
    decision = settle(store, unfinished=("delivery",), file_download_unfinished=("d1",),
                      coverage_unfinished=(f"bola:{OTHER}",))
    assert decision["reason"] == "required_work_unfinished"
    assert decision["unfinished"] == [f"bola:{OTHER}", "d1", "delivery"]
    assert decision["coverage_unfinished"] == [f"bola:{OTHER}"]
    assert decision["file_download_unfinished"] == ["d1"]


COUNTS = {"pass": 0, "fail": 0, "review_verifier": 1, "unassessed": 0, "gaps": 0,
          "out_of_scope": 2}


def test_coverage_counts_are_published_in_the_fixed_shape(tmp_path):
    store = start(tmp_path)
    send(store, ledger(REVIEW_ROW))
    counts = {"bola": {**COUNTS, "details": [["BOLA_CASE_READ_CONFIRMED", 1]]}}
    decision = settle(store, coverage_counts=counts)
    assert decision["coverage"] == counts
    assert sanitize_output(decision) == decision  # nothing in the body is rewritten for the public
    assert settle(store, coverage_counts=counts) == decision  # idempotent


@pytest.mark.parametrize("counts", [
    {"xss": COUNTS},                                       # undeclared check
    {"bola": {k: v for k, v in COUNTS.items() if k != "gaps"}},
    {"bola": {**COUNTS, "token": 1}},
    {"bola": {**COUNTS, "pass": -1}},
    {"bola": {**COUNTS, "pass": True}},
    {"bola": {**COUNTS, "details": {"BOLA_CASE_READ_CONFIRMED": 1}}},
    {"bola": {**COUNTS, "details": [["/api/accounts/1", 1]]}},
    {"bola": {**COUNTS, "details": [["CODE", "1"]]}},
])
def test_malformed_coverage_counts_are_refused(tmp_path, counts):
    store = start(tmp_path)
    with pytest.raises(ValueError, match="coverage"):
        settle(store, coverage_counts=counts)
    assert store.read("job") is None


# --- 2.8 collect_outputs --------------------------------------------------------------------------


def test_collect_outputs_emits_a_ledger_only_when_the_engine_supplies_one(tmp_path):
    store = start(tmp_path)
    store.collect_outputs("job", CRITERIA, {}, ())
    assert store.receipt_history("job") == []
    with pytest.raises(ValueError, match="without a declared coverage_ledger rule"):
        store.collect_outputs("job", CRITERIA, {}, (), coverage={"coverage_xss": (SCOPE_HASH, [])})
    store.collect_outputs("job", CRITERIA, {}, (),
                          coverage={"coverage_bola": (SCOPE_HASH, [REVIEW_ROW])})
    (receipt,) = store.receipt_history("job")
    assert (receipt["artifact"], receipt["attempt"]) == ("coverage_bola", ATTEMPT)
    assert store.open_receipt("job", 1) == ledger(REVIEW_ROW)
    assert settle(store)["objective_outcome"] == "achieved"


def test_collect_outputs_for_another_scope_than_the_pinned_one_is_void(tmp_path):
    store = start(tmp_path)
    store.collect_outputs("job", CRITERIA, {}, (),
                          coverage={"coverage_bola": ("0" * 64, [REVIEW_ROW])})
    assert stored(store) == b""
    assert settle(store)["unfinished"] == [UNVERIFIED]


def test_non_coverage_criteria_refuse_coverage_arguments(tmp_path):
    store = start(tmp_path, Criteria((TABLE,)))
    with pytest.raises(ValueError, match="without a declared coverage_ledger rule"):
        store.collect_outputs("job", Criteria((TABLE,)), {}, (),
                              coverage={"coverage_bola": (SCOPE_HASH, [])})
    with pytest.raises(ValueError, match="requires a coverage_ledger criterion"):
        settle(store, coverage_counts={})


# --- hashed unit IDs survive the public-output filter (design 6.1, 11절 추정 항목) ----------------

UNIT_KEYS = [
    ["GET", "https://bank.example", "/home/x/{object}", []],
    ["GET", "https://bank.example", "/private/y/{object}", ["sid"]],
    ["GET", "https://bank.example", "/api/accounts/{object}?sid=1&token=abc", ["sid", "token"]],
]


def test_ledger_of_hashed_units_round_trips_byte_for_byte_through_a_detached_copy(tmp_path):
    units = [coverage_unit_id("bola", key) for key in UNIT_KEYS]
    assert units == [  # fixed at input time: sha256 of the canonical key, first 16 hex digits
        "bola_" + hashlib.sha256(canonical(key).encode()).hexdigest()[:16] for key in UNIT_KEYS
    ]
    assert len(set(units)) == 3
    rows = [
        (units[0], "review", "verifier_review", "0f3a9c0e5b7d4e0f8a1b2c3d4e5f6a7b", "call_Ab12"),
        (units[1], "out_of_scope", "", "", ""),
        (units[2], "fail", "", "0f3a9c0e5b7d4e0f8a1b2c3d4e5f6a7b", "toolu_01XyZ"),
    ]
    expected = ledger(*rows)
    assert sanitize_output_text(expected.decode()) == expected.decode()
    store = start(tmp_path)
    store.collect_outputs("job", CRITERIA, {}, (), coverage={"coverage_bola": (SCOPE_HASH, rows)})
    decision = settle(store)
    assert decision["objective_outcome"] == "achieved"
    assert decision["selected"] == {"coverage_bola": digest(expected)}
    # Restore: the closed file alone, opened away from its folder.
    (tmp_path / "restored").mkdir()
    copy = tmp_path / "restored" / NAME
    with closing(sqlite3.connect(store.path)) as db:
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    shutil.copyfile(store.path, copy)
    restored = SettlementStore(copy)
    assert restored.open_receipt("job", 1) == expected
    assert restored.read("job") == decision
    assert restored.receipt_history("job")[0]["sha256"] == digest(expected)


def test_ledger_with_raw_target_paths_as_unit_ids_is_not_archived(tmp_path):
    # The regression of review R2-B0-2: raw keys are either rewritten by the filter or refused
    # by the unit ID format, so the receipt is void either way.
    for index, key in enumerate(UNIT_KEYS):
        (tmp_path / str(index)).mkdir()
        store = start(tmp_path / str(index))
        send(store, ledger((key[2], "out_of_scope", "", "", "")))
        assert stored(store) == b""
        assert settle(store)["unfinished"] == [UNVERIFIED]


# --- 2.6 correction defence (I-1a-4) --------------------------------------------------------------


class _LedgerEngine:
    """Custom engine: optionally files a ledger receipt, never passes any coverage result."""

    def __init__(self, data=None):
        self.data = data

    def run(self, spec, *, run_id, settlement_store, **kwargs):
        if self.data is not None:
            settlement_store.receive(
                run_id, "coverage_bola", origin=run_id, attempt=ATTEMPT,
                sha256=digest(self.data), completed=True, data=self.data,
            )
        return EngineRunResult(run_id, spec, RunLifecycleStatus.COMPLETED,
                               EngineStopReason.PLANNER_COMPLETED, ExplorationState(run_id))


def _managed_run(tmp_path, engine, criteria=CRITERIA, metadata=META):
    manager = RunManager(
        (lambda *_: engine) if isinstance(engine, _LedgerEngine) else engine,
        out_dir=tmp_path, on_run_complete=lambda r, p: (_write_engine_reports(r, p), ""),
    )
    try:
        result = manager.run(
            ObjectiveSpec("offline coverage", criteria=criteria, metadata=metadata),
            run_id="job",
        )
    finally:
        manager.shutdown()
    return _published(result, tmp_path)


def _published(result, tmp_path):
    """The run's exit code with the decision as stored (the in-memory result freezes lists)."""
    store = SettlementStore(tmp_path / "job" / NAME)
    assert json.loads(json.dumps(result.settlement, default=list)) == store.read("job")
    return SimpleNamespace(exit_code=result.exit_code, settlement=store.read("job")), store


def _head_json(path):
    with closing(sqlite3.connect(path)) as db:
        return json.loads(db.execute(
            "SELECT json FROM public_reports JOIN archive ON revision=head WHERE run='job'"
        ).fetchone()[0])


def _publish_complete(path, parent, **fields):
    """Write a complete correction as the ledger writer does, then publish it directly."""
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        (body,) = db.execute("SELECT body FROM decisions WHERE id=?", (parent,)).fetchone()
        decision = json.loads(body)
        decision.pop("unfinished", None)
        decision.update(parent=parent, id=f"forged-{parent}", reason="review",
                        assessment="complete", objective_outcome="achieved")
        decision.update(fields)
        db.execute("INSERT INTO decisions VALUES(?,?,?,?)",
                   (decision["id"], "job", parent, canonical(decision)))
        db.execute("UPDATE runs SET current=? WHERE run='job'", (decision["id"],))
        publish_correction(db, "job", decision)
    return decision


def _strip_unfinished(path, parent):
    """A record that lost its unfinished list and reason: only the receipt check can refuse."""
    with closing(sqlite3.connect(path)) as db, db:
        (revision,) = db.execute("SELECT head FROM archive WHERE run='job'").fetchone()
        doc = _head_json(path)
        for target in (doc["settlement"],):
            target.pop("unfinished", None)
            target["coverage_unfinished"] = []
            target["reason"] = "triage note"
        db.execute("UPDATE public_reports SET json=? WHERE revision=?",
                   (json.dumps(doc), revision))
        body = json.loads(db.execute(
            "SELECT body FROM decisions WHERE id=?", (parent,)).fetchone()[0])
        body.pop("unfinished", None)
        body.update(coverage_unfinished=[], reason="triage note")
        db.execute("UPDATE decisions SET body=? WHERE id=?", (canonical(body), parent))


def _assert_still_incomplete(store, head):
    assert _head_json(store.path) == head
    assert RunDB(store.path).outcome("job")["objective_outcome"] == "incomplete"
    assert RunDB(store.path).result("job").completed is False


def test_preliminary_settlement_without_a_ledger_cannot_be_corrected_to_complete(tmp_path):
    result, store = _managed_run(tmp_path, _LedgerEngine())
    assert result.exit_code == 2
    assert result.settlement["reason"] == "coverage_unfinished"
    assert result.settlement["unfinished"] == [UNVERIFIED]
    head = _head_json(store.path)
    assert head["settlement"] == result.settlement
    with pytest.raises(ValueError, match="unfinished mandatory work"):
        store.correct("job", result.settlement["id"], reason="promote", assessment="complete")
    with pytest.raises(ValueError, match="unfinished mandatory work"):
        _publish_complete(store.path, result.settlement["id"])
    _assert_still_incomplete(store, head)
    # A lawful incomplete note publishes and still cannot be promoted afterwards.
    note = store.correct("job", result.settlement["id"], reason="triage note",
                         assessment="incomplete")["decision"]
    assert note["unfinished"] == [UNVERIFIED]
    with pytest.raises(ValueError, match="unfinished mandatory work"):
        store.correct("job", note["id"], reason="promote", assessment="complete")


def test_receipt_check_alone_refuses_complete_when_the_unfinished_list_is_gone(tmp_path):
    result, store = _managed_run(tmp_path, _LedgerEngine())
    parent = result.settlement["id"]
    _strip_unfinished(store.path, parent)
    head = _head_json(store.path)
    assert "unfinished" not in head["settlement"]
    with pytest.raises(ValueError, match="unverified coverage"):
        store.correct("job", parent, reason="promote", assessment="complete")
    with pytest.raises(ValueError, match="unverified coverage"):
        _publish_complete(store.path, parent)
    assert _head_json(store.path) == head
    assert store.read("job")["id"] == parent


def test_verified_ledger_run_keeps_the_ordinary_correction_path(tmp_path):
    # Paired allow: the ledger is verified and another required artifact is missing, which is
    # the evidence gap an operator may already overrule. Coverage adds no refusal here.
    data = ledger(REVIEW_ROW)
    result, store = _managed_run(tmp_path, _LedgerEngine(data), Criteria((RULE, TABLE)))
    assert result.settlement["validations"] == {"coverage_bola": "valid", "table": "missing"}
    assert result.settlement["reason"] == "required_evidence_unverified"
    assert not result.settlement.get("unfinished")
    decision = store.correct("job", result.settlement["id"], reason="reviewed evidence",
                             assessment="complete")["decision"]
    head = _head_json(store.path)
    assert (head["revision"], head["settlement"]["id"]) == (1, decision["id"])
    assert RunDB(store.path).outcome("job")["objective_outcome"] == "achieved"
    # Same shape without the ledger: refused.
    (tmp_path / "other").mkdir()
    result, store = _managed_run(tmp_path / "other", _LedgerEngine(), Criteria((RULE, TABLE)))
    with pytest.raises(ValueError, match="unfinished mandatory work"):
        store.correct("job", result.settlement["id"], reason="promote", assessment="complete")


def test_verified_ledger_run_achieves_and_publishes_the_same_settlement(tmp_path):
    data = ledger(REVIEW_ROW, (OTHER, "out_of_scope", "", "", ""))
    result, store = _managed_run(tmp_path, _LedgerEngine(data))
    assert result.exit_code == 0
    assert result.settlement["objective_outcome"] == "achieved"
    head = _head_json(store.path)
    assert head["settlement"] == result.settlement
    assert head["objective"]["metadata"]["coverage_scope"] == SCOPE
    assert store.open_receipt("job", 1) == data


def test_correction_of_a_run_without_coverage_rules_is_unchanged(tmp_path):
    result, store = _managed_run(tmp_path, _LedgerEngine(), Criteria((TABLE,)), {})
    assert result.settlement["reason"] == "required_evidence_unverified"
    assert "coverage_unfinished" not in result.settlement
    decision = store.correct("job", result.settlement["id"], reason="reviewed evidence",
                             assessment="complete")["decision"]
    assert decision["objective_outcome"] == "achieved"
    assert _head_json(store.path)["settlement"]["id"] == decision["id"]


# --- 4.1 no input surface turns coverage on -------------------------------------------------------

RULE_JSON = {
    "artifact": "coverage_bola", "kind": "csv", "required": True, "allow_empty": True,
    "columns": list(COVERAGE_COLUMNS), "attempts": [ATTEMPT], "producer": "coverage_ledger",
}
BASE = {
    "schema_version": "experiment-1",
    "name": "job",
    "objective": "Inspect {base_url}",
    "target": {"base_url": "http://127.0.0.1:8080/", "allowed_hosts": ["127.0.0.1:8080"]},
}


def _write(path, doc):
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


@pytest.mark.parametrize("extra,message", [
    ({"criteria": {"rules": [RULE_JSON]}}, COVERAGE_CRITERIA_UNSUPPORTED),
    ({"criteria": {"rules": [{**RULE_JSON, "required": False}]}}, "coverage_ledger requires"),
    # Stage 1b opened `coverage_checks` as the declaration field (tests/test_bola_coverage_*.py);
    # a raw rule or a scope written by hand stays refused.
    ({"metadata": {"coverage_scope": SCOPE}}, "unknown field"),
    ({"coverage_scope": SCOPE}, "unknown field"),
])
def test_experiment_json_cannot_declare_coverage(tmp_path, extra, message):
    with pytest.raises(ConfigError, match=message):
        load_experiment(_write(tmp_path / "e.json", {**BASE, **extra}))
    # Paired allow: the same file without the declaration loads, other criteria included.
    cfg = load_experiment(_write(tmp_path / "ok.json", {
        **BASE, "criteria": {"rules": [{"artifact": "table", "kind": "csv", "columns": ["name"]}]},
    }))
    assert [rule.producer for rule in cfg.criteria.rules] == ["receipt"]


@pytest.mark.parametrize("extra", [
    {"criteria": {"rules": [RULE_JSON]}},
    {"metadata": {"coverage_scope": SCOPE}},
])
def test_ui_job_write_cannot_declare_coverage(tmp_path, extra):
    experiments, providers = tmp_path / "experiments", tmp_path / "providers"
    providers.mkdir()
    payload = {key: BASE[key] for key in ("name", "objective", "target")}
    with pytest.raises(UiJobApiError) as exc:
        save_job(experiments, providers, "job", {**payload, **extra}, create_only=True)
    assert exc.value.status == 400
    assert not (experiments / "job.json").exists()
    save_job(experiments, providers, "job", payload, create_only=True)
    assert [item["job_id"] for item in list_jobs(experiments)] == ["job"]


@pytest.mark.parametrize("payload", [
    {"criteria": {"rules": [RULE_JSON]}},
    {"criteria": {"rules": [RULE_JSON]}, "metadata": {"coverage_scope": '{"bola":{}}'}},
    {"criteria": {"rules": [{**RULE_JSON, "attempts": ["scope:" + "0" * 64]}]},
     "metadata": {"coverage_scope": SCOPE}},
    {"criteria": {"rules": [{**RULE_JSON, "required": False}]},
     "metadata": {"coverage_scope": SCOPE}},
    {"criteria": {"rules": [{**RULE_JSON, "allow_empty": False}]},
     "metadata": {"coverage_scope": SCOPE}},
    {"criteria": {"rules": [{**RULE_JSON, "artifact": "coverage_xss"}]},
     "metadata": {"coverage_scope": '{"xss":{}}'}},
])
@pytest.mark.parametrize("nested", [False, True])
def test_http_run_start_rejects_unbound_or_relaxed_coverage_rules(payload, nested):
    body = {"objective": "Inspect", **payload}
    with pytest.raises(_HttpApiError) as exc:
        _parse_start_run({"spec": body} if nested else body)
    assert (exc.value.status, exc.value.code) == (400, "invalid_request")


@pytest.mark.parametrize("nested", [False, True])
def test_http_run_start_cannot_declare_coverage(nested):
    # Stage 1b: coverage is declared through an experiment's `coverage_checks`, where the tool
    # configuration is checked with it. A bound, well-formed rule over HTTP is refused as well.
    body = {
        "objective": "Inspect", "criteria": {"rules": [RULE_JSON]},
        "metadata": {"coverage_scope": SCOPE},
    }
    with pytest.raises(_HttpApiError) as exc:
        _parse_start_run({"spec": body} if nested else body)
    assert (exc.value.status, exc.value.code) == (400, "invalid_request")
    assert exc.value.message == settlement.COVERAGE_HTTP_UNSUPPORTED
    # Paired allow: the same request without the declaration starts.
    spec, _, _ = _parse_start_run({"objective": "Inspect"})
    assert spec.criteria.rules == ()


def test_declared_coverage_run_without_work_ends_incomplete_and_resists_correction(tmp_path):
    # A declared objective whose run does no discovery and no case: the engine's ledger holds
    # only gaps, so the real engine run ends incomplete whatever the planner reports.
    spec = ObjectiveSpec(
        "Inspect", criteria=Criteria((RULE,)), metadata={"coverage_scope": SCOPE},
    )
    assert spec.criteria.rules == (RULE,)
    planner = FakePlanner([
        _continue(_task("fetch")),
        # The engine turns the first completion into another round while the ledger is open
        # and accepts the second one, which brings no progress.
        PlannerDecision(2, PlannerAction.COMPLETE, "all done", proposed_outcome="achieved"),
        PlannerDecision(3, PlannerAction.COMPLETE, "all done", proposed_outcome="achieved"),
    ])
    # A declared ledger needs positive evidence of bola_idor: expose the planner's snapshot.
    planner.snapshot = load_snapshot()
    manager = RunManager(
        ExplorationEngine(planner, FakeWorker()), out_dir=tmp_path,
        on_run_complete=lambda r, p: (_write_engine_reports(r, p), ""),
    )
    try:
        result = manager.run(spec, run_id="job")
    finally:
        manager.shutdown()
    result, store = _published(result, tmp_path)
    assert result.exit_code == 2
    assert result.settlement["validations"] == {"coverage_bola": "invalid"}
    assert (result.settlement["reason"], result.settlement["objective_outcome"]) == (
        "coverage_unfinished", "incomplete")
    # Stage 1b: the engine issues the ledger it computed. Its gap rows keep the receipt open.
    assert result.settlement["unfinished"] == [
        "bola:gap_accounts", "bola:gap_discovery_not_run",
    ]
    assert [item["artifact"] for item in store.receipt_history("job")] == ["coverage_bola"]
    head = _head_json(store.path)
    assert head["settlement"] == result.settlement
    with pytest.raises(ValueError, match="unfinished mandatory work"):
        store.correct("job", result.settlement["id"], reason="promote", assessment="complete")
    with pytest.raises(ValueError, match="unfinished mandatory work"):
        _publish_complete(store.path, result.settlement["id"])
    _assert_still_incomplete(store, head)


# --- runs without the rule settle to the bytes they settled to before -----------------------------

CSV = b"name\nAda\n"
VERIFIER = Rule(
    settlement.FILE_DOWNLOAD_VERIFICATION_ARTIFACT, "csv",
    columns=settlement.FILE_DOWNLOAD_VERIFICATION_COLUMNS, producer="file_download_verifier",
)
# sha256 of the canonical decision body, recorded from the tree before this stage was added
# (HEAD 83a4985 + the uncommitted required_work changes) with the same inputs.
GOLDEN = [
    (Criteria((TABLE,)), True, {},
     "d09cfa7de4e08f73816695547ab772d66cc1936b164f1fc0e4a31e8c3ab65c44"),
    (Criteria((TABLE,)), True, {"coverage_unfinished": ("bola-candidate-cap:worker",)},
     "95ce64bfb40dbe8326c1694f29bdb8c1b2b1251b1a986005ce386a9e8927bcce"),
    (Criteria((VERIFIER,)), False, {"file_download_unfinished": ("w1",)},
     "c0f838e7602c4abc0e1ea499b009f269340db7d686c143740f32a5c458421375"),
    (Criteria((TABLE,)), False, {},
     "ceddcf4f6192606b5149cba458f91b6ac81b3ea29b1232fd2433b6d60d38231a"),
    (Criteria(), False, {},
     "9d62a173fec2eb8341db73c7317f547ac516312512060b3075ab6c3a2f450629"),
    (Criteria((TABLE,)), True, {"unfinished": ("delivery",), "coverage_unfinished": ("x",)},
     "05dcb98f2e07c91aa7356bca8c5e0baa43110ac435cceded7130dd60c4d706cf"),
]
LEGACY_KEYS = {
    "assessment", "criteria_hash", "cutoff", "id", "objective_outcome", "reason", "receipts",
    "run", "selected", "status", "stop_reason", "validations", "version",
}


@pytest.mark.parametrize("criteria,with_receipt,kwargs,expected", GOLDEN)
def test_decisions_without_coverage_rules_are_byte_identical(
    tmp_path, criteria, with_receipt, kwargs, expected,
):
    store = start(tmp_path, criteria)
    if with_receipt:
        send(store, CSV, artifact="table", attempt="worker-table")
    decision = settle(store, **kwargs)
    assert hashlib.sha256(canonical(decision).encode()).hexdigest() == expected
    assert set(decision) - {"unfinished"} == LEGACY_KEYS
    assert store.read("job") == decision


def test_record_written_before_this_stage_still_reads_and_corrects(tmp_path):
    # A decision body in the old shape (no coverage keys) under a run without coverage rules.
    result, store = _managed_run(tmp_path, _LedgerEngine(), Criteria((TABLE,)), {})
    assert set(result.settlement) == LEGACY_KEYS
    assert RunDB(store.path).outcome("job")["objective_outcome"] == "incomplete"
    note = store.correct("job", result.settlement["id"], reason="note",
                         assessment="incomplete")["decision"]
    assert store.read("job") == note
    assert _head_json(store.path)["settlement"]["id"] == note["id"]


def test_coverage_run_cannot_forge_ledger_verdicts_in_an_incomplete_correction(tmp_path):
    # Q3 review B-1 (neon) for the coverage producer: the unfinished list already blocked the
    # later complete correction, but a direct incomplete correction could still publish the
    # ledger as valid. It is refused now, and a record that lost its unfinished list is still
    # judged on its first settlement.
    result, store = _managed_run(tmp_path, _LedgerEngine())
    parent = result.settlement["id"]
    head = _head_json(store.path)
    forged = dict(
        validations={**result.settlement["validations"], "coverage_bola": "valid"},
        selected={**result.settlement["selected"], "coverage_bola": "0" * 64},
    )
    with pytest.raises(ValueError, match="correction validations differs from its parent"):
        _publish_complete(store.path, parent, assessment="incomplete",
                          objective_outcome="incomplete",
                          unfinished=list(result.settlement["unfinished"]), **forged)
    _assert_still_incomplete(store, head)
    assert store.read("job")["id"] == parent
