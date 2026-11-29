"""Acceptance at the closed SQLite archive boundary; no workers or external endpoints."""

import json
import shutil
import sqlite3
from contextlib import closing
from copy import deepcopy
from hashlib import sha256

import pytest
from test_run_db_cli import cli
from test_run_db_cli import snapshot as file_snapshot

from base_harness.errors import RevisionReadError
from base_harness.report import retrospective_accounting as accounting
from base_harness.report.exporter import render_report_json
from base_harness.report.reporter import REPORT_REVISION_SCHEMA_VERSION
from base_harness.run_db import SCHEMA, VERSION, RunDB
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    ExplorationState,
    ObjectiveSpec,
    RunLifecycleStatus,
)

RUN = "synthetic-run"
RECEIPT = "Terminal accounting summary"
FINAL = "settled_artifacts_complete_scope_negative_unestablished"
INCOMPLETE = "incomplete_settlement_or_not_derivable_accounting"
UNSPECIFIED = "incomplete_criteria_unspecified"
INTEGRITY = "settlement_integrity_error"
UNKNOWN = "not_recorded_in_summary_receipt_or_ambiguous_archive"
NO_FINDING = "no_confirmed_finding_scope_completion_unestablished"
UNARCHIVED = "findings_not_archived_not_a_negative_result"


def decision(identifier="dec-01", *, reason="verified", **fields):
    achieved = reason == "verified"
    return {
        "id": identifier, "run": RUN, "reason": reason, "status": "completed",
        "assessment": "complete" if achieved else "incomplete",
        "objective_outcome": "achieved" if achieved else "incomplete",
        **fields,
    }


def report(settlement, revision=0):
    """Use the existing full exporter for rev-0, and its documented rev-N shape."""
    result = EngineRunResult(
        RUN, ObjectiveSpec("Review synthetic records"), RunLifecycleStatus.COMPLETED,
        EngineStopReason.PLANNER_COMPLETED, ExplorationState(run_id=RUN),
        settlement=settlement,
    )
    doc = json.loads(render_report_json(result))
    if revision:
        doc["schema_version"] = REPORT_REVISION_SCHEMA_VERSION
        doc["revision"] = revision
        doc.pop("worker_summaries")
        doc.pop("exports")
    return doc


def set_bounds(doc):
    doc["objective"]["scope"]["allowed_hosts"] = ["synth.example.test"]


def receipt(doc):
    return {
        key: doc[key] for key in (
            "run_id", "schema_version", "objective_outcome", "settlement",
            "vulnerabilities", "evidence_snapshots",
        )
    } | {"state": {"run_id": RUN}}


def with_worker(doc, *activities):
    state = doc["state"]
    summary = {
        "worker_run_id": "worker-a", "intent_id": "intent-a", "round_index": 1,
        "tool_calls": len(activities), "tool_activities": list(activities),
        "stop_reason": "completed", "steps": len(activities), "transaction_ids": [],
    }
    state.update({
        "summaries": [summary], "intents_executed": 1, "steps_used": len(activities),
        "tool_calls_used": len(activities), "round_index": 1,
    })
    if "worker_summaries" in doc:
        doc["worker_summaries"]["intent-a"] = {
            "worker_run_id": "worker-a", "intent_id": "intent-a", "summary": summary,
            "tool_calls": len(activities), "steps": len(activities),
        }
    return summary


def activity(call_id, tool_name="http_request", **fields):
    return {"call_id": call_id, "tool_name": tool_name, "status": "ok",
            "preview": "", "target": "", **fields}


def finding(verdict, *, refs=(), snapshot_ids=(), **fields):
    return {
        "run_id": RUN, "worker_run_id": "worker-a", "intent_id": "intent-a",
        "vulnerability_id": "vuln-fixture", "snapshot_ids": list(snapshot_ids),
        "finding": {
            "check": "fixture-check", "target": "https://synth.example.test/widgets",
            "verdict": verdict, "reason_code": "", "rationale": "", "limitations": [],
            "evidence": [{"call_id": call, "field": "", "quote": ""} for call in refs],
            **fields,
        },
    }


def snapshot(call_id, *, bound=None):
    return {
        "run_id": RUN, "worker_run_id": "worker-a", "intent_id": "intent-a",
        "snapshot_id": "snap-" + call_id, "transaction_id": call_id if bound else "",
        "masked_transaction": bound or {},
    }


def encoded(doc):
    # Keep noncanonical whitespace so a reserialization cannot happen to match the hash.
    return (" \n" + json.dumps(doc, indent=3, ensure_ascii=False) + "\n ").encode()


@pytest.fixture
def archive(tmp_path):
    def make(reports, decisions=(), *, current="dec-01", notes=None):
        source = tmp_path / "writer" / "run.sqlite3"
        source.parent.mkdir()
        destination = tmp_path / "detached" / "archive.sqlite3"
        destination.parent.mkdir()
        bodies = {number: doc if isinstance(doc, bytes) else encoded(doc)
                  for number, doc in reports.items()}
        decision_bytes = {
            d["id"]: encoded(d) for d in decisions
        } if not isinstance(decisions, dict) else decisions
        with closing(sqlite3.connect(source)) as db, db:
            db.executescript(SCHEMA + """
                CREATE TABLE runs (run TEXT PRIMARY KEY, current TEXT);
                CREATE TABLE decisions (id TEXT PRIMARY KEY, run TEXT, parent TEXT, body TEXT);
            """)
            db.execute("INSERT INTO archive(singleton,run,version,head) VALUES(1,?,?,?)",
                       (RUN, VERSION, max(reports)))
            db.execute("INSERT INTO runs VALUES(?,?)", (RUN, current))
            db.executemany("INSERT INTO decisions VALUES(?,?,?,?)",
                           [(key, RUN, "", value.decode()) for key, value in decision_bytes.items()])
            for number, data in bodies.items():
                meta = json.dumps({"run_id": RUN, "revision": number,
                                   "note": (notes or {}).get(number, "")})
                db.execute("INSERT INTO public_reports VALUES(?,?,?,?)",
                           (number, meta, data, f"# Published revision {number}\n".encode()))
        shutil.copyfile(source, destination)
        assert source.read_bytes() == destination.read_bytes()
        source.unlink()
        source.parent.rmdir()
        return destination, bodies, decision_bytes
    return make


def read_view(path, revision=0):
    return accounting.load_retrospective_accounting(path, RUN, revision)["retrospective_accounting_view"]


@pytest.mark.parametrize("with_activity", [False, True], ids=["G1-b", "G1-a"])
def test_complete_report_gives_observed_zero_not_a_negative(archive, with_activity):
    d = decision()
    doc = report(d)
    if with_activity:
        with_worker(doc, activity("one"), activity("two"))
    path, _, _ = archive({0: doc}, [d])
    view = read_view(path)
    assert view["archive_shape_status"] == "complete_full_report"
    assert view["positive_finding_status"] == "no_findings_recorded"
    assert view["verdict_counts"] == {"PASS": 0, "REVIEW": 0, "FAIL": 0}
    auth = view["authentication_accounting"]
    assert auth["auth_exploration_state"] == "no_login_attempted"
    assert auth["browser_login_attempts"]["value"] == 0
    assert auth["browser_login_attempts"]["status"] == "observed"
    assert view["completeness_and_accounting_status"] == FINAL
    assert view["conclusion_basis"] == NO_FINDING
    assert view["is_scope_wide_negative_result"] is False


@pytest.mark.parametrize("variant,shape,trigger,reason,revision", [
    ("receipt", "summary_receipt_only", "archive_shape:summary_receipt", "verified", 0),
    ("receipt", "summary_receipt_only", "archive_shape:summary_receipt", "criteria_unspecified", 0),
    ("note", "summary_receipt_only", "archive_shape:summary_receipt", "verified", 0),
    ("empty", "ambiguous_or_partial_archive", "archive_shape:ambiguous_or_incomplete", "verified", 0),
    ("workers", "ambiguous_or_partial_archive", "archive_shape:ambiguous_or_incomplete", "verified", 0),
    ("missing", "missing_baseline_rev0", "baseline_rev0_missing", "verified", 1),
], ids=["G2", "G2-unspecified", "G2-note-only", "G3", "G3-worker-mismatch", "missing-rev0"])
def test_gate_prevents_unrecorded_zero(archive, variant, shape, trigger, reason, revision):
    d = decision(reason=reason)
    doc = report(d, revision)
    if variant == "receipt":
        doc = receipt(doc)
    elif variant == "empty":
        doc["state"].update(intents_executed=2, tool_calls_used=8)
    elif variant == "workers":
        with_worker(doc, activity("one"))
        doc["worker_summaries"] = {}
    path, _, _ = archive({revision: doc}, [d], notes={0: RECEIPT} if variant == "note" else {})
    view = read_view(path, revision)
    assert view["archive_shape_status"] == shape
    assert view["positive_finding_status"] == "findings_not_archived"
    assert view["verdict_counts"] is None
    assert view["conclusion_basis"] == UNARCHIVED
    assert view["completeness_and_accounting_status"] == (
        UNSPECIFIED if reason == "criteria_unspecified" else INCOMPLETE
    )
    triggers = view["completeness_triggers"]
    assert triggers == sorted(triggers) and trigger in triggers
    if reason == "criteria_unspecified":
        assert "settlement_reason:criteria_unspecified" in triggers
    assert view["authentication_accounting"]["auth_exploration_state"] == UNKNOWN
    assert view["authentication_accounting"]["by_worker_run_id"] is None
    for block in ("authentication_accounting", "attempt_accounting", "transaction_accounting",
                  "endpoint_path_accounting"):
        fields = list(envelopes(view[block]))
        assert fields and all(value is None and status == "not_recorded" for value, status in fields)
    assert view["is_scope_wide_negative_result"] is False


@pytest.mark.parametrize("variant,expected_status,expected_value,expected_reason", [
    ("known", None, None, None),
    ("safe", "observed", "invalid handler return type", None),
    ("missing", "not_recorded", None, "public_preview_missing"),
    ("blank", "not_recorded", None, "public_preview_missing"),
    ("non-text", "not_recorded", None, "public_preview_missing"),
    ("sensitive", "not_derivable", None, "no_safe_public_preview_text"),
    ("opaque", "not_derivable", None, "no_safe_public_preview_text"),
    ("safe-prefix", "observed", "invalid handler return type", None),
])
def test_archived_auth_diagnostics(
    archive, variant, expected_status, expected_value, expected_reason
):
    d = decision()
    doc = report(d)
    set_bounds(doc)
    call_id = "opaque-fixture-id" if variant == "opaque" else "call-diagnostic"
    unknown = activity(call_id, "browser_login", status="error")
    previews = {
        "safe": "invalid handler return type: NoneType",
        "blank": "  ",
        "non-text": {"preview": "invalid handler return type: NoneType"},
        "sensitive": "password=fixture-password\nAuthorization: Bearer fixture-token",
        "opaque": "Unexpected tool response: arbitrary-opaque-fixture",
        "safe-prefix": "invalid handler return type: arbitrary-opaque-fixture",
    }
    if variant == "missing":
        del unknown["preview"]
    elif variant != "known":
        unknown["preview"] = previews[variant]
    activities = [
        activity("call-known", "browser_login", status="error",
                 preview="Browser login failed at form_submission: selector not found"),
        activity("call-success", "browser_login"),
    ]
    if variant != "known":
        activities.append(unknown)
    with_worker(doc, *activities)
    path, bodies, _ = archive({0: doc}, [d])
    before = path.read_bytes()

    view = read_view(path)
    auth = view["authentication_accounting"]
    assert auth["auth_exploration_state"] == "succeeded_after_prior_failure"
    assert auth["has_any_login_success"] and auth["has_any_login_failure"]
    assert auth["browser_login_failure_count"]["value"] == 1
    assert auth["browser_login_error_count"]["value"] == len(activities) - 1
    assert auth["unclassified_non_ok_count"]["value"] == len(activities) - 2
    records = auth["by_worker_run_id"]["worker-a"]["unclassified_non_ok_calls"]
    assert records["status"] == "observed"
    if variant == "known":
        assert records["value"] == []
        assert view["completeness_and_accounting_status"] == FINAL
        assert view["completeness_triggers"] == []
    else:
        record, = records["value"]
        assert record["call_id_sha256"] == sha256(call_id.encode()).hexdigest()
        assert record["tool_status"] == "error"
        assert "cause could not be classified" in record["message"].lower()
        detail = record["public_error_detail"]
        assert (detail["status"], detail["value"]) == (expected_status, expected_value)
        assert detail.get("reason") == expected_reason
        assert detail["source"] == "state.summaries.tool_activities.preview"
        assert view["completeness_and_accounting_status"] == INCOMPLETE
        assert view["completeness_triggers"] == ["auth:unclassified_non_ok"]
    output = json.dumps(view)
    for withheld in (
        "fixture-password", "fixture-token", "arbitrary-opaque-fixture", "opaque-fixture-id",
        "selector not found", "invalid credentials",
    ):
        assert withheld not in output
    assert view["provenance"]["input_revision_binding"]["baseline_rev0_json_sha256"] == (
        sha256(bodies[0]).hexdigest()
    )
    assert view["provenance"]["input_revision_binding"]["evaluated_json_sha256"] == (
        sha256(bodies[0]).hexdigest()
    )
    assert path.read_bytes() == before


def envelopes(node):
    if isinstance(node, dict):
        if {"value", "status"} <= node.keys():
            yield node["value"], node["status"]
        else:
            for value in node.values():
                yield from envelopes(value)


def test_activity_fallback_keeps_recorded_fail(archive):
    d = decision()
    doc = report(d)
    worker = with_worker(doc)
    worker["tool_calls"] = 1
    doc["state"]["tool_calls_used"] = 1
    doc["worker_summaries"]["intent-a"]["tool_calls"] = 1
    doc["vulnerabilities"] = [finding("FAIL")]
    path, _, _ = archive({0: doc}, [d])
    view = read_view(path)
    assert view["archive_shape_status"] == "ambiguous_or_partial_archive"
    assert view["ambiguous_reason"] == "worker_summary_fallback_without_tool_activities"
    assert view["verdict_counts"]["FAIL"] == 1
    assert view["positive_finding_status"] == "confirmed_vulnerability_present"
    assert view["authentication_accounting"]["auth_exploration_state"] == UNKNOWN
    assert view["conclusion_basis"] == "confirmed_vulnerability_present_with_incomplete_scope_or_accounting"


@pytest.mark.parametrize("mode,expected", [
    ("match", FINAL), ("mismatch", INTEGRITY), ("missing_row", INTEGRITY),
    ("missing_settlement", INTEGRITY), ("missing_id", INTEGRITY), ("corrupt_body", INTEGRITY),
], ids=["X3-match-allow", "X3-mismatch-deny", "5B-missing-row",
        "5B-missing-settlement", "5B-missing-id", "5B-corrupt-body"])
def test_exact_decision_binding_and_masking(archive, mode, expected):
    d = decision(extra={"authorization": "synthetic-secret"})
    doc = report(d)
    assert doc["settlement"]["extra"]["authorization"] == "[masked]"
    decisions = [d]
    if mode == "mismatch":
        decisions = [d | {"reason": "a different archived decision"}]
    elif mode == "missing_row":
        decisions = []
    elif mode == "missing_settlement":
        doc.pop("settlement")
    elif mode == "missing_id":
        doc["settlement"].pop("id")
    elif mode == "corrupt_body":
        decisions = {"dec-01": b"{broken"}
    path, _, decision_bytes = archive({0: doc}, decisions)
    view = read_view(path)
    p = view["provenance"]["settlement_provenance"]
    assert view["completeness_and_accounting_status"] == expected
    assert p["matches_embedded_settlement"] is (mode == "match")
    assert p["embedded_decision_body_sha256"] == (
        sha256(decision_bytes["dec-01"]).hexdigest()
        if mode in {"match", "mismatch", "corrupt_body"} else None
    )
    assert "synthetic-secret" not in json.dumps(view)


def test_correction_does_not_replace_archived_bytes_or_decision(archive, monkeypatch):
    d0, d1, corrected = decision("dec-00"), decision(reason="criteria_unspecified"), decision("dec-02")
    doc0, doc1, doc2 = report(d0), report(d1, 1), report(corrected, 2)
    path, bodies, decision_bytes = archive({0: doc0, 1: doc1, 2: doc2}, [d0, d1, corrected],
                                         current="dec-02")
    before = path.read_bytes()

    def forbidden(*args, **kwargs):
        pytest.fail("read-only view must not use RunDB.result or publish")

    monkeypatch.setattr(RunDB, "result", forbidden)
    monkeypatch.setattr(RunDB, "publish", forbidden)
    connect = sqlite3.connect
    connections = []
    reads = set()

    def read_only_connection(database, **kwargs):
        assert database.endswith("?mode=ro&immutable=1")
        db = connect(database, **kwargs)
        connections.append(db)

        def audit(action, table, column, *_):
            if action == sqlite3.SQLITE_READ:
                reads.add((table, column))
            return sqlite3.SQLITE_OK

        db.set_authorizer(audit)
        return db

    monkeypatch.setattr(sqlite3, "connect", read_only_connection)
    view = read_view(path, 1)
    assert view["provenance"] == {
        "read_only_mode": "archived_revision_bytes_only",
        "input_revision_binding": {
            "evaluated_revision": 1, "evaluated_json_sha256": sha256(bodies[1]).hexdigest(),
            "baseline_rev0_json_sha256": sha256(bodies[0]).hexdigest(),
        },
        "settlement_provenance": {
            "settlement_reexecuted": False, "embedded_decision_id": "dec-01",
            "embedded_decision_body_sha256": sha256(decision_bytes["dec-01"]).hexdigest(),
            "matches_embedded_settlement": True, "run_head_current_decision_id": "dec-02",
            "superseded_by_later_decision": True,
        },
    }
    assert view["completeness_and_accounting_status"] == UNSPECIFIED
    assert len(connections) == 1
    assert ("decisions", "body") in reads
    assert ("public_reports", "json") in reads
    assert ("public_reports", "markdown") not in reads
    assert {table for table, _ in reads} <= {
        "archive", "public_reports", "decisions", "runs", "pragma_table_list", "sqlite_master",
    }
    assert path.read_bytes() == before
    assert list(path.parent.iterdir()) == [path]
    with closing(connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        assert dict(db.execute("SELECT revision,json FROM public_reports")) == bodies
        assert dict(db.execute("SELECT id,CAST(body AS BLOB) FROM decisions")) == decision_bytes
        assert db.execute("SELECT head FROM archive").fetchone() == (2,)


def test_criteria_and_original_unbound_triggers_coexist(archive):
    d = decision(reason="criteria_unspecified")
    doc = report(d)
    set_bounds(doc)
    with_worker(doc)
    doc["vulnerabilities"] = [finding("REVIEW", refs=["one"], snapshot_ids=["snap-one"])]
    doc["evidence_snapshots"] = [snapshot("one")]
    path, _, _ = archive({0: doc}, [d])
    view = read_view(path)
    assert view["completeness_and_accounting_status"] == UNSPECIFIED
    assert view["completeness_triggers"] == [
        "original_unbound_citations:1", "settlement_reason:criteria_unspecified",
    ]
    assert view["citation_accounting"]["original_citations"]["original_unbound_citations_count"] == 1


@pytest.mark.parametrize("bounded", [False, True], ids=["missing-bounds", "declared-bounds"])
def test_observed_endpoint_scope_requires_archived_bounds(archive, bounded):
    d = decision()
    doc = report(d)
    doc["state"]["assets"] = [{"kind": "url", "value": "https://synth.example.test/widgets"}]
    if bounded:
        set_bounds(doc)
    path, _, _ = archive({0: doc}, [d])
    view = read_view(path)
    assert view["archive_shape_status"] == "complete_full_report"
    metric = view["endpoint_path_accounting"]["observed_in_scope_endpoint_paths_count"]
    assert (metric["value"], metric["status"]) == (
        (1, "observed") if bounded else (None, "not_derivable")
    )
    assert view["completeness_and_accounting_status"] == (FINAL if bounded else INCOMPLETE)
    assert view["is_scope_wide_negative_result"] is False


def add_evidence(doc, n, *, verdict="REVIEW"):
    # Inert, archived evidence shapes. No probe generator or executable verifier is used.
    host_path = "https://synth.example.test/widgets"
    set_bounds(doc)
    calls = [f"sample-{i}" for i in range(n)]
    row = with_worker(doc, *(activity(call) for call in calls),
                      activity("record-only", "report_finding", preview="synthetic author note"))
    row["transaction_ids"] = calls
    snaps = [snapshot(call, bound={
        "request": {
            "method": "GET", "url": host_path + "?q=" + ("label%27" if i % 3 == 1 else "label"),
            "headers": [], "body": {"text": ""},
        },
        "execution": {"error": None},
        "response": {
            "status": 200, "headers": [{"name": "cache-control", "value": "no-store"}],
            "body": {"truncated": False, "text": '{"items":["synthetic-body-do-not-copy"]}'},
        },
    }) for i, call in enumerate(calls)]
    f = finding(
        verdict, refs=calls, snapshot_ids=[s["snapshot_id"] for s in snaps],
        target=host_path + "?q=label", check="sqli",
        reason_code="INCOMPLETE_TEST" if verdict == "REVIEW" else "",
        rationale="정상 업무 기준에 비어 있지 않은 rows 필요" if n == 9 else "",
        limitations=["GET query / SQLite JSON rows / single-quote error + input validation / 3 sets"],
    )
    doc["vulnerabilities"] = [f]
    doc["evidence_snapshots"] = snaps


@pytest.mark.parametrize("profile", [True, False], ids=["X1-spoofed", "X1-unmatched"])
def test_offline_shape_is_not_producer_attribution(archive, profile):
    d = decision()
    doc = report(d)
    add_evidence(doc, 9)
    if not profile:
        doc["vulnerabilities"][0]["finding"]["limitations"] = []
    path, _, _ = archive({0: doc}, [d])
    view = read_view(path)
    (row,) = view["findings_classification"]
    assert row["evidence_shape_diagnosis"] == (
        "incompatible_response_contract_missing_rows" if profile
        else "unmatched_or_non_profile_review_shape"
    )
    assert row["snapshot_consistency"] == "verified_consistent"
    assert row["producer_attribution"]["status"] == "unknown"
    assert "optional_ordinal_producer_hint" not in row
    if profile:
        assert "producer=unknown" in row["display_summary"]
    assert "report_finding" not in json.dumps(row)
    assert "synthetic-body-do-not-copy" not in json.dumps(view)


@pytest.mark.parametrize("verdict,reason,conclusion", [
    ("PASS", "verified", "candidate_scoped_pass_with_incomplete_or_unverified_scope"),
    ("FAIL", "criteria_unspecified", "confirmed_vulnerability_present_with_incomplete_scope_or_accounting"),
    ("FAIL", "verified", "confirmed_vulnerability_present_with_settlement_integrity_error"),
], ids=["6A", "6B-ii", "FAIL-missing-decision"])
def test_pass_is_candidate_scoped_and_fail_remains_visible(archive, verdict, reason, conclusion):
    d = decision(reason=reason)
    doc = report(d)
    add_evidence(doc, 1, verdict=verdict)
    summaries = doc["state"]["summaries"]
    summaries[0]["tool_activities"][-1] = activity("login", "browser_login")
    missing_decision = conclusion == "confirmed_vulnerability_present_with_settlement_integrity_error"
    path, _, _ = archive({0: doc}, [] if missing_decision else [d])
    view = read_view(path)
    assert view["conclusion_basis"] == conclusion
    assert view["positive_finding_status"] == (
        "confirmed_vulnerability_present" if verdict == "FAIL" else "candidate_scoped_pass_only"
    )
    if verdict == "PASS":
        assert view["completeness_and_accounting_status"] == FINAL
        assert view["authentication_accounting"]["auth_exploration_state"] == "succeeded_without_failures"
    assert view["is_scope_wide_negative_result"] is False


def test_rev0_evidence_shape_survives_accepted_binding_and_later_enrichment(archive):
    d = decision()
    base = report(d)
    full = report(d)
    add_evidence(base, 8)
    add_evidence(full, 10)
    base["evidence_snapshots"][0].update(call_id="sample-0", transaction_id="", masked_transaction={})
    current = deepcopy(base)
    current.update(schema_version=REPORT_REVISION_SCHEMA_VERSION, revision=1)
    current.pop("worker_summaries")
    current.pop("exports")
    resolved = full["evidence_snapshots"][0]
    resolved["snapshot_id"] = "resolved-copy"
    resolved["masked_transaction"]["reference"] = {
        "source_worker_run_id": "other-synthetic-worker", "source_transaction_id": "origin",
    }
    current["evidence_snapshots"] += [resolved, *full["evidence_snapshots"][8:]]
    current["binding_outcomes"] = [{
        "run_id": RUN, "worker_run_id": "worker-a", "intent_id": "intent-a",
        "vulnerability_id": "vuln-fixture", "transaction_id": "sample-0",
        "accepted": True, "snapshot_id": "resolved-copy",
    }]
    new_record = current["vulnerabilities"][0]
    new_record["snapshot_ids"] += ["snap-sample-8", "snap-sample-9"]
    new_record["finding"]["evidence"] += full["vulnerabilities"][0]["finding"]["evidence"][8:]
    new_record["finding"].update(target="https://synth.example.test/other?ignored=1", limitations=[])
    path, bodies, _ = archive({0: base, 1: current}, [d])
    before = path.read_bytes()
    view0, view1 = read_view(path), read_view(path, 1)
    original0 = view0["citation_accounting"]["original_citations"]
    original1 = view1["citation_accounting"]["original_citations"]
    assert original0["original_unbound_citations_count"] == 1
    assert original0["original_cited_reference_copy_transactions_unique"]["status"] == "not_derivable"
    assert original1 == {
        "original_evidence_refs_count": 8, "original_unbound_citations_count": 0,
        "resolved_by_later_revision_count": 1,
        "original_cited_reference_copy_transactions_unique": {"value": 1, "status": "observed"},
    }
    assert view1["citation_accounting"]["later_enrichment"]["auto_or_explicit_added_evidence_refs_count"] == 2
    (row,) = view1["findings_classification"]
    assert row["evidence_shape_diagnosis"] == "sample_count_shortfall"
    assert row["candidate_key"] == "sqli|GET|https://synth.example.test/widgets|param:q"
    assert view1["provenance"]["input_revision_binding"]["baseline_rev0_json_sha256"] == sha256(
        bodies[0]
    ).hexdigest()
    assert path.read_bytes() == before


@pytest.mark.parametrize("variant", [
    "worker-and-planner", "planner-only", "unexplained-worker-call", "invalid-planner-count",
])
def test_archived_planner_totals_are_separate_from_worker_observations(archive, variant):
    d = decision()
    doc = report(d)
    if variant == "worker-and-planner":
        add_evidence(doc, 1)
    state = doc["state"]
    state["steps_used"] += 2
    state["tool_calls_used"] += 1
    state["planner_steps_used"] = 2
    state["planner_tool_calls_used"] = {
        "unexplained-worker-call": 0, "invalid-planner-count": True,
    }.get(variant, 1)
    path, _, _ = archive({0: doc}, [d])
    before = path.read_bytes()
    view = read_view(path)
    complete = variant in {"worker-and-planner", "planner-only"}
    assert view["archive_shape_status"] == (
        "complete_full_report" if complete else "ambiguous_or_partial_archive"
    )
    assert view["positive_finding_status"] == {
        "worker-and-planner": "unconfirmed_review_findings_only",
        "planner-only": "no_findings_recorded",
    }.get(variant, "findings_not_archived")
    if variant == "worker-and-planner":
        assert view["verdict_counts"]["REVIEW"] == 1
    elif variant == "planner-only":
        assert view["completeness_and_accounting_status"] == FINAL
    attempts = view["attempt_accounting"]["total_tool_attempts_count"]
    assert (attempts["value"], attempts["status"]) == (
        (2 if variant == "worker-and-planner" else 0, "observed") if complete
        else (None, "not_recorded")
    )
    assert path.read_bytes() == before


@pytest.mark.parametrize("kind,expected", [
    ("parameter-not-archived", "not_derivable_from_public_record"),
    ("invalid-for-every-parameter", "baseline_url_or_parameter_invalid"),
    ("rows-control", "incompatible_response_contract_missing_rows"),
    ("nonempty-whitespace-value", "incompatible_response_contract_missing_rows"),
])
def test_baseline_rationale_does_not_turn_into_a_rows_diagnosis(archive, kind, expected):
    d = decision()
    doc = report(d)
    add_evidence(doc, 9)
    f = doc["vulnerabilities"][0]["finding"]
    if kind in {"parameter-not-archived", "invalid-for-every-parameter"}:
        f["rationale"] = "baseline URL needs exactly one nonempty parameter and no fragment"
    if kind == "invalid-for-every-parameter":
        f["target"] = "https://synth.example.test/widgets?q="
    if kind == "nonempty-whitespace-value":
        f["target"] = f["target"].replace("q=label", "q=%20")
        for snap in doc["evidence_snapshots"]:
            req = snap["masked_transaction"]["request"]
            req["url"] = req["url"].replace("q=label", "q=%20")
    path, _, _ = archive({0: doc}, [d])
    (row,) = read_view(path)["findings_classification"]
    assert row["evidence_shape_diagnosis"] == expected
    assert row["snapshot_consistency"] == (
        expected if kind == "parameter-not-archived" else "verified_consistent"
    )


@pytest.mark.parametrize("first,second,expected", [
    ("missing", "request-conflict", "missing_error_or_truncated_http_response"),
    ("request-conflict", "missing", "record_evidence_inconsistent"),
    ("unknown", "missing", "not_derivable_from_public_record"),
    ("missing", "unknown-request", "missing_error_or_truncated_http_response"),
    ("missing-and-conflict", "ok", "record_evidence_inconsistent"),
    ("non-object", "missing", "non_json_or_non_object_response"),
])
def test_archived_original_citation_order_preserves_first_classifiable_condition(
    archive, first, second, expected
):
    d = decision()
    doc = report(d)
    add_evidence(doc, 9)
    doc["vulnerabilities"][0]["finding"].update(reason_code="NOT_OBSERVABLE", rationale="")
    transactions = [s["masked_transaction"] for s in doc["evidence_snapshots"]]
    for tx, shape in [(transactions[0], first), (transactions[4], second)]:
        if shape in {"missing", "missing-and-conflict"}:
            tx["response"] = None
        if shape in {"request-conflict", "missing-and-conflict"}:
            tx["request"]["method"] = "POST"
        if shape == "unknown":
            del tx["response"]
        if shape == "unknown-request":
            del tx["request"]
        if shape == "non-object":
            tx["response"]["body"]["text"] = "[]"
    # Snapshot storage order is not citation order.
    doc["evidence_snapshots"].reverse()
    path, _, _ = archive({0: doc}, [d])
    view = read_view(path)
    (row,) = view["findings_classification"]
    assert row["evidence_shape_diagnosis"] == expected
    assert row["snapshot_consistency"] == (
        expected if expected in {"record_evidence_inconsistent", "not_derivable_from_public_record"}
        else "verified_consistent"
    )


def test_zero_findings_in_fallback_does_not_claim_complete_archive_absence(archive):
    d = decision()
    doc = report(d)
    worker = with_worker(doc)
    worker["tool_calls"] = doc["state"]["tool_calls_used"] = 1
    doc["worker_summaries"]["intent-a"]["tool_calls"] = 1
    path, _, _ = archive({0: doc}, [d])
    view = read_view(path)
    assert view["ambiguous_reason"] == "worker_summary_fallback_without_tool_activities"
    assert view["positive_finding_status"] == "findings_not_archived"
    assert view["verdict_counts"] is None
    assert view["is_scope_wide_negative_result"] is False


@pytest.mark.parametrize("variant,code,status", [
    ("oversize", "export_too_large", 413), ("schema", "revision_schema_unsupported", 422),
    ("revision", "revision_identity_mismatch", 409), ("run", "revision_identity_mismatch", 409),
    ("sidecar", "archive_not_offline", 409),
])
def test_invalid_or_nonoffline_input_is_rejected_without_mutation(
    archive, monkeypatch, variant, code, status
):
    d = decision()
    doc = report(d)
    if variant == "schema":
        doc["schema_version"] = "unknown"
    elif variant == "revision":
        doc["revision"] = 1
    elif variant == "run":
        doc["run_id"] = "other-run"
    elif variant == "oversize":
        monkeypatch.setattr(accounting, "MAX_REPORT", len(encoded(doc)) - 1)
    path, _, _ = archive({0: doc}, [d])
    if variant == "sidecar":
        path.with_name(path.name + "-wal").write_bytes(b"inert test sidecar")
    before = {f.name: f.read_bytes() for f in path.parent.iterdir()}
    with pytest.raises(RevisionReadError) as error:
        read_view(path)
    assert (error.value.code, error.value.status) == (code, status)
    assert {f.name: f.read_bytes() for f in path.parent.iterdir()} == before


@pytest.mark.parametrize(("shape", "expected"), [
    ("complete", FINAL), ("partial", INCOMPLETE), ("decision_missing", INTEGRITY),
])
def test_v2_retrospective_cli_preserves_completeness_and_success_exit(archive, shape, expected):
    saved_decision = decision()
    document = report(saved_decision)
    if shape == "partial":
        document = receipt(document)
    decisions = [] if shape == "decision_missing" else [saved_decision]
    path, _, _ = archive({0: document}, decisions)
    before = file_snapshot(path.parent)
    args = ("--run-id", RUN, "--revision", "0")
    legacy = cli("retrospective", path, *args)
    assert (legacy.returncode, legacy.stderr) == (0, b"")
    view = json.loads(legacy.stdout)["retrospective_accounting_view"]
    assert view["schema_version"] == "retrospective_accounting_view.v4_erratum"
    assert view["completeness_and_accounting_status"] == expected
    assert file_snapshot(path.parent) == before

    with closing(sqlite3.connect(path)) as db, db:
        db.execute("ALTER TABLE runs ADD COLUMN version TEXT DEFAULT 'csv-summary-v2'")
    registered = file_snapshot(path.parent)
    explicit = cli("retrospective", path, *args)
    assert (explicit.returncode, explicit.stderr, explicit.stdout) == (0, b"", legacy.stdout)
    assert file_snapshot(path.parent) == registered
