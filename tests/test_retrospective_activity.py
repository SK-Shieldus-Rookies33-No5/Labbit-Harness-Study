"""Inert public JSON fixtures for read-only activity accounting."""

import json
from copy import deepcopy
from hashlib import sha256

import pytest

from base_harness.report.retrospective_activity import derive_activity

HOST = "archive.example.test"
URL = f"https://{HOST}/items"
CONTEXT = "cr1-" + "1" * 32
SUCCESS = ("ok", "an archived success")
FAILURE = ("error", "Browser login failed at synthetic-location")
DUPLICATE = ("error", "Authentication context already exists: synthetic-context")


def worker(name, *events, round_index=1):
    return {
        "worker_run_id": name, "intent_id": "intent-" + name, "round_index": round_index,
        "tool_activities": [
            {"call_id": f"call-{n}", "tool_name": "browser_login", "status": status,
             "preview": preview} for n, (status, preview) in enumerate(events)
        ],
        "tool_calls": len(events), "stop_reason": "completed", "transaction_ids": [],
        "discovered_assets": [],
    }


def archive(*workers):
    return {
        "run_id": "fixture",
        "objective": {"scope": {"allowed_hosts": [HOST], "target_urls": []}, "metadata": {}},
        "state": {"summaries": list(workers), "assets": []},
        "summary": {"authenticated_exploration_incomplete": False},
        "vulnerabilities": [], "evidence_snapshots": [], "incomplete_work": [],
    }


def derive(doc, evaluated=None):
    return derive_activity(doc, evaluated if evaluated is not None else doc, shape_reason=None)


def metric(value, expected, status="observed"):
    assert (value["value"], value["status"]) == (expected, status)
    assert value["source"]
    if status != "observed":
        assert value["reason"]


@pytest.mark.parametrize("events,expected,ok,failed,duplicates,unclassified", [
    ([SUCCESS], "succeeded_without_failures", 1, 0, 0, 0),
    ([FAILURE, SUCCESS], "succeeded_after_prior_failure", 1, 1, 0, 0),
    ([SUCCESS, DUPLICATE], "succeeded_without_failures", 1, 0, 1, 0),
    ([SUCCESS, FAILURE], "failed_after_prior_success", 1, 1, 0, 0),
    ([DUPLICATE], "context_preexisting_unobserved_source", 0, 0, 1, 0),
    ([FAILURE], "failed_only", 0, 1, 0, 0),
    ([("timeout", FAILURE[1]), ("error", "unclassified")], "unclassified_non_ok", 0, 0, 0, 2),
], ids=["3A", "3B", "3C", "3D", "3G", "failure-only", "other-errors"])
def test_worker_local_login_outcomes(events, expected, ok, failed, duplicates, unclassified):
    doc = archive(worker("a", *events))
    doc["summary"]["authenticated_exploration_incomplete"] = expected == "succeeded_after_prior_failure"
    result, triggers = derive(doc)
    auth = result["authentication_accounting"]
    assert auth["auth_exploration_state"] == expected
    assert auth["by_worker_run_id"]["a"]["auth_exploration_state"] == expected
    metric(auth["browser_login_attempts"], len(events))
    metric(auth["browser_login_ok_count"], ok)
    metric(auth["browser_login_failure_count"], failed)
    metric(auth["duplicate_context_rejections_count"], duplicates)
    metric(auth["unclassified_non_ok_count"], unclassified)
    assert bool(triggers) == (expected != "succeeded_without_failures")
    assert auth["authenticated_exploration_incomplete"] == (expected == "succeeded_after_prior_failure")
    assert "synthetic-location" not in json.dumps(result)
    assert "synthetic-context" not in json.dumps(result)


def test_unclassified_auth_diagnostics_stay_in_worker_call_order():
    first = worker("a", ("timeout", "tool timed out after 30s"), SUCCESS,
                   ("invalid_args", "arguments could not be parsed"), DUPLICATE)
    second = worker("b", ("blocked", "blocked by policy [private-rule]: arbitrary-secret"),
                    ("unknown_tool", "available tools: arbitrary-secret"),
                    ("skipped", "tool call budget exhausted"))
    result, triggers = derive(archive(first, second))
    auth = result["authentication_accounting"]
    assert auth["auth_exploration_state"] == "succeeded_without_failures"
    assert auth["has_any_login_failure"] is False
    assert triggers == {"auth:unclassified_non_ok"}

    for worker_id, expected in {
        "a": [
            (0, "timeout", "tool timed out"),
            (2, "invalid_args", "arguments could not be parsed"),
        ],
        "b": [(0, "blocked", "blocked by policy"), (1, "unknown_tool", None),
              (2, "skipped", "tool call budget exhausted")],
    }.items():
        records = auth["by_worker_run_id"][worker_id]["unclassified_non_ok_calls"]
        assert records["status"] == "observed"
        assert [
            (row["call_id_sha256"], row["tool_status"], row["public_error_detail"]["value"])
            for row in records["value"]
        ] == [(sha256(f"call-{index}".encode()).hexdigest(), status, preview)
              for index, status, preview in expected]
    assert "arbitrary-secret" not in json.dumps(auth)
    assert "private-rule" not in json.dumps(auth)


@pytest.mark.parametrize("round_index", [1, 2], ids=["3F-same-round", "3F-different-round"])
def test_different_workers_never_establish_a_login_transition(round_index):
    rows = [worker("a", FAILURE), worker("b", SUCCESS, round_index=round_index)]
    for order in (rows, rows[::-1]):
        result, triggers = derive(archive(*order))
        auth = result["authentication_accounting"]
        assert auth["status"] == "not_derivable"
        assert auth["auth_exploration_state"] == "mixed_worker_outcomes_order_not_derivable"
        assert auth["has_any_login_success"] and auth["has_any_login_failure"]
        assert auth["successful_worker_run_ids"] == ["b"]
        assert auth["failed_worker_run_ids"] == ["a"]
        assert "auth:mixed_worker_outcomes_order_not_derivable" in triggers


@pytest.mark.parametrize("reason", [
    "worker_summary_fallback_without_tool_activities", "summary_receipt_only",
    "inconsistent_or_missing_worker_summaries", "baseline_rev0_missing",
])
def test_gate_covers_every_envelope_before_inputs_are_used(reason):
    result, _ = derive_activity(None, {}, shape_reason=reason)
    assert result["authentication_accounting"]["auth_exploration_state"] == (
        "not_recorded_in_summary_receipt_or_ambiguous_archive"
    )

    def check(item):
        if isinstance(item, dict):
            if "value" in item:
                metric(item, None, "not_recorded")
                assert item["reason"] == reason
                return 1
            return sum(check(value) for value in item.values())
        return 0

    for block in result.values():
        assert check(block) > 0


def snapshot(worker_id, sid, transaction, request, **extra):
    return {
        "snapshot_id": sid, "run_id": "fixture", "intent_id": "intent-" + worker_id,
        "worker_run_id": worker_id, "call_id": transaction, "transaction_id": transaction,
        "masked_transaction": {"request": request, **extra},
    }


def finding(worker_id, identifier, refs, snaps, *, target=URL, verdict="PASS"):
    return {
        "run_id": "fixture", "intent_id": "intent-" + worker_id, "worker_run_id": worker_id,
        "vulnerability_id": identifier, "snapshot_ids": snaps,
        "finding": {"verdict": verdict, "target": target,
                    "evidence": [{"call_id": tx} for tx in refs]},
    }


def test_unique_worker_transactions_and_cited_contexts_across_revisions():
    first, second = worker("a"), worker("b")
    first["transaction_ids"] = ["one", "one", "two"]
    second["transaction_ids"] = ["one", "copy"]
    doc = archive(first, second)
    req = {"method": "GET", "url": URL, "context_ref": CONTEXT}
    doc["evidence_snapshots"] = [snapshot("a", "s1", "one", req)]
    doc["vulnerabilities"] = [
        finding("a", "f1", ["one", "one"], ["s1"]),
        finding("b", "f2", ["copy"], ["unbound"]),
    ]
    doc["evidence_snapshots"].append(
        snapshot("b", "unbound", "copy", {}) | {"transaction_id": "", "masked_transaction": {}}
    )
    original, triggers = derive(doc)
    metric(original["transaction_accounting"]["cited_reference_copy_transactions_unique"], None,
           "not_derivable")
    assert not triggers  # The findings accountant owns the unbound-citation trigger.
    revision = deepcopy(doc)
    revision["evidence_snapshots"] += [
        snapshot("b", "bound", "copy", req, reference={
            "source_worker_run_id": "a", "source_transaction_id": "one"
        }),
        snapshot("b", "s2", "one", {"method": "POST", "url": URL}),
    ]
    revision["vulnerabilities"][1]["snapshot_ids"] += ["bound", "s2"]
    revision["vulnerabilities"][1]["finding"]["evidence"].append({"call_id": "one"})
    revision["binding_outcomes"] = [{
        "vulnerability_id": "f2", "transaction_id": "copy", "accepted": True, "snapshot_id": "bound",
        "worker_run_id": "b", "intent_id": "intent-b", "run_id": "fixture",
    }]
    result, triggers = derive(doc, revision)
    tx = result["transaction_accounting"]
    metric(tx["captured_http_transactions_total"], 3)
    metric(tx["cited_http_transactions_unique"], 2)
    metric(tx["cited_reference_copy_transactions_unique"], 1)
    metric(tx["uncited_http_transactions_total"], 1)
    metric(tx["uncited_no_response_transactions_total"], None, "not_derivable")
    auth = result["authentication_accounting"]
    metric(auth["cited_snapshots_with_context_ref_count"], 2)
    metric(auth["distinct_context_ref_count"], 1)
    metric(auth["cited_snapshots_without_context_ref_count"], 1)
    assert CONTEXT not in json.dumps(result)
    assert URL not in json.dumps(result)
    assert not triggers


def test_transaction_inventory_absent_is_material():
    row = worker("a")
    del row["transaction_ids"]
    result, triggers = derive(archive(row))
    tx = result["transaction_accounting"]
    metric(tx["captured_http_transactions_total"], None, "not_recorded")
    metric(tx["uncited_http_transactions_total"], None, "not_derivable")
    assert triggers


def test_multiple_workers_cite_copies_of_one_public_origin():
    doc = archive(worker("source"), worker("b"), worker("c"))
    doc["state"]["summaries"][0]["transaction_ids"] = ["origin"]
    for w in ("b", "c"):
        doc["vulnerabilities"].append(finding(w, "v-" + w, ["copy"], [w]))
        doc["evidence_snapshots"].append(snapshot(w, w, "copy", {"url": URL}, reference={
            "source_worker_run_id": "source", "source_transaction_id": "origin",
        }))
    result, _ = derive(doc)
    tx = result["transaction_accounting"]
    metric(tx["captured_http_transactions_total"], 1)
    metric(tx["cited_reference_copy_transactions_unique"], 1)
    metric(tx["cited_http_transactions_unique"], 0)
    del doc["evidence_snapshots"][0]["masked_transaction"]["reference"]["source_worker_run_id"]
    result, triggers = derive(doc)
    metric(result["transaction_accounting"]["cited_reference_copy_transactions_unique"],
           None, "not_derivable")
    assert triggers


def test_guard_skips_and_stop_reasons_are_independent_of_recorded_attempts():
    row = worker("a")
    row.update(stop_reason="max_tool_calls", tool_calls=4, tool_activities=[
        {"tool_name": "sqli_verify", "status": "error", "call_id": "a",
         "preview": "Include ALL endpoint samples in collection order: private-preview"},
        {"tool_name": "sqli_verify", "status": "blocked", "call_id": "b"},
        {"tool_name": "report_finding", "status": "ok", "call_id": "c"},
        {"tool_name": "http_request", "status": "ok", "call_id": "d"},
    ])
    result, triggers = derive(archive(row))
    attempt = result["attempt_accounting"]
    metric(attempt["total_tool_attempts_count"], 4)
    metric(attempt["failed_or_blocked_attempts_count"], 2)
    metric(attempt["guard_skipped_tool_calls_count"], None, "not_derivable")
    metric(attempt["workers_stopped_by_max_tool_calls"],
           [{"intent_id": "intent-a", "worker_run_id": "a"}])
    metric(attempt["stop_reason_counts"], {"max_tool_calls": 1})
    by_tool = attempt["verifier_invocations"]
    assert (by_tool["executed_total"], by_tool["ok_results"], by_tool["error_results"],
            by_tool["other_non_ok_results"]) == (3, 1, 1, 1)
    assert by_tool["by_tool"]["sqli_verify"]["error_breakdown"] == {
        "subset_or_order_guard_rejected": 1,
    }
    assert "private-preview" not in json.dumps(result)
    assert not triggers


def test_sqli_verify_plan_contract_errors_are_categorised():
    previews = [
        ("Include ALL endpoint samples in collection order: x", "subset_or_order_guard_rejected"),
        ("Use HTTP attempts from this run; completed responses need evidence",
         "missing_or_cross_run_evidence_rejected"),
        ("Call sqli_plan in this run before sqli_verify.", "plan_missing_rejected"),
        ("A finding was already recorded for this plan; private", "duplicate_finding_rejected"),
        ("parameter must match this run's SQLi plan.", "plan_parameter_mismatch_rejected"),
        ("Transaction history changed since sqli_plan; this plan cannot be scoped.",
         "plan_scope_broken_rejected"),
        ("No HTTP attempts to the planned endpoint after sqli_plan; x",
         "no_planned_attempts_rejected"),
        ("something else entirely", "other_error"),
    ]
    row = worker("a")
    row.update(stop_reason="completed", tool_calls=len(previews), tool_activities=[
        {"tool_name": "sqli_verify", "status": "error", "call_id": str(n), "preview": text}
        for n, (text, _) in enumerate(previews)
    ])
    result, _ = derive(archive(row))
    by_tool = result["attempt_accounting"]["verifier_invocations"]["by_tool"]
    assert by_tool["sqli_verify"]["error_breakdown"] == {name: 1 for _, name in previews}


@pytest.mark.parametrize("scope", [{}, {"allowed_hosts": []}, {"allowed_hosts": ["[masked]"]},
                                   {"allowed_hosts": "[masked]", "target_urls": [URL]}])
def test_missing_scope_with_and_without_observations(scope):
    doc = archive()
    doc["objective"]["scope"] = scope
    empty, triggers = derive(doc)
    metric(empty["endpoint_path_accounting"]["observed_in_scope_endpoint_paths_count"], 0)
    metric(empty["authentication_accounting"]["browser_login_attempts"], 0)
    assert empty["authentication_accounting"]["auth_exploration_state"] == "no_login_attempted"
    assert not triggers
    doc["state"]["assets"] = [{"kind": "url", "value": URL}]
    result, triggers = derive(doc)
    metric(result["endpoint_path_accounting"]["observed_in_scope_endpoint_paths_count"],
           None, "not_derivable")
    assert triggers


def test_paths_merge_methods_and_queries_but_keep_origin_and_verdict_groups():
    doc = archive(worker("a"))
    doc["objective"]["scope"] = {"allowed_hosts": [], "target_urls": [URL]}
    doc["state"]["assets"] = [{"kind": "url", "value": item} for item in (
        URL + "/unassessed",
        URL + "?key=1", URL + "/?key=2", URL + "#part", URL + "/review",
        f"https://{HOST}:443/items", f"https://{HOST}:444/items", "https://elsewhere.test/items",
    )]
    doc["vulnerabilities"] = [
        finding("a", "v1", [], [], verdict="REVIEW"),
        finding("a", "v2", [], [], target=URL + "?key=3"),
        finding("a", "v3", [], [], target=URL + "/review", verdict="REVIEW"),
    ]
    doc["evidence_snapshots"] = [
        snapshot("a", "s1", "tx1", {"method": "GET", "url": URL}),
        snapshot("a", "s2", "tx2", {"method": "POST", "url": URL}),
    ]
    paths = derive(doc)[0]["endpoint_path_accounting"]
    metric(paths["observed_in_scope_endpoint_paths_count"], 3)
    metric(paths["endpoint_paths_with_finding_records_count"], 2)
    metric(paths["with_pass_or_fail_records_count"], 1)
    metric(paths["with_review_only_records_count"], 1)
    metric(paths["observed_endpoint_paths_without_finding_records_count"], 1)
