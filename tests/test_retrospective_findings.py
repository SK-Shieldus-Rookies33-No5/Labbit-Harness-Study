"""Offline acceptance cases using only inert, already-public JSON records."""

import json
from copy import deepcopy

import pytest

from base_harness.report.retrospective_findings import derive_findings

PROFILE = "GET query / SQLite JSON rows / single-quote error + input validation / 3 sets"
SCOPE = {"run_id": "run-1", "worker_run_id": "worker-a", "intent_id": "intent-a"}
URL = "https://fixture.invalid/widgets"
ROWS = "정상 업무 기준에 비어 있지 않은 rows 필요"
ND = "not_derivable_from_public_record"
BAD = "record_evidence_inconsistent"
UNRESOLVED = {
    "value": None, "status": "not_derivable", "reason": "original_binding_state_unavailable",
}


def report(n=9):
    snaps = []
    refs = []
    for i in range(n):
        call = f"c{i}"
        refs.append({"call_id": call, "quote": "omitted-quote", "field": "/response/body/text"})
        path = URL + ("?q=value%27" if i % 3 == 1 else "?q=value")
        snaps.append({
            **SCOPE, "snapshot_id": f"s{i}", "transaction_id": call, "call_id": call,
            "masked_transaction": {
                "run_id": "worker-a", "transaction_id": call,
                "request": {"headers": [], "body": {"text": ""}, "method": "GET", "url": path},
                "execution": {"error": None},
                "response": {
                    "headers": [{"name": "cache-control", "value": "no-store"}], "status": 200,
                    "body": {"truncated": False, "text": '{"items":["omitted-value"]}'},
                },
            },
        })
    return {"run_id": "run-1", "revision": 0, "vulnerabilities": [{
        **SCOPE, "vulnerability_id": "v1", "snapshot_ids": [s["snapshot_id"] for s in snaps],
        "finding": {"check": "sqli", "target": URL + "?q=value", "limitations": [PROFILE],
                    "verdict": "REVIEW", "evidence": refs, "reason_code": "INCOMPLETE_TEST",
                    "rationale": ROWS if n == 9 else "baseline→mutation→restoration 3세트(9건) 필요"},
    }], "evidence_snapshots": snaps}


def derive(base, current=None, *, gate=None, archived=True):
    return derive_findings(base, base if current is None else current,
                           findings_archived=archived, shape_reason=gate)


def finding(doc):
    return doc["vulnerabilities"][0]["finding"]


def tx(doc, index=0):
    return doc["evidence_snapshots"][index]["masked_transaction"]


def classification(doc):
    view, _ = derive(doc)
    return view["findings_classification"][0]


def test_1a_repeated_candidate_preserves_both_records_and_original_counts():
    doc = report(10)
    second = deepcopy(doc["vulnerabilities"][0])
    second["vulnerability_id"] = "v2"
    doc["vulnerabilities"].append(second)
    tx(doc)["response"] = None
    view, reasons = derive(doc)
    assert reasons == set()
    assert view["citation_accounting"]["original_citations"]["original_evidence_refs_count"] == 20
    groups = view["candidate_and_scope_accounting"]
    assert groups["unique_known_parameter_candidates"] == 1
    assert groups["duplicate_finding_records_total"] == 1
    assert groups["candidates"][0]["vulnerability_ids"] == ["v1", "v2"]
    assert groups["candidates"][0]["verdict_counts"] == {"PASS": 0, "FAIL": 0, "REVIEW": 2}
    assert all(row["evidence_shape_diagnosis"] == "sample_scope_contamination"
               and row["incomplete_responses_within_contaminated_set"] == 1
               for row in view["findings_classification"])


def unbind(doc, index=0):
    doc["evidence_snapshots"][index].update(transaction_id="", masked_transaction={})


@pytest.mark.parametrize("proven", (False, True), ids=("transaction-only", "verified-citation"))
def test_1b_unbound_then_accepted_copy_and_enrichment_are_accounted_separately(proven):
    base = report(8)
    unbind(base)
    base_result, reasons = derive(base)
    original = base_result["citation_accounting"]["original_citations"]
    assert original["original_unbound_citations_count"] == 1
    assert original["original_cited_reference_copy_transactions_unique"]["status"] == "not_derivable"
    assert reasons == {"original_unbound_citations:1"}

    later = deepcopy(base)
    later["revision"] = 1
    fixed = report(8)["evidence_snapshots"][0]
    fixed["snapshot_id"] = "rebound"
    fixed["masked_transaction"]["reference"] = {
        "source_worker_run_id": "worker-b", "source_transaction_id": "source-c0",
    }
    # The accepted outcome explicitly links this snapshot even without a direct link.
    later["binding_outcomes"] = [{**SCOPE, "accepted": True, "vulnerability_id": "v1",
                                  "transaction_id": "c0", "snapshot_id": "rebound"}]
    if proven:
        fields = {"field": "/response/body/text", "quote": "omitted-quote"}
        later["binding_outcomes"][0].update(fields)
        fixed.update(fields)
        fixed["masked_transaction"]["response"]["body"]["text"] = '{"items":["omitted-quote"]}'
    later["evidence_snapshots"].append(fixed)
    full = report(10)
    for i in (8, 9):
        later["evidence_snapshots"].append(full["evidence_snapshots"][i])
        later["vulnerabilities"][0]["snapshot_ids"].append(f"s{i}")
        finding(later)["evidence"].append(finding(full)["evidence"][i])
    finding(later).update(target=URL + "?different=latest", limitations=[], reason_code="CHANGED",
                          rationale=ROWS, check="changed")
    before = deepcopy((base, later))
    result, reasons = derive(base, later)
    assert (base, later) == before
    assert reasons == set()
    accounting = result["citation_accounting"]
    assert accounting["original_citations"] == {
        "original_evidence_refs_count": 8, "original_unbound_citations_count": 0,
        "resolved_by_later_revision_count": 1 if proven else UNRESOLVED,
        "original_cited_reference_copy_transactions_unique": {"value": 1, "status": "observed"},
    }
    assert accounting["later_enrichment"] == {
        "added_snapshots_count": 3, "auto_or_explicit_added_evidence_refs_count": 2,
        "enrichment_reference_copy_transactions_unique": {"value": 0, "status": "observed"},
    }
    record = result["findings_classification"][0]
    assert record["evidence_shape_diagnosis"] == "sample_count_shortfall"
    assert record["candidate_key"] == f"sqli|GET|{URL}|param:q"
    for field, invalid in (("accepted", False), ("accepted", 1), ("vulnerability_id", "another"),
                           ("worker_run_id", "worker-b"), ("transaction_id", "another")):
        broken = deepcopy(later)
        broken["binding_outcomes"][0][field] = invalid
        result, _ = derive(base, broken)
        assert result["findings_classification"][0]["evidence_shape_diagnosis"] == ND
        assert result["citation_accounting"]["original_citations"]["resolved_by_later_revision_count"] == 0


@pytest.mark.parametrize(
    ("kind", "expected"),
    [
        ("transaction-only", UNRESOLVED),
        ("specific", 2),
        ("field-only", 2),
        ("one-rejected", 1),
        ("different-field", 0),
        ("missing-snapshot", 0),
        ("no-acceptance", 0),
        ("original-only", 0),
        ("invalid-span", 0),
        ("placeholder", 0),
    ],
)
def test_resolutions_are_attributed_to_individual_original_citations(kind, expected):
    base = report(1)
    if kind != "original-only":
        unbind(base)
    field = "/response/body/text"
    terms = ("alpha", "beta") if kind != "placeholder" else ("[masked]", "[redacted]")
    refs = [{"call_id": "c0", "field": field, "quote": term} for term in terms]
    if kind == "field-only":
        refs = [{"call_id": "c0", "field": pointer} for pointer in (field, "/response/status")]
    finding(base)["evidence"] = refs
    later = deepcopy(base)
    later["revision"] = 1
    later["binding_outcomes"] = []
    if kind not in ("no-acceptance", "original-only"):
        for number, ref in enumerate(refs):
            snap = report(1)["evidence_snapshots"][0]
            snap["snapshot_id"] = f"accepted-{number}"
            snap["masked_transaction"]["response"]["body"]["text"] = " ".join(terms)
            outcome = {
                **SCOPE, "accepted": True, "vulnerability_id": "v1",
                "transaction_id": "c0", "snapshot_id": snap["snapshot_id"],
            }
            if kind == "one-rejected" and number == 1:
                later["binding_outcomes"].append(
                    {**outcome, "accepted": False, "field": field, "quote": ref["quote"]}
                )
                # Keep a coarse acceptance distinct from the explicit rejection.
            elif kind != "transaction-only":
                selected = {"field": ref["field"], "quote": ref.get("quote", "")}
                if kind == "different-field":
                    selected["field"] = "/response/status"
                outcome.update(selected)
                snap.update(selected)
            if kind == "missing-snapshot":
                outcome["snapshot_id"] = "missing"
            if kind == "invalid-span":
                snap["quote_span"] = {"start": 12, "end": 25, "unit": "codepoint"}
            later["binding_outcomes"].append(outcome)
            later["evidence_snapshots"].append(snap)
            if kind == "transaction-only":
                break
    result, _ = derive(base, later)
    citations = result["citation_accounting"]
    original = citations["original_citations"]
    assert original["original_evidence_refs_count"] == 2
    assert original["resolved_by_later_revision_count"] == expected
    assert citations["later_enrichment"]["auto_or_explicit_added_evidence_refs_count"] == 0
    if kind == "transaction-only":
        assert original["original_unbound_citations_count"] == 0
        assert original["original_cited_reference_copy_transactions_unique"] == {
            "value": 0, "status": "observed",
        }


@pytest.mark.parametrize(("kind", "expected"), [
    ("proven", 1),
    ("unrelated-broken-acceptance", UNRESOLVED),
    ("same-call-broken-acceptance", 0),
    ("same-call-conflicting-snapshots", UNRESOLVED),
    ("missing-snapshot-ids", UNRESOLVED),
])
def test_resolution_count_distinguishes_invalid_acceptance_from_incomplete_links(kind, expected):
    base = report(1)
    unbind(base)
    fields = {"field": "/response/body/text", "quote": "alpha"}
    finding(base)["evidence"] = [{"call_id": "c0", **fields}]
    later = deepcopy(base)
    later["revision"] = 1
    snap = report(1)["evidence_snapshots"][0]
    snap.update(snapshot_id="resolved", **fields)
    snap["masked_transaction"]["response"]["body"]["text"] = "alpha"
    later["evidence_snapshots"].append(snap)
    outcome = {
        **SCOPE, **fields, "accepted": True, "vulnerability_id": "v1",
        "transaction_id": "c0", "snapshot_id": "resolved",
    }
    later["binding_outcomes"] = [outcome]
    if kind == "unrelated-broken-acceptance":
        later["binding_outcomes"].append({**outcome, "transaction_id": "other", "snapshot_id": "missing"})
    elif kind == "same-call-broken-acceptance":
        outcome["snapshot_id"] = "missing"
    elif kind == "same-call-conflicting-snapshots":
        other = deepcopy(snap)
        other["snapshot_id"] = "conflicting"
        other["masked_transaction"]["response"]["body"]["text"] = "beta"
        later["evidence_snapshots"].append(other)
        later["binding_outcomes"].append({**outcome, "snapshot_id": "conflicting"})
    elif kind == "missing-snapshot-ids":
        del later["vulnerabilities"][0]["snapshot_ids"]

    before = deepcopy((base, later))
    result, _ = derive(base, later)
    assert (base, later) == before
    citations = result["citation_accounting"]
    original = citations["original_citations"]
    assert original["original_evidence_refs_count"] == 1
    assert original["original_unbound_citations_count"] == (0 if kind == "proven" else UNRESOLVED)
    assert original["resolved_by_later_revision_count"] == expected
    assert citations["later_enrichment"]["auto_or_explicit_added_evidence_refs_count"] == 0


def test_2a_x1_spoof_and_unmatched_share_unknown_producer_without_payloads():
    doc = report()
    doc["state"] = {"summaries": [{"tool_activities": [
        {"tool_name": "report_finding", "preview": "finding recorded: sqli [REVIEW]"}
    ]}]}
    tx(doc)["response"]["body"]["text"] = json.dumps({
        "items": ["omitted-value"], "apiToken": "omitted-value", "Bearer omitted-key": 1,
    })
    record = classification(doc)
    assert record["evidence_shape_diagnosis"] == "incompatible_response_contract_missing_rows"
    assert record["observed_baseline_json_keys"] == {
        "value": ["items"], "status": "observed", "out_of_vocabulary_keys_count": 2,
    }
    assert record["snapshot_consistency"] == "verified_consistent"
    assert record["producer_attribution"] == {
        "value": None, "status": "unknown", "source": "public_vulnerability_record",
        "reason": "no_direct_per_finding_call_id_link_in_public_record",
    }
    assert all(secret not in json.dumps(derive(doc)[0])
               for secret in ("omitted", "apiToken", "report_finding", "?q="))
    finding(doc)["limitations"] = []
    unmatched = classification(doc)
    assert unmatched["evidence_shape_diagnosis"] == "unmatched_or_non_profile_review_shape"
    assert unmatched["producer_attribution"] == record["producer_attribution"]


@pytest.mark.parametrize("variant,reason,expected", [
    ("short", "INCOMPLETE_TEST", "sample_count_shortfall"),
    ("missing", "NOT_OBSERVABLE", "missing_error_or_truncated_http_response"),
    ("truncated", "NOT_OBSERVABLE", "missing_error_or_truncated_http_response"),
    ("error", "NOT_OBSERVABLE", "missing_error_or_truncated_http_response"),
    ("text", "NOT_OBSERVABLE", "non_json_or_non_object_response"),
    ("array", "NOT_OBSERVABLE", "non_json_or_non_object_response"),
    ("auth", "NOT_OBSERVABLE", "auth_cache_or_session_instability"),
    ("missing", "INCOMPLETE_TEST", BAD),
    ("truncated", "INCOMPLETE_TEST", ND),
    ("masked", "INCOMPLETE_TEST", ND),
    ("no_headers", "INCOMPLETE_TEST", ND),
    ("no_response_key", "NOT_OBSERVABLE", ND),
    ("no_request", "INCOMPLETE_TEST", ND),
    ("nonunique_snapshot", "INCOMPLETE_TEST", ND),
    ("scope_mismatch", "INCOMPLETE_TEST", ND),
    ("missing_original_refs", "INCOMPLETE_TEST", ND),
    ("invalid_target", "INCOMPLETE_TEST", "baseline_url_or_parameter_invalid"),
    ("short_rows_claim", "INCOMPLETE_TEST", BAD),
])
def test_2b_positive_and_incompatible_shapes(variant, reason, expected):
    doc = report(8 if variant in ("short", "short_rows_claim") else 9)
    f = finding(doc)
    f["reason_code"] = reason
    transaction = tx(doc)
    response = transaction["response"]
    if variant == "short_rows_claim":
        f["rationale"] = ROWS
    elif variant == "missing":
        transaction["response"] = None
    elif variant == "truncated":
        response["body"]["truncated"] = True
    elif variant == "error":
        transaction["execution"]["error"] = "fixture failure"
    elif variant in ("text", "array", "masked"):
        response["body"]["text"] = {"text": "fixture text", "array": "[]", "masked": "[masked]"}[variant]
    elif variant == "auth":
        response["status"] = 401
    elif variant == "no_headers":
        del response["headers"]
    elif variant == "no_response_key":
        del transaction["response"]
    elif variant == "no_request":
        del transaction["request"]
    elif variant == "nonunique_snapshot":
        doc["evidence_snapshots"].append(deepcopy(doc["evidence_snapshots"][0]))
    elif variant == "scope_mismatch":
        doc["evidence_snapshots"][0]["worker_run_id"] = "other-worker"
    elif variant == "missing_original_refs":
        del f["evidence"]
    elif variant == "invalid_target":
        f.update(target=URL + "?q=", rationale="baseline URL needs exactly one nonempty parameter and no fragment")
    if reason == "NOT_OBSERVABLE":
        f["rationale"] = ""
    view, reasons = derive(doc)
    row = view["findings_classification"][0]
    assert row["evidence_shape_diagnosis"] == expected
    assert row["snapshot_consistency"] == (expected if expected in (ND, BAD) else "verified_consistent")
    if expected in (ND, BAD):
        assert expected in reasons


def test_distinct_unknown_candidates_and_single_target_key_fallback():
    doc = report(10)
    tx(doc, 1)["request"]["url"] += "&page=changed"
    other = deepcopy(doc["vulnerabilities"][0])
    other["vulnerability_id"] = "v2"
    doc["vulnerabilities"].append(other)
    groups = derive(doc)[0]["candidate_and_scope_accounting"]
    assert [g["candidate_key"] for g in groups["candidates"]] == ["unmerged_unknown:v1", "unmerged_unknown:v2"]
    assert groups["unmerged_unknown_parameter_records"] == 2
    assert groups["duplicate_finding_records_total"] == 0

    single = report(1)
    finding(single)["verdict"] = "PASS"
    row = classification(single)
    assert row["parameter_status"] == "observed_from_target"
    assert row["evidence_shape_diagnosis"] == "non_review_verdict_shape_not_applicable"
    del tx(single)["request"]["method"]
    assert classification(single)["candidate_key"] == "unmerged_unknown:v1"


@pytest.mark.parametrize("base_kind", ["missing", "receipt", "partial", "fallback"])
def test_archive_gate_suppresses_zero_counts_while_preserving_recorded_fail(base_kind):
    current = report(1)
    finding(current)["verdict"] = "FAIL"
    base = None if base_kind == "missing" else deepcopy(current)
    if base_kind == "receipt":
        base = {"vulnerabilities": [], "evidence_snapshots": []}
    gate = ("worker_summary_fallback_without_tool_activities" if base_kind == "fallback" else base_kind)
    view, _ = derive(base, current, gate=gate, archived=base_kind == "fallback")
    row = view["findings_classification"][0]
    assert row["verdict"] == "FAIL" and row["producer_attribution"]["status"] == "unknown"
    if base_kind == "fallback":
        assert row["evidence_shape_diagnosis"] == "non_review_verdict_shape_not_applicable"
    else:
        assert view["candidate_and_scope_accounting"]["unique_known_parameter_candidates"] is None
    for counts in view["citation_accounting"].values():
        assert all(v == {"value": None, "status": "not_recorded", "reason": gate} for v in counts.values())


def test_malformed_reference_provenance_and_future_reason_do_not_leak_values():
    doc = report(1)
    tx(doc)["reference"] = {"source_worker_run_id": "writer"}
    finding(doc)["reason_code"] = "FUTURE_UNTRUSTED_NOTE"
    view, reasons = derive(doc)
    metrics = view["citation_accounting"]["original_citations"]
    assert metrics["original_cited_reference_copy_transactions_unique"] == {
        "value": None, "status": "not_derivable",
        "reason": "original_binding_or_reference_provenance_unavailable",
    }
    assert "original_reference_copy_provenance_not_derivable" in reasons
    assert view["findings_classification"][0]["evidence_shape_diagnosis"] == "unrecognized_reason_code_shape"
    assert "FUTURE_UNTRUSTED_NOTE" not in json.dumps(view)
