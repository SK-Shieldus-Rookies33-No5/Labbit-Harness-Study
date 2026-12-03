"""Retrospective diagnosis of the plan-scoped general SQLi reason codes.

Findings and transactions are produced by the real verifier, then converted into inert public
report JSON so the diagnosis is checked against the true contract, not a hand-made shape.
"""

import itertools
import json
from copy import deepcopy
from dataclasses import asdict

import pytest

from base_harness.redaction import MASK
from base_harness.report.retrospective_findings import derive_findings
from tests.test_retrospective_findings import classification as legacy_classification
from tests.test_retrospective_findings import report as legacy_report
from tests.test_sqli_scope import BASE, ROWS, Lab, finding, make_worker, run_flow, verify_worker

ND = "not_derivable_from_public_record"
BAD = "record_evidence_inconsistent"
OK = "verified_consistent"
EXTRA = "http://localhost/items?id=gamma"
PROBE = "http://localhost/items?id=beta'"
ITEMS = {"items": [{"id": 1}]}
RUN = "run-1"
INTENT = "intent-1"


def vid_of(worker):
    return f"v-{worker}"


def record(lab, worker, found):
    """Public vulnerability record plus its snapshots, from a real finding and real store rows."""
    snaps = []
    for ref in found.evidence:
        sid = f"{worker}-s-{ref.call_id}"
        snaps.append({
            "run_id": RUN, "intent_id": INTENT, "worker_run_id": worker, "snapshot_id": sid,
            "transaction_id": ref.call_id, "call_id": ref.call_id,
            "masked_transaction": json.loads(json.dumps(lab.store.get(worker, ref.call_id))),
        })
    vuln = {
        "run_id": RUN, "intent_id": INTENT, "worker_run_id": worker,
        "vulnerability_id": vid_of(worker), "snapshot_ids": [s["snapshot_id"] for s in snaps],
        "finding": json.loads(json.dumps(asdict(found))),
    }
    return vuln, snaps


def build(lab, items):
    """items: [(worker, Finding)] -> a report revision document."""
    doc = {"run_id": RUN, "revision": 0, "vulnerabilities": [], "evidence_snapshots": []}
    for worker, found in items:
        vuln, snaps = record(lab, worker, found)
        doc["vulnerabilities"].append(vuln)
        doc["evidence_snapshots"].extend(snaps)
    return doc


def derive(doc):
    return derive_findings(doc, doc, findings_archived=True, shape_reason=None)


def rows_of(doc):
    view, reasons = derive(doc)
    return {r["vulnerability_id"]: r for r in view["findings_classification"]}, view, reasons


def one(doc, worker="w"):
    rows, _, _ = rows_of(doc)
    return rows[vid_of(worker)]


def vuln(doc, worker="w"):
    return next(v for v in doc["vulnerabilities"] if v["worker_run_id"] == worker)


def snap(doc, worker, cid):
    return next(s for s in doc["evidence_snapshots"]
                if s["worker_run_id"] == worker and s["transaction_id"] == cid)


def tx_of(doc, worker, index):
    cid = vuln(doc, worker)["finding"]["evidence"][index]["call_id"]
    return snap(doc, worker, cid)["masked_transaction"]


def check(row, diagnosis, consistency):
    assert row["evidence_shape_diagnosis"] == diagnosis
    assert row["snapshot_consistency"] == consistency


def exceeded():
    lab = Lab()
    _, _, _, out = run_flow(lab, extra_after=[EXTRA])
    f = finding(out)
    assert (f.verdict, f.reason_code) == ("REVIEW", "PLAN_SCOPE_EXCEEDED")
    return lab, f


def contract(normal, mode="sql_failed"):
    lab = Lab()
    lab.normal = normal
    _, _, _, out = run_flow(lab, mode=mode)
    f = finding(out)
    assert (f.verdict, f.reason_code) == ("REVIEW", "PROFILE_CONTRACT_MISMATCH")
    return lab, f


def probed():
    lab = Lab()
    lab.send("w", PROBE)
    assert not lab.plan("w").is_error
    planned = lab.send_planned("w")
    f = finding(lab.verify("w", planned))
    assert f.reason_code == "PRIOR_PROBE_OUTSIDE_PLAN" and len(f.evidence) == 10
    return lab, f


def conflict_lab(workers):
    """workers: [(worker, mode, base)] verified in order, sharing one store."""
    lab = Lab()
    items = []
    for worker, mode, base in workers:
        found = verify_worker(lab, worker, make_worker(lab, worker, mode, base))
        items.append((worker, found))
    return lab, items


# 1. PLAN_SCOPE_EXCEEDED


def test_scope_exceeded_ten_same_endpoint_is_contamination():
    lab, f = exceeded()
    doc = build(lab, [("w", f)])
    assert len(f.evidence) == 10
    check(one(doc), "sample_scope_contamination", OK)


def test_scope_exceeded_with_only_nine_cited_is_inconsistent():
    lab, f = exceeded()
    doc = build(lab, [("w", f)])
    v = vuln(doc)
    v["finding"]["evidence"].pop()
    v["snapshot_ids"].pop()
    check(one(doc), BAD, BAD)


def test_scope_exceeded_cited_other_endpoint_is_inconsistent():
    lab, f = exceeded()
    doc = build(lab, [("w", f)])
    tx_of(doc, "w", 9)["request"]["url"] = "http://localhost/other?id=gamma"
    check(one(doc), BAD, BAD)


@pytest.mark.parametrize("count", (9, 11))
def test_scope_exceeded_accounting_count_mismatch_is_inconsistent(count):
    lab, f = exceeded()
    doc = build(lab, [("w", f)])
    recorded = vuln(doc)["finding"]["collection"]["accounting"]["recorded_after_plan"]
    assert recorded["count"] == 10 and recorded["worker_run_id"] == "w"
    recorded["count"] = count
    check(one(doc), BAD, BAD)


# 2. PROFILE_CONTRACT_MISMATCH


def test_contract_stable_items_everywhere_missing_rows():
    lab, f = contract(ITEMS)
    row = one(build(lab, [("w", f)]))
    check(row, "incompatible_response_contract_missing_rows", OK)


def test_contract_unstable_first_baseline_is_inconsistent_contract():
    lab, f = contract(lambda n: ITEMS if n == 0 else ROWS, mode="error")
    row = one(build(lab, [("w", f)]))
    check(row, "inconsistent_baseline_response_contract", OK)


def test_contract_stable_rationale_with_mixed_archived_baselines_is_inconsistent():
    lab, f = contract(ITEMS)
    doc = build(lab, [("w", f)])
    tx_of(doc, "w", 2)["response"]["body"]["text"] = json.dumps(ROWS)
    check(one(doc), BAD, BAD)


def test_contract_unknown_rationale_is_not_derivable():
    lab, f = contract(ITEMS)
    doc = build(lab, [("w", f)])
    vuln(doc)["finding"]["rationale"] = "reworded rationale the diagnoser has never seen"
    row = one(doc)
    check(row, ND, ND)
    assert row["snapshot_consistency"] != OK


# 3. PRIOR_PROBE_OUTSIDE_PLAN


def test_prior_probe_linked_as_tenth_evidence():
    lab, f = probed()
    doc = build(lab, [("w", f)])
    probes = vuln(doc)["finding"]["collection"]["prior_probe_transactions"]
    assert probes["worker_run_id"] == "w" and probes["cited_in_evidence"] == 1
    assert probes["transaction_ids"] == [f.evidence[-1].call_id]
    check(one(doc), "prior_probe_outside_plan_linked", OK)


@pytest.mark.parametrize("damage", ("uncited_record", "no_collection", "other_worker"))
def test_prior_probe_unlinkable_collection_is_not_derivable(damage):
    lab, f = probed()
    doc = build(lab, [("w", f)])
    found = vuln(doc)["finding"]
    if damage == "uncited_record":
        # The archive lacks the cited pre-plan record: provenance missing, not contradicted.
        found["collection"]["prior_probe_transactions"]["cited_in_evidence"] = 0
        found["evidence"].pop()
        vuln(doc)["snapshot_ids"].pop()
    elif damage == "no_collection":
        del found["collection"]
    else:
        found["collection"]["prior_probe_transactions"]["worker_run_id"] = "someone-else"
    row = one(doc)
    check(row, ND, ND)
    assert row["snapshot_consistency"] != OK


def test_prior_probe_without_quote_in_baseline_parameter_is_inconsistent():
    lab, f = probed()
    doc = build(lab, [("w", f)])
    tx_of(doc, "w", 9)["request"]["url"] = "http://localhost/items?id=beta"
    check(one(doc), BAD, BAD)


# 4. CONFLICTING_PRIOR_PLAN


AB = [("wa", "error", BASE), ("wb", "validation", BASE)]


def test_prior_plan_conflict_linked_to_present_peer():
    lab, items = conflict_lab(AB)
    (_, fa), (_, fb) = items
    assert fa.verdict == "FAIL" and fa.collection["assessment"]["verdict"] == "FAIL"
    assert (fb.verdict, fb.reason_code) == ("REVIEW", "CONFLICTING_PRIOR_PLAN")
    ref = fb.collection["candidate"]["prior_plans"][0]
    assert ref["plan_ref"] == {"worker_run_id": "wa", "plan_id": fa.collection["plan_id"]}
    assert ref["assessment"]["verdict"] == "FAIL" and ref["comparable_conditions"] is True
    rows, _, _ = rows_of(build(lab, items))
    check(rows["v-wb"], "candidate_conflict_linked", OK)


def test_prior_plan_peer_absent_is_not_derivable():
    lab, items = conflict_lab(AB)
    row = one(build(lab, items[1:]), "wb")
    check(row, ND, ND)
    assert row["snapshot_consistency"] != OK


def test_prior_plan_peer_with_different_target_is_inconsistent():
    lab, items = conflict_lab(AB)
    doc = build(lab, items)
    vuln(doc, "wa")["finding"]["target"] = "http://localhost/items?id=other"
    rows, _, _ = rows_of(doc)
    check(rows["v-wb"], BAD, BAD)


def test_prior_plan_masked_headers_are_not_comparable():
    lab, items = conflict_lab(AB)
    doc = build(lab, items)
    headers = tx_of(doc, "wa", 0)["request"]["headers"]
    headers[0]["value"] = MASK
    rows, _, _ = rows_of(doc)
    check(rows["v-wb"], ND, ND)


def test_prior_plan_different_unmasked_headers_are_inconsistent():
    lab, items = conflict_lab(AB)
    doc = build(lab, items)
    for index in range(9):  # the peer's whole window, so its own records stay coherent
        tx_of(doc, "wa", index)["request"]["headers"].append({"name": "x-tenant", "value": "two"})
    rows, _, _ = rows_of(doc)
    check(rows["v-wb"], BAD, BAD)


# 5. Candidate group


def group_of(doc):
    _, view, _ = rows_of(doc)
    groups = view["candidate_and_scope_accounting"]["candidates"]
    assert len(groups) == 1
    return groups[0]


def test_candidate_group_disputed_and_order_independent():
    lab, items = conflict_lab(AB)
    doc = build(lab, items)
    group = group_of(doc)
    cmp = group["assessment_comparison"]
    assert cmp["status"] == "disputed"
    assert cmp["published_fail_records_disputed"] == ["v-wa"]
    assert cmp["decisive_assessments"] == {"PASS": ["v-wb"], "FAIL": ["v-wa"]}
    assert (group["worker_runs_count"], group["plans_count"], group["finding_records_count"]) == (
        2, 2, 2)
    doc["vulnerabilities"].reverse()
    reversed_group = group_of(doc)
    assert reversed_group["assessment_comparison"]["status"] == "disputed"
    assert reversed_group["assessment_comparison"]["published_fail_records_disputed"] == ["v-wa"]
    assert reversed_group["worker_runs_count"] == 2


def test_candidate_group_three_record_sequence_is_disputed_in_any_order():
    lab, items = conflict_lab(
        [("wa", "error", BASE), ("wb", "validation", BASE), ("wc", "error", BASE)]
    )
    (_, fa), (_, fb), (_, fc) = items
    assert fa.verdict == "FAIL"
    assert (fb.verdict, fb.reason_code) == ("REVIEW", "CONFLICTING_PRIOR_PLAN")
    assert (fc.verdict, fc.reason_code) == ("REVIEW", "CONFLICTING_PRIOR_PLAN")
    assert fb.collection["assessment"]["verdict"] == "PASS"
    assert fc.collection["assessment"]["verdict"] == "FAIL"
    base = build(lab, items)
    for order in itertools.permutations(base["vulnerabilities"]):
        doc = deepcopy(base)
        by_id = {v["vulnerability_id"]: v for v in doc["vulnerabilities"]}
        doc["vulnerabilities"] = [by_id[v["vulnerability_id"]] for v in order]
        group = group_of(doc)
        cmp = group["assessment_comparison"]
        assert cmp["status"] == "disputed"
        assert cmp["published_fail_records_disputed"] == ["v-wa"]
        assert group["worker_runs_count"] == 3 and group["finding_records_count"] == 3


def test_candidate_group_differing_targets_without_link_is_not_disputed():
    lab, items = conflict_lab([
        ("wa", "error", "http://localhost/items?id=alpha"),
        ("wb", "validation", "http://localhost/items?id=beta"),
    ])
    (_, fa), (_, fb) = items
    assert (fa.verdict, fb.verdict) == ("FAIL", "PASS")
    rows, _, _ = rows_of(build(lab, items))
    assert all(r["evidence_shape_diagnosis"] != "candidate_conflict_linked" for r in rows.values())
    cmp = group_of(build(lab, items))["assessment_comparison"]
    assert cmp["status"] == "differing_results_comparability_not_established"
    # No verified comparison pair: no record is implicated as disputed.
    assert cmp["published_fail_records_disputed"] == []
    assert "verified_conflict_pairs" not in cmp


# 6. Unrecognized reason code


def test_unrecognized_reason_code_is_never_verified_consistent():
    lab, f = exceeded()
    doc = build(lab, [("w", f)])
    vuln(doc)["finding"]["reason_code"] = "BRAND_NEW_REASON"
    rows, _, reasons = rows_of(doc)
    check(rows["v-w"], "unrecognized_reason_code_shape", ND)
    assert reasons == set()


# 7. Archived old shapes


def test_archived_incomplete_test_ten_transactions_is_contamination():
    assert legacy_classification(legacy_report(10))["evidence_shape_diagnosis"] == (
        "sample_scope_contamination"
    )


def test_archived_incomplete_test_rows_rationale_nine_items_txs():
    row = legacy_classification(legacy_report(9))
    assert row["evidence_shape_diagnosis"] == "incompatible_response_contract_missing_rows"
    assert row["snapshot_consistency"] == OK


# Implementation review (Astra) regressions


def test_scope_exceeded_without_plan_collection_is_not_verified():
    lab, f = exceeded()
    doc = build(lab, [("w", f)])
    del vuln(doc)["finding"]["collection"]
    check(one(doc), ND, ND)


@pytest.mark.parametrize("damage", ("no_accounting", "other_worker", "no_plan_id"))
def test_scope_exceeded_missing_plan_provenance_is_not_derivable(damage):
    lab, f = exceeded()
    doc = build(lab, [("w", f)])
    collection = vuln(doc)["finding"]["collection"]
    if damage == "no_accounting":
        del collection["accounting"]
    elif damage == "other_worker":
        collection["accounting"]["recorded_after_plan"]["worker_run_id"] = "someone-else"
    else:
        del collection["plan_id"]
    check(one(doc), ND, ND)


def test_scope_exceeded_ordered_ids_disagreeing_with_cited_records_is_inconsistent():
    lab, f = exceeded()
    doc = build(lab, [("w", f)])
    shown = vuln(doc)["finding"]["collection"]["accounting"]["recorded_after_plan"]
    shown["transaction_ids"][0], shown["transaction_ids"][1] = (
        shown["transaction_ids"][1], shown["transaction_ids"][0])
    check(one(doc), BAD, BAD)


@pytest.mark.parametrize("verdict", ("PASS", "FAIL"))
@pytest.mark.parametrize("factory", ("exceeded", "probed"))
def test_scoped_code_with_non_review_verdict_is_inconsistent(verdict, factory):
    lab, f = exceeded() if factory == "exceeded" else probed()
    doc = build(lab, [("w", f)])
    vuln(doc)["finding"]["verdict"] = verdict
    row = one(doc)
    check(row, BAD, BAD)


def test_scoped_code_without_general_profile_is_inconsistent():
    lab, f = exceeded()
    doc = build(lab, [("w", f)])
    vuln(doc)["finding"]["limitations"] = ["some other profile"]
    check(one(doc), BAD, BAD)


def test_out_of_vocabulary_baseline_key_is_not_published():
    lab, f = contract({"items": [{"id": 1}], "widgetName": "x"})
    assert "widgetName" not in f.rationale
    doc = build(lab, [("w", f)])
    _, view, _ = rows_of(doc)
    row = one(doc)
    assert row["observed_baseline_json_keys"] == {
        "status": "observed", "value": ["items"], "out_of_vocabulary_keys_count": 1,
    }
    assert "widgetName" not in json.dumps(view)


def test_unstable_mismatch_wording_describes_mixture():
    lab, f = contract(lambda n: ITEMS if n == 0 else {"rows": [[1, "alpha"]]})
    assert "섞여 있음" in f.rationale and "6건 중" in f.rationale
    assert "첫 정상 기준 응답만" not in f.rationale
    check(one(build(lab, [("w", f)])), "inconsistent_baseline_response_contract", OK)


def test_prior_probe_sent_after_window_start_is_inconsistent():
    lab, f = probed()
    doc = build(lab, [("w", f)])
    tx_of(doc, "w", 9)["execution"]["sent_at"] = "2999-01-01T00:00:00+00:00"
    check(one(doc), BAD, BAD)


def test_prior_probe_without_timestamp_is_not_derivable():
    lab, f = probed()
    doc = build(lab, [("w", f)])
    del tx_of(doc, "w", 9)["execution"]["sent_at"]
    check(one(doc), ND, ND)


def test_prior_probe_overlapping_plan_window_is_inconsistent():
    lab, f = probed()
    doc = build(lab, [("w", f)])
    window_id = vuln(doc)["finding"]["evidence"][0]["call_id"]
    collection = vuln(doc)["finding"]["collection"]
    collection["prior_probe_transactions"]["transaction_ids"] = [window_id]
    collection["pre_plan_transactions"]["transaction_ids"] = [window_id]
    vuln(doc)["finding"]["evidence"][9]["call_id"] = window_id
    snap(doc, "w", tx_of(doc, "w", 0)["transaction_id"])  # still resolvable
    row = one(doc)
    assert row["snapshot_consistency"] != OK


def test_peer_whose_records_contradict_its_assessment_is_inconsistent():
    lab, items = conflict_lab(AB)
    doc = build(lab, items)
    for index in (1, 4, 7):  # peer claimed FAIL, but its archived mutations now look clean
        response = tx_of(doc, "wa", index)["response"]
        response["status"] = 200
        response["body"]["text"] = json.dumps({"rows": [[1, "alpha"]]})
    rows, _, _ = rows_of(doc)
    check(rows["v-wb"], BAD, BAD)


def test_peer_with_incomplete_evidence_is_not_derivable():
    lab, items = conflict_lab(AB)
    doc = build(lab, items)
    v = vuln(doc, "wa")
    v["finding"]["evidence"] = v["finding"]["evidence"][:5]
    v["snapshot_ids"] = v["snapshot_ids"][:5]
    rows, _, _ = rows_of(doc)
    check(rows["v-wb"], ND, ND)


@pytest.mark.parametrize("bad", ([1, 2], {"x": 1}, None))
def test_malformed_nested_plan_reference_keeps_report_readable(bad):
    lab, items = conflict_lab(AB)
    doc = build(lab, items)
    prior = vuln(doc, "wb")["finding"]["collection"]["candidate"]["prior_plans"][0]
    prior["plan_ref"]["plan_id"] = bad
    rows, view, _ = rows_of(doc)
    check(rows["v-wb"], ND, ND)
    assert rows["v-wa"]["verdict"] == "FAIL"  # the peer row is still reported
    json.dumps(view)


def test_header_order_does_not_change_comparability():
    lab, items = conflict_lab(AB)
    doc = build(lab, items)
    for index in range(9):
        tx_of(doc, "wb", index)["request"]["headers"].reverse()
    rows, _, _ = rows_of(doc)
    check(rows["v-wb"], "candidate_conflict_linked", OK)


def test_unrelated_fail_is_not_implicated_in_dispute():
    lab, items = conflict_lab(AB + [("wc", "error", "http://localhost/items?id=gamma")])
    (_, fa), (_, fb), (_, fc) = items
    assert fb.reason_code == "CONFLICTING_PRIOR_PLAN" and fc.verdict == "FAIL"
    cmp = group_of(build(lab, items))["assessment_comparison"]
    assert cmp["status"] == "disputed"
    assert cmp["verified_conflict_pairs"] == [["v-wa", "v-wb"]]
    assert cmp["published_fail_records_disputed"] == ["v-wa"]


def test_conflict_with_prior_probe_is_not_hidden():
    lab = Lab()
    fa = verify_worker(lab, "wa", make_worker(lab, "wa", "error"))
    lab.bind("wb")
    lab.send("wb", PROBE)
    assert not lab.plan("wb").is_error
    fb = verify_worker(lab, "wb", lab.send_planned("wb", mode="validation"))
    assert fb.reason_code == "CONFLICTING_PRIOR_PLAN"
    assert len(fb.evidence) == 10 and "수동 변조" in fb.rationale
    doc = build(lab, [("wa", fa), ("wb", fb)])
    rows, _, _ = rows_of(doc)
    check(rows["v-wb"], "candidate_conflict_linked", OK)
    assert group_of(doc)["assessment_comparison"]["status"] == "disputed"


# Re-review (Astra, da32bb1) counterexamples


def test_scope_exceeded_empty_preview_for_nonzero_count_is_inconsistent():
    lab, f = exceeded()
    doc = build(lab, [("w", f)])
    recorded = vuln(doc)["finding"]["collection"]["accounting"]["recorded_after_plan"]
    assert recorded["count"] == 10
    recorded["transaction_ids"] = []
    recorded["preview"] = True  # claims a capped preview with nothing shown
    row = one(doc)
    check(row, BAD, BAD)


def test_scope_exceeded_repeated_citation_is_not_verified():
    lab, f = exceeded()
    doc = build(lab, [("w", f)])
    v = vuln(doc)
    first = v["finding"]["evidence"][0]
    v["finding"]["evidence"][-1] = dict(first)
    v["snapshot_ids"][-1] = v["snapshot_ids"][0]
    v["finding"]["collection"]["accounting"]["recorded_after_plan"]["transaction_ids"][-1] = (
        first["call_id"])
    row = one(doc)
    assert row["snapshot_consistency"] != OK


def test_repeated_header_value_order_is_not_comparable():
    lab, items = conflict_lab(AB)
    doc = build(lab, items)
    for worker, values in (("wa", ("first", "second")), ("wb", ("second", "first"))):
        for index in range(9):
            headers = tx_of(doc, worker, index)["request"]["headers"]
            headers.extend({"name": "X-Context", "value": v} for v in values)
    rows, view, _ = rows_of(doc)
    assert rows["v-wb"]["evidence_shape_diagnosis"] != "candidate_conflict_linked"
    assert group_of(doc)["assessment_comparison"]["status"] != "disputed"


def test_peer_generic_500_does_not_support_fail():
    lab, items = conflict_lab(AB)
    doc = build(lab, items)
    for index in (1, 4, 7):
        response = tx_of(doc, "wa", index)["response"]
        response["status"] = 500
        response["body"]["text"] = "{}"
    rows, _, _ = rows_of(doc)
    assert rows["v-wb"]["evidence_shape_diagnosis"] != "candidate_conflict_linked"
    assert rows["v-wb"]["snapshot_consistency"] != OK
    cmp = group_of(doc)["assessment_comparison"]
    assert cmp["status"] != "disputed" and cmp["published_fail_records_disputed"] == []


@pytest.mark.parametrize("value", ("not-a-list", {"x": 1}, [[9, "other"]]))
def test_pass_requires_rows_list_matching_producer_convention(value):
    # Order BA: the PASS worker verifies first, so the FAIL worker's conflict links to it.
    lab, items = conflict_lab([AB[1], AB[0]])
    doc = build(lab, items)
    for index in (1, 4, 7):
        tx_of(doc, "wb", index)["response"].update(status=200)
        tx_of(doc, "wb", index)["response"]["body"]["text"] = json.dumps({"rows": value})
    rows, _, _ = rows_of(doc)
    assert rows["v-wa"]["evidence_shape_diagnosis"] != "candidate_conflict_linked"
    assert group_of(doc)["assessment_comparison"]["status"] != "disputed"
