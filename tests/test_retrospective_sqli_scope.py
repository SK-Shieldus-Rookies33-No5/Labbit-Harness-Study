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


@pytest.mark.parametrize("damage", ("not_cited", "no_collection", "other_worker"))
def test_prior_probe_unlinkable_collection_is_not_derivable(damage):
    lab, f = probed()
    doc = build(lab, [("w", f)])
    found = vuln(doc)["finding"]
    if damage == "not_cited":
        found["collection"]["prior_probe_transactions"]["cited_in_evidence"] = 0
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
    tx_of(doc, "wa", 0)["request"]["headers"].append({"name": "x-tenant", "value": "two"})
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
    assert cmp["published_fail_records_disputed"] == ["v-wa"]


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
