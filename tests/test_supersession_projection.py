"""Iter42 slice 1 wiring: verifier subject stamps, the planner findings projection and the run
state's superseded positions.

Contract owners: `supersession.verifier_subject` (the stamp grammar `subject_key` trusts), the
stamping verifiers (`sqli/sqlmap.py`, `oracle/adapter.py`, `bola/case.py`, `xss/verdict.py` with
`xss/reflected_dom.py`), `planner/iterative._findings_payload` and
`engine/run_state._RunAccumulator`. If they break, a REVIEW is closed by a result about another
parameter or principal, the planner loses or keeps rows the RFC says it should not, or legacy
planner input and report-v2 bytes change.

Expected values come from RFC §1.3 and §1.5 and from each test's own inputs. Scripted inputs
only; nothing here contacts a target or a model provider.
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from oracle_support import Kit, Target, safe
from test_bola_case import stored_case  # noqa: F401  (fixture)

from base_harness.config import LoopLimits
from base_harness.engine.run_state import _RunAccumulator
from base_harness.planner.iterative import (
    _findings_payload,
    _planner_findings,
    build_decision_messages,
    compute_budgets,
)
from base_harness.report.json_reporter import public_finding
from base_harness.tools import ToolRegistry
from base_harness.tools.builtin.bola.case import _with_read_subject
from base_harness.tools.builtin.oracle.catalog import ORACLE_KINDS
from base_harness.tools.builtin.sqli.sqlmap import _finding as sqlmap_finding
from base_harness.tools.builtin.sqli.sqlmap import _ScanResult
from base_harness.tools.builtin.xss.reflected_dom import _xss_subject
from base_harness.tools.builtin.xss.verdict import bind_xss_scan_finding
from base_harness.types import (
    AssurancePolicy,
    ExplorationState,
    Finding,
    ObjectiveSpec,
    SupersessionLink,
    ToolContext,
    Verdict,
    VulnerabilityRecord,
    VulnerabilityStatus,
)

ROOT = Path(__file__).resolve().parents[1]
STAMP = {"origin": "https://shop.test", "route": "/search", "parameters": ["q"],
         "authenticated": False}
REVIEW = Finding("sqli", Verdict.REVIEW, "maybe", "https://shop.test/search?q=1", "unsure")
SETTLED = Finding("sqli", Verdict.FAIL, "scan", "https://shop.test/search?q=1", "confirmed",
                  collection={"subject": STAMP})
OTHER = Finding("xss", Verdict.REVIEW, "other", "https://shop.test/page", "unsure")


# --------------------------------------------------------------------------- verifier stamps


def _scan_result(tmp_path) -> _ScanResult:
    return _ScanResult(
        report={"success": True, "error": ["all tested parameters do not appear to be injectable"],
                "meta": {"sqlmap_version": "fake/1"}},
        console="clean negative", har=None, request_count=3, return_code=0, timed_out=False,
        budget_exceeded=False, scope_violation="", transport_mismatch=False, techniques=[],
        version="fake/1", directory=tmp_path,
    )


SQLMAP_ARGS = {
    "url": "http://127.0.0.1:9/login?next=%2Fhome", "method": "POST",
    "headers": {"Authorization": "Bearer top-secret"}, "body": "user=foo&password=bar",
    "parameter": "password", "technique": "boolean", "level": 1, "max_requests": 10,
}
RECORDS = [{"transaction_id": "scan", "producer_call_id": "scan",
            "response": {"status": 200, "body": {"text": "ok", "truncated": False}},
            "execution": {"error": None}}]


@pytest.mark.parametrize(("changes", "parameters", "authenticated"), [
    # An explicit header is no host auth context: the stamp says anonymous, which only ever
    # withholds a PASS link (RFC §1.4 M1).
    ({}, ["password"], False),
    ({"auth_context_id": "ctx"}, ["password"], True),
    # A path segment scan names no parameter: no parameter-level subject.
    ({"parameter": None, "path_segment_index": 1}, None, False),
])
def test_sqlmap_finding_stamps_the_scanned_route_and_parameter(
    tmp_path, changes, parameters, authenticated,
):
    arguments = {k: v for k, v in {**SQLMAP_ARGS, **changes}.items() if v is not None}
    finding = sqlmap_finding(arguments, _scan_result(tmp_path), RECORDS)
    assert finding.verdict is Verdict.PASS
    assert finding.collection == {"subject": {
        "origin": "http://127.0.0.1:9", "route": "/login", "parameters": parameters,
        "authenticated": authenticated,
    }}


def test_oracle_finding_stamps_the_replayed_route_and_target_parameter(tmp_path):
    kind = next(kind for kind in sorted(ORACLE_KINDS) if kind != "sqli")
    with Target(safe) as target:
        output = Kit(tmp_path, target).call(kind)
        (finding,) = output.findings
    assert finding.verdict is Verdict.PASS
    assert finding.collection == {"subject": {
        "origin": target.url, "route": "/search", "parameters": ["q"], "authenticated": False,
    }}


def test_bola_read_case_stamps_the_cross_request_route(stored_case):  # noqa: F811
    _, _, verify = stored_case
    (finding,) = verify().findings
    # The object is a query value, which a subject cannot hold: parameters stay unknown.
    assert finding.collection["subject"] == {
        "origin": "https://bank.example", "route": "/api/account", "parameters": None,
        "authenticated": True,
    }


def test_bola_path_object_stamps_its_route_and_an_unusable_record_stays_unstamped():
    plain = Finding("bola", Verdict.REVIEW, "t", "BOLA case", "r")
    cross = {"request": {"url": "https://bank.example/api/accounts/11", "auth_context_id": "B"}}
    assert _with_read_subject(plain, cross).collection == {"subject": {
        "origin": "https://bank.example", "route": "/api/accounts/11", "parameters": [],
        "authenticated": True,
    }}
    assert _with_read_subject(plain, {"request": {"url": "not a url"}}) == plain
    assert _with_read_subject(plain, {}) == plain


def test_xss_subject_and_binding_stamp_only_a_finding_bound_to_what_was_collected():
    probe = {"request": {"url": "https://site.test/page?q=probe&x=1", "auth_context_id": "owner"}}
    subject = _xss_subject(probe, {"parameter": "q"})
    assert subject == {"origin": "https://site.test", "route": "/page", "parameters": ["q"],
                       "authenticated": True}
    anonymous = _xss_subject({"request": {"url": "https://site.test/page?q=1"}}, {})
    assert anonymous["parameters"] is None and anonymous["authenticated"] is False
    finding = Finding("xss", Verdict.PASS, "t", "https://site.test/page", "r")
    observed = ["https://site.test/page"]
    unbound = bind_xss_scan_finding(finding, ToolContext("w", "c"), variant="reflected",
                                    observed_targets=observed, subject=subject)
    assert unbound.collection == {"subject": subject}
    matched = bind_xss_scan_finding(
        finding, ToolContext("w", "c", scan_check="xss", scan_target="https://site.test/page"),
        variant="reflected", observed_targets=observed, subject=subject)
    assert matched.collection == {"subject": subject}
    mismatch = bind_xss_scan_finding(
        finding, ToolContext("w", "c", scan_check="xss", scan_target="https://site.test/other"),
        variant="reflected", observed_targets=observed, subject=subject)
    assert mismatch.verdict is Verdict.REVIEW and mismatch.collection is None
    # Without a subject the binding is what it was before the stamp existed.
    assert bind_xss_scan_finding(finding, ToolContext("w", "c"), variant="reflected",
                                 observed_targets=observed) == finding


def test_report_v2_leaves_the_stamp_out_and_still_matches_its_schema():
    schema = json.loads((ROOT / "schemas" / "report-v2.schema.json").read_text("utf-8"))
    validate = Draft202012Validator(schema["$defs"]["collection"]).is_valid
    unstamped = replace(SETTLED, collection=None)
    assert public_finding(SETTLED) == public_finding(unstamped)
    assert "collection" not in public_finding(SETTLED)
    stage = {"status": "complete", "planned": "1/1", "total": 1, "outside_plan": 0,
             "unclassified": 0, "stages": {"s": {"expected": 1, "collected": 1, "missing": 0,
                                                 "excess": 0}}}
    both = replace(SETTLED, collection={**stage, "subject": STAMP})
    assert public_finding(both)["collection"] == stage and validate(stage)


# --------------------------------------------------------------------------- planner projection


def test_planner_findings_drop_host_markers_and_only_the_given_positions():
    marked = replace(SETTLED, collection={"subject": STAMP, "chain_evaluation": "X", "plan": 1})
    rows = _planner_findings((REVIEW, SETTLED, marked))
    assert [row["collection"] for row in rows] == [None, None, {"plan": 1}]
    assert [row["title"] for row in _planner_findings((REVIEW, SETTLED), {0})] == ["scan"]


def _state(**changes) -> ExplorationState:
    return replace(ExplorationState(run_id="run1", findings=(REVIEW, OTHER, SETTLED)), **changes)


def test_lineage_findings_payload_drops_superseded_rows_and_counts_them():
    state = _state(superseded_finding_indexes=(0, 7))
    payload = _findings_payload(state, lineage=True)
    assert list(payload) == ["findings", "findings_superseded_count"]
    assert [row["title"] for row in payload["findings"]] == ["other", "scan"]
    assert payload["findings_superseded_count"] == 1     # the out-of-range position counts not
    assert _findings_payload(_state(), lineage=True) == {
        "findings": _planner_findings(_state().findings)}


def test_legacy_findings_payload_and_decision_bytes_ignore_supersession_and_stamps():
    spec = ObjectiveSpec("check")
    plain = _state(findings=(REVIEW, OTHER, replace(SETTLED, collection=None)))
    linked = _state(superseded_finding_indexes=(0,))
    assert _findings_payload(linked, lineage=False) == _findings_payload(plain, lineage=False)

    def messages(state):
        budgets = compute_budgets(spec, state, None, None, None)
        return [m.content for m in build_decision_messages(
            spec, state, ToolRegistry(), LoopLimits(), 1, budgets)]

    assert messages(linked) == messages(plain)


# --------------------------------------------------------------------------- run state


def _accumulator(*, tier_aware: bool = True) -> _RunAccumulator:
    policy = AssurancePolicy() if tier_aware else None
    acc = _RunAccumulator("run1", ObjectiveSpec("check"), policy)
    for n, finding in enumerate((REVIEW, OTHER, SETTLED), start=1):
        acc.findings.append(finding)
        acc.public_findings.append(finding)
        acc.vulnerabilities.append(VulnerabilityRecord(
            f"vuln-run1-{n}", "run1", f"i{n}", f"w{n}", finding, VulnerabilityStatus.REVIEW))
    return acc


def test_settled_links_become_state_positions_and_never_reach_public_state():
    acc = _accumulator()
    acc.supersession = (
        SupersessionLink("vuln-run1-1", "vuln-run1-3", "settled", "host_subject"),
        SupersessionLink("vuln-run1-2", "vuln-run1-3", "restated", "host_subject"),
    )
    assert acc.superseded_finding_indexes() == (0,)
    assert acc.build_state().superseded_finding_indexes == (0,)
    assert acc.build_public_state().superseded_finding_indexes == ()
    # Records and findings that no longer line up cannot be attributed: nothing is dropped.
    acc.findings.pop()
    assert acc.superseded_finding_indexes() == ()


def test_refresh_keeps_no_links_without_an_assurance_policy_or_lineage():
    acc = _accumulator(tier_aware=False)
    acc.supersession = (SupersessionLink("vuln-run1-1", "vuln-run1-3", "settled", "x"),)
    acc.refresh_supersession(None)   # legacy engine: the round input is never read
    assert acc.supersession == ()
    lineage_off = _accumulator()
    lineage_off.refresh_supersession(None)
    assert lineage_off.supersession == ()
