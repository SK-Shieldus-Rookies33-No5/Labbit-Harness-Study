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
from dataclasses import asdict, replace
from pathlib import Path

import pytest
from oracle_support import Kit, Target, safe
from test_bola_case import stored_case  # noqa: F401  (fixture)

from base_harness.config import LoopLimits, PolicyConfig, ToolLimits
from base_harness.engine.run_state import _RunAccumulator
from base_harness.engine.run_state import _verifier_subject as run_state_verifier_subject
from base_harness.loop import AgentLoop
from base_harness.model import ScriptedClient
from base_harness.planner.iterative import (
    _findings_payload,
    _planner_findings,
    build_decision_messages,
    compute_budgets,
)
from base_harness.policy import DefaultPolicyGuard
from base_harness.supersession import links_for_records
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.builtin.bola.case import _read_subject
from base_harness.tools.builtin.oracle.catalog import ORACLE_KINDS
from base_harness.tools.builtin.sqli.sqlmap import _finding as sqlmap_finding
from base_harness.tools.builtin.sqli.sqlmap import _ScanResult
from base_harness.tools.builtin.sqli.sqlmap import _subject as sqlmap_subject
from base_harness.tools.builtin.xss.reflected_dom import _verdict_output, _xss_subject
from base_harness.tools.builtin.xss.verdict import bind_xss_scan_finding
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    AssurancePolicy,
    ExplorationState,
    Finding,
    FindingAssessment,
    FinishReason,
    Message,
    ModelResponse,
    ObjectiveSpec,
    RunResult,
    StopReason,
    SupersessionLink,
    ToolCall,
    ToolContext,
    ToolOutput,
    ToolSpec,
    Verdict,
    VerifierSubjectStamp,
    VulnerabilityRecord,
    VulnerabilityStatus,
    WorkerExecutionArtifact,
    to_jsonable,
)

ROOT = Path(__file__).resolve().parents[1]
STAMP = {"origin": "https://shop.test", "route": "/search", "parameters": ["q"],
         "authenticated": False}
REVIEW = Finding("sqli", Verdict.REVIEW, "maybe", "https://shop.test/search?q=1", "unsure")
SETTLED = Finding("sqli", Verdict.FAIL, "scan", "https://shop.test/search?q=1", "confirmed")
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
    # An explicit header is no host auth context: the subject says anonymous, which only ever
    # withholds a PASS link (RFC §1.4 M1).
    ({}, ["password"], False),
    ({"auth_context_id": "ctx"}, ["password"], True),
    # A path segment scan names no parameter: no parameter-level subject.
    ({"parameter": None, "path_segment_index": 1}, None, False),
])
def test_sqlmap_subject_names_the_scanned_route_and_parameter_and_the_finding_has_none(
    tmp_path, changes, parameters, authenticated,
):
    arguments = {k: v for k, v in {**SQLMAP_ARGS, **changes}.items() if v is not None}
    finding = sqlmap_finding(arguments, _scan_result(tmp_path), RECORDS)
    assert finding.verdict is Verdict.PASS and finding.collection is None
    assert sqlmap_subject(arguments, RECORDS) == {
        "origin": "http://127.0.0.1:9", "route": "/login", "parameters": parameters,
        "authenticated": authenticated,
    }


def test_sqlmap_subject_is_dropped_when_the_route_holds_a_call_secret():
    arguments = {**SQLMAP_ARGS, "url": "http://127.0.0.1:9/u/opaque-value-123/login?next=1"}
    assert sqlmap_subject(arguments, RECORDS, ["opaque-value-123"]) is None
    assert sqlmap_subject(arguments, RECORDS)["route"] == "/u/opaque-value-123/login"
    # The call's own credential header value (`Bearer top-secret`) is such a secret too.
    leaked = {**SQLMAP_ARGS, "url": "http://127.0.0.1:9/u/top-secret/login?next=1"}
    assert sqlmap_subject(leaked, RECORDS) is None


def test_oracle_subject_rides_beside_an_unstamped_finding(tmp_path):
    kind = next(kind for kind in sorted(ORACLE_KINDS) if kind != "sqli")
    with Target(safe) as target:
        output = Kit(tmp_path, target).call(kind)
        (finding,) = output.findings
    assert finding.verdict is Verdict.PASS and finding.collection is None
    assert "subject" not in output.content
    assert output.verifier_subject == {
        "origin": target.url, "route": "/search", "parameters": ["q"], "authenticated": False,
    }


def test_bola_read_case_subject_rides_beside_an_unstamped_finding(stored_case):  # noqa: F811
    _, _, verify = stored_case
    output = verify()
    (finding,) = output.findings
    assert "subject" not in (finding.collection or {})
    assert json.loads(output.content) == json.loads(json.dumps(asdict(finding)))
    # The object is a query value, which a subject cannot hold: parameters stay unknown.
    assert output.verifier_subject == {
        "origin": "https://bank.example", "route": "/api/account", "parameters": None,
        "authenticated": True,
    }


def _cross(url, *, auth="B", headers=()):
    return {"request": {"url": url, "auth_context_id": auth, "headers": list(headers)}}


def test_bola_path_object_subject_and_an_unusable_record_has_none():
    store = TransactionStore()
    cross = _cross("https://bank.example/api/accounts/11")
    assert _read_subject([{}, {}, cross], store, "run") == {
        "origin": "https://bank.example", "route": "/api/accounts/11", "parameters": [],
        "authenticated": True,
    }
    assert _read_subject([{}, {}, _cross("not a url")], store, "run") is None
    assert _read_subject([{}, {}, {}], store, "run") is None
    assert _read_subject([{}, {}], store, "run") is None


# BLOCK 2 (Astra 6.2 on cf97f27): the offline BOLA case returned the requester's synthetic
# bearer credential in `subject.route`. Each refused route has a credential-free twin above.
BOLA_TOKEN = "synthetic-requester-bearer-0123456789"


@pytest.mark.parametrize("url", [
    # The credential the case's own records carry in their Authorization header.
    f"https://bank.example/api/accounts/{BOLA_TOKEN}",
    f"https://bank.example/api/accounts/{BOLA_TOKEN.replace('-', '%2D')}",
    # Recognized by the shared redactor without any record.
    "https://bank.example/api/share/Bearer%20eyJhbGciOiJIUzI1NiJ9.e30.c2ln",
    "https://bank.example/api/share/access_token=sk-live-0123456789abcdef",
    "https://bank.example/api/cart;jsessionid=0123456789ABCDEF",
])
def test_bola_read_subject_never_carries_a_bearer_or_secret(url):
    store = TransactionStore()
    owner = _cross("https://bank.example/api/accounts/1", auth="A",
                   headers=[{"name": "Authorization", "value": f"Bearer {BOLA_TOKEN}"}])
    assert _read_subject([owner, {}, _cross(url)], store, "run") is None


def test_bola_read_subject_is_withheld_when_the_records_cannot_be_read_for_credentials():
    store = TransactionStore()
    cross = _cross("https://bank.example/api/accounts/11")
    deep = {"request": {"url": "https://bank.example/api/accounts/1", "headers": []},
            "response": {"status": 200, "headers": [],
                         "body": {"text": "[" * 5000 + "]" * 5000, "truncated": False}}}
    assert _read_subject([deep, {}, cross], store, "run") is None
    shallow = {**deep, "response": {**deep["response"], "body": {"text": "[[1]]"}}}
    assert _read_subject([shallow, {}, cross], store, "run") is not None


def test_bola_read_subject_is_withheld_when_the_run_secret_index_matches_or_is_unsure(
    monkeypatch,
):
    store = TransactionStore()
    cross = _cross("https://bank.example/api/accounts/11")
    for answer in (True, None):
        monkeypatch.setattr(store, "candidate_contains_run_secret",
                            lambda worker, path, answer=answer: answer)
        assert _read_subject([{}, {}, cross], store, "run") is None
    monkeypatch.setattr(store, "candidate_contains_run_secret", lambda worker, path: False)
    assert _read_subject([{}, {}, cross], store, "run") is not None


def test_xss_subject_and_output_leave_a_scope_mismatch_unstamped():
    probe = {"request": {"url": "https://site.test/page?q=probe&x=1", "auth_context_id": "owner"}}
    subject = _xss_subject(probe, {"parameter": "q"})
    assert subject == {"origin": "https://site.test", "route": "/page", "parameters": ["q"],
                       "authenticated": True}
    anonymous = _xss_subject({"request": {"url": "https://site.test/page?q=1"}}, {})
    assert anonymous["parameters"] is None and anonymous["authenticated"] is False
    finding = Finding("xss", Verdict.PASS, "t", "https://site.test/page", "r")
    observed = ["https://site.test/page"]
    matched = bind_xss_scan_finding(
        finding, ToolContext("w", "c", scan_check="xss", scan_target="https://site.test/page"),
        variant="reflected", observed_targets=observed)
    output = _verdict_output(matched, probe, {"parameter": "q"})
    assert output.verifier_subject == subject and matched.collection is None
    assert json.loads(output.content) == json.loads(json.dumps(asdict(matched)))
    mismatch = bind_xss_scan_finding(
        finding, ToolContext("w", "c", scan_check="xss", scan_target="https://site.test/other"),
        variant="reflected", observed_targets=observed)
    assert mismatch.verdict is Verdict.REVIEW
    assert _verdict_output(mismatch, probe, {"parameter": "q"}).verifier_subject is None


# --------------------------------------------------------------------------- planner projection


def test_planner_findings_drop_the_ledger_marker_and_only_the_given_positions():
    # A `subject` in a collection is no host marker (subjects are host-private): it reaches the
    # planner as any other collection member did before Iter42.
    marked = replace(SETTLED, collection={"subject": STAMP, "chain_evaluation": "X", "plan": 1})
    rows = _planner_findings((REVIEW, SETTLED, marked))
    assert [row["collection"] for row in rows] == [None, None, {"subject": STAMP, "plan": 1}]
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
    plain = _state(findings=(REVIEW, OTHER, SETTLED))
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


# --------------------------------------------------------------------------- host-private channel
# BLOCK 1 (Astra 6.2 on cf97f27): the subject left public bytes of legacy and non-tier runs
# unchanged only if it never enters a finding. It travels ToolOutput -> ToolResult -> the loop's
# RunResult.verifier_subjects -> the engine's private map, all in process.

LOOP_FINDING = Finding("bola", Verdict.REVIEW, "t", "BOLA case", "r",
                       collection={"chain_evaluation": "BOLA_CASE_READ_CONFIRMED"})
LOOP_SUBJECT = {"origin": "https://bank.test", "route": "/api/accounts/A1", "parameters": [],
                "authenticated": True}


class _Sink:
    def __init__(self) -> None:
        self.events: list = []

    def emit(self, *args, **kwargs) -> None:
        self.events.append((args, kwargs))


def _loop_run(subject, *, policy=None, **output):
    def handler(arguments, context):
        return ToolOutput(json.dumps(asdict(LOOP_FINDING), ensure_ascii=False),
                          findings=(LOOP_FINDING,), verifier_subject=subject, **output)

    registry = ToolRegistry()
    registry.register(ToolSpec("bola_verify_case", "verify", {"type": "object"}, handler))
    executor = DefaultToolExecutor(
        registry, DefaultPolicyGuard(PolicyConfig()), ToolLimits(timeout_s=30.0))
    sink = _Sink()
    client = ScriptedClient([
        ModelResponse(Message("assistant", "", tool_calls=(
            ToolCall("c1", "bola_verify_case", {}),)), FinishReason.TOOL_CALLS),
        ModelResponse(Message("assistant", "done"), FinishReason.STOP),
    ])
    loop = AgentLoop(client, registry, executor, sink,
                     LoopLimits(max_steps=6, max_tool_calls=40, repeat_call_limit=50),
                     assurance_policy=policy)
    return loop.run("task", run_id="w1"), sink


def _public(result, sink):
    data = to_jsonable(result)
    for volatile in ("started_at", "ended_at"):
        data.pop(volatile)
    return json.dumps([data, to_jsonable(sink.events)], ensure_ascii=False, sort_keys=True,
                      default=str)


@pytest.mark.parametrize("policy", [None, AssurancePolicy()], ids=["legacy", "tier_aware"])
def test_a_verifier_subject_changes_no_event_or_result_byte(policy):
    """The same worker run with and without the private subject: identical audit events (tool
    result content and finding included) and serialized result. Without a subject the tool is
    what it was at f11462a; the stamped run must still keep its subject, so an implementation
    that drops it everywhere fails here too."""
    stamped, stamped_sink = _loop_run(LOOP_SUBJECT, policy=policy)
    plain, plain_sink = _loop_run(None, policy=policy)
    assert _public(stamped, stamped_sink) == _public(plain, plain_sink)
    assert "subject" not in _public(stamped, stamped_sink)
    assert stamped.findings == plain.findings == (LOOP_FINDING,)
    assert stamped.verifier_subjects == (VerifierSubjectStamp("c1", 0, LOOP_SUBJECT),)
    assert plain.verifier_subjects == ()


@pytest.mark.parametrize("output", [{"is_error": True}, {"synthetic": True}])
def test_an_unsuccessful_or_synthetic_output_keeps_no_subject(output):
    result, _ = _loop_run(LOOP_SUBJECT, **output)
    assert result.verifier_subjects == ()


def _artifact(*subjects):
    result = RunResult("w1", "task", StopReason.COMPLETED, "", (LOOP_FINDING,), 1, 1, "", "",
                       verifier_subjects=subjects)
    return WorkerExecutionArtifact("i1", "w1", result, "", "")


def _assessment(**changes):
    base = FindingAssessment("unassessed", "R", "verifier", "bola_verify_case", "c1", "w1", 0, "")
    return replace(base, **changes)


def test_the_engine_reads_a_subject_only_for_the_verifier_call_that_produced_the_finding():
    stamp = VerifierSubjectStamp("c1", 0, LOOP_SUBJECT)
    assert run_state_verifier_subject(_artifact(stamp), 0, _assessment()) == LOOP_SUBJECT
    for changes in ({"producer_kind": "model"}, {"producer_call_id": "c2"},
                    {"finding_index": 1}):
        assert run_state_verifier_subject(_artifact(stamp), 0, _assessment(**changes)) is None
    assert run_state_verifier_subject(_artifact(stamp), 0, None) is None   # legacy run
    assert run_state_verifier_subject(_artifact(), 0, _assessment()) is None


def test_links_read_private_subjects_by_occurrence_id_and_never_the_collection():
    def row(vid, verdict, tier, collection=None):
        finding = Finding("bola", verdict, "t", "BOLA case", "r", collection=collection)
        return VulnerabilityRecord(
            vid, "run1", f"i-{vid}", "w", finding,
            VulnerabilityStatus.REVIEW if verdict is Verdict.REVIEW else VulnerabilityStatus.OPEN,
            assessment=_assessment(assurance_tier=tier, worker_run_id="w"))

    rows = [row("v1", Verdict.REVIEW, "unassessed"),
            row("v2", Verdict.FAIL, "specialist_verifier")]
    subjects = {"v1": LOOP_SUBJECT, "v2": LOOP_SUBJECT}
    assert links_for_records(rows, {}, subjects) == (
        SupersessionLink("v1", "v2", "settled", "host_subject"),)
    # Public rows alone (a restore) carry no subject; a planted collection is not one either.
    planted = [replace(r, finding=replace(r.finding, collection={"subject": LOOP_SUBJECT}))
               for r in rows]
    assert links_for_records(rows, {}) == links_for_records(planted, {}) == ()
