"""ENH-05 `file_download_verify_flow`: one call = plan + planned GETs + the chain verifier.

Contract owners: `tools/builtin/file_download/flow.py` (the facade), `AgentLoop` (the
`VerifiedFileDownloadExecution` it records for the flow) and `settlement._file_download_proofs`
(the receipt row). Expected values come from the existing chain contract: the same
`ObservedDownloadCase.plan()` URLs in order, the same `evaluate_observed` verdict, the same
one-plan / one-finding / equivalent-surface rules, and the worker's own `http_request` gates
for every GET. What a user would observe if these broke: a PASS/FAIL whose probes bypassed the
worker's scope or approval, a finding graded on a partial or cherry-picked sequence, or a
settlement receipt for captures the verifier call never produced.

All HTTP stays inside httpx.MockTransport; stores, default_tools wiring, executor and guard are
real (the Iter42 `Kit`)."""

from __future__ import annotations

import functools
import json
from dataclasses import asdict, replace
from typing import Any

import httpx
import pytest

import tests.test_auth_ensure as ensure_module
from base_harness.config import Approval, LoopLimits
from base_harness.loop import AgentLoop
from base_harness.settlement import _file_download_proofs
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.common.auth_handoff import HostGet
from base_harness.tools.builtin.common.request_budget import NetworkRequestBudget
from base_harness.tools.builtin.file_download.flow import (
    ALREADY_RECORDED,
    CREDENTIAL_NOT_REPLAYABLE,
    DIFFERENT_PLAN,
    FILE_DOWNLOAD_VERIFY_FLOW_TOOL,
    file_download_verify_flow_tool,
    flow_transaction_id,
)
from base_harness.tools.builtin.file_download.observed import (
    ObservedDownloadCase,
    TraversalProfile,
    evaluate_observed,
)
from base_harness.tools.builtin.file_download.plan import DownloadPlans
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    EvidenceRef,
    EvidenceSnapshot,
    Finding,
    IntentExecutionSummary,
    PolicyDecision,
    RunResult,
    StopReason,
    ToolActivitySummary,
    ToolCall,
    ToolContext,
    ToolStatus,
    Verdict,
    VerifiedFileDownloadExecution,
    WorkerExecutionArtifact,
)
from base_harness.verdict_tiers import owned_http_anchor
from base_harness.worker_profiles import VERIFIER_GATES, load_profiles
from tests.test_auth_ensure import ORIGIN, RUN, Kit
from tests.test_loop import ScriptedModel, Sink, response

WORKER = "fd-worker"
PATH = "/files/download"
URL = ORIGIN + PATH + "?file=report.pdf"
TWO_SELECTOR_URL = ORIGIN + "/download/report.pdf?file=report.pdf"
PROFILE = TraversalProfile("/etc/passwd", max_depth=2, expected_markers=("root:", ":0:0:"))
PASSWD = "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"
TOKEN = "FLOW-BEARER-5d1e"
SELECTOR = {"baseline_transaction_id": "base", "mutation_location": "query", "parameter": "file"}


@pytest.fixture
def make_kit(monkeypatch):
    """The Iter42 kit with the configured traversal target, wired as app.py wires it."""

    def make(**options: Any) -> Kit:
        monkeypatch.setattr(ensure_module, "default_tools", functools.partial(
            default_tools, file_download_profile=options.pop("profile", PROFILE),
        ))
        return Kit(**options)

    return make


def _serve(kit: Kit, *, leak: bool = True, path: str = PATH) -> None:
    """A download endpoint: the PDF for the observed file, the passwd file for a traversal
    probe when `leak`, else 404."""

    def respond(request: httpx.Request) -> httpx.Response:
        name = request.url.params.get("file", "")
        if name == "report.pdf":
            return httpx.Response(
                200, content=b"%PDF-1.4 report", headers={"Content-Type": "application/pdf"},
            )
        if leak and name.endswith("etc/passwd") and name.startswith("../"):
            return httpx.Response(200, text=PASSWD, headers={"Content-Type": "text/plain"})
        return httpx.Response(404, text="not found")

    kit.target.paths[path] = respond


def _call(kit: Kit, name: str, arguments: dict[str, Any], call_id: str, *evidence: str):
    kit.bind(WORKER)
    return kit.executor.execute(
        ToolCall(call_id, name, arguments),
        ToolContext(WORKER, call_id, evidence_ids=frozenset(evidence)),
    )


def _observe(kit: Kit, url: str = URL, **extra: Any) -> None:
    observed = _call(kit, "http_request", {"url": url, **extra}, "base")
    assert observed.status is ToolStatus.OK, observed.content


def _flow(kit: Kit, call_id: str = "flow", arguments: dict[str, Any] | None = None):
    return _call(kit, FILE_DOWNLOAD_VERIFY_FLOW_TOOL, arguments or SELECTOR, call_id, "base")


def _planned_urls(kit: Kit, url: str = URL) -> list[str]:
    case = ObservedDownloadCase.from_record(
        kit.traffic.get(WORKER, "base"), location="query", parameter="file",
        probe_values=None, profile=PROFILE,
    )
    assert case.baseline_url == url
    return [request["url"] for request in case.plan()]


# --------------------------------------------------------------------------- registration


def test_flow_is_registered_only_with_the_host_get_binding_and_no_operator_case():
    kit = Kit()
    # No HostGetSender (no guard check of the real http_request): never offered.
    names = {spec.name for spec in default_tools(TransactionStore(), kit.limits)}
    assert FILE_DOWNLOAD_VERIFY_FLOW_TOOL not in names
    spec = kit.registry.get(FILE_DOWNLOAD_VERIFY_FLOW_TOOL)
    assert spec is not None and spec.self_authorizing and not spec.mutating
    # Same selector schema as file_download_plan (the observed form).
    assert spec.parameters == kit.registry.get("file_download_plan").parameters
    # An operator-controlled case keeps the chain tools only.
    unwired = Kit(wired=False)
    assert unwired.registry.get(FILE_DOWNLOAD_VERIFY_FLOW_TOOL) is None


def test_flow_is_a_file_download_gate_tool_of_the_proof_profile():
    assert VERIFIER_GATES["file_download"] == (
        "file_download_proof", frozenset({"file_download_verify", "file_download_verify_flow"}),
    )
    allowed = load_profiles()["file_download_proof"].allowed_tools
    assert "file_download_verify_flow" in allowed and "file_download_verify" in allowed


# --------------------------------------------------------------------------- the one call


def test_one_call_sends_the_plan_in_order_and_records_the_chain_verifier_finding(make_kit):
    kit = make_kit()
    _serve(kit)
    _observe(kit)
    planned = _planned_urls(kit)

    result = _flow(kit)

    assert result.status is ToolStatus.OK, result.content
    (finding,) = result.findings
    assert (finding.check, finding.verdict, finding.reason_code) == (
        "file-download-path-traversal", Verdict.FAIL, "TRAVERSAL_TARGET_CONTENT_OBSERVED")
    # Exactly the observed GET plus the planned GETs, in plan order, all GET.
    sent = kit.target.requests
    assert [(r.method, str(r.url)) for r in sent] == [("GET", URL)] + [
        ("GET", url) for url in planned
    ]
    ids = [flow_transaction_id("flow", index) for index in range(1, len(planned) + 1)]
    assert list(dict.fromkeys(ref.call_id for ref in finding.evidence)) == ["base", *ids]
    for transaction_id in ids:
        stored = kit.traffic.get(WORKER, transaction_id)
        assert stored["producer_call_id"] == "flow"
        assert owned_http_anchor(stored, call_id=transaction_id, worker_run_id=WORKER)
    # The same verifier as file_download_verify, on the same records.
    case = ObservedDownloadCase.from_record(
        kit.traffic.get(WORKER, "base"), location="query", parameter="file",
        probe_values=None, profile=PROFILE,
    )
    records = [kit.traffic.get(WORKER, cid) for cid in ["base", *ids]]
    assert finding == evaluate_observed(case, records, 0)
    assert json.loads(result.content) == json.loads(json.dumps(asdict(finding)))
    # Redaction parity: only the configured marker quotes, never the disclosed file body.
    assert "daemon:x:1:1" not in result.content
    assert {ref.quote for ref in finding.evidence if ref.field == "/response/body/text"} == {
        "root:", ":0:0:"}


def test_blocked_probes_are_review_and_a_second_call_sends_nothing(make_kit):
    kit = make_kit()
    _serve(kit, leak=False)
    _observe(kit)
    first = _flow(kit)
    (finding,) = first.findings
    assert finding.verdict is Verdict.REVIEW
    count = len(kit.target.requests)

    again = _flow(kit, "flow-2")
    assert again.status is ToolStatus.ERROR and again.findings == ()
    assert again.content == ALREADY_RECORDED
    assert len(kit.target.requests) == count
    # The chain verifier shares the one-finding rule.
    verify = _call(kit, "file_download_verify", {"transaction_ids": ["base"]}, "v", "base")
    assert verify.status is ToolStatus.ERROR and verify.findings == ()


# ------------------------------------------------------------------ refusals before any send


def test_baseline_must_be_cited_evidence_of_this_worker(make_kit):
    kit = make_kit()
    _serve(kit)
    _observe(kit)
    result = _call(kit, FILE_DOWNLOAD_VERIFY_FLOW_TOOL, SELECTOR, "flow")  # no evidence IDs
    assert result.status is ToolStatus.ERROR and result.findings == ()
    assert result.content == "Use an observed HTTP download from this run"
    assert len(kit.target.requests) == 1
    # Paired: the same call citing the observed GET runs.
    assert _flow(kit, "flow-2").status is ToolStatus.OK


def test_other_attempts_on_the_endpoint_refuse_before_anything_is_sent(make_kit):
    kit = make_kit()
    _serve(kit)
    _observe(kit)
    assert _call(kit, "http_request", {"url": URL}, "again").status is ToolStatus.OK
    result = _flow(kit)
    assert result.status is ToolStatus.ERROR and result.findings == ()
    document = json.loads(result.content)
    assert document["error"] == "download_endpoint_history_not_clean"
    assert document["endpoint_attempt_count"] == 2
    assert len(kit.target.requests) == 2


def test_a_different_plan_of_the_run_refuses_before_anything_is_sent(make_kit):
    kit = make_kit()
    kit.target.paths["/download/report.pdf"] = lambda request: httpx.Response(
        200, content=b"%PDF", headers={"Content-Type": "application/pdf"},
    )
    _observe(kit, TWO_SELECTOR_URL)
    planned = _call(kit, "file_download_plan", {
        "baseline_transaction_id": "base", "mutation_location": "path_segment",
        "path_segment_index": 2,
    }, "plan", "base")
    assert planned.status is ToolStatus.OK, planned.content
    result = _flow(kit)
    assert (result.status, result.content) == (ToolStatus.ERROR, DIFFERENT_PLAN)
    assert len(kit.target.requests) == 1


def test_invalid_selector_names_the_valid_selectors_and_sends_nothing(make_kit):
    kit = make_kit()
    _serve(kit)
    _observe(kit)
    result = _flow(kit, arguments={**SELECTOR, "parameter": "'file'"})
    assert result.status is ToolStatus.ERROR
    assert '"parameter": "file"' in result.content
    assert "without quotes" in result.content
    assert len(kit.target.requests) == 1


def test_exact_get_scope_refusal_is_a_policy_block_with_nothing_sent(make_kit):
    kit = make_kit(url_check=lambda url: url == URL)
    _serve(kit)
    _observe(kit)
    result = _flow(kit)
    assert result.status is ToolStatus.BLOCKED and result.findings == ()
    assert result.content.endswith("nothing was sent")
    assert len(kit.target.requests) == 1


def test_narrowed_http_request_without_the_probe_urls_refuses_every_send(make_kit):
    kit = make_kit()
    _serve(kit)
    _observe(kit)
    # A worker catalog without http_request: the host sends nothing for it.
    executor = kit.worker(FILE_DOWNLOAD_VERIFY_FLOW_TOOL)
    result = executor.execute(
        ToolCall("flow", FILE_DOWNLOAD_VERIFY_FLOW_TOOL, SELECTOR),
        ToolContext(WORKER, "flow", evidence_ids=frozenset({"base"})),
    )
    assert result.status is ToolStatus.BLOCKED and result.findings == ()
    assert len(kit.target.requests) == 1


# --------------------------------------------------------------------------- approval and auth


def test_each_get_spends_the_workers_http_request_approval_and_exhaustion_records_nothing(
    make_kit,
):
    kit = make_kit(require_permissions=True)
    kit.guard.grant_http_permission(Approval("APR-dl", "http_request", "GET", ORIGIN + PATH, 4))
    _serve(kit)
    _observe(kit)  # spends 1 of 4
    result = _flow(kit)
    assert result.status is ToolStatus.ERROR and result.findings == ()
    document = json.loads(result.content)
    assert document["error"] == "incomplete_download_plan"
    assert document["stopped_at_planned_request"] == 4
    assert document["sent_transaction_ids"] == [
        flow_transaction_id("flow", index) for index in (1, 2, 3)
    ]
    assert "blocked by policy" in document["refusal"]
    # The guard refused GET 4 before the send, so no record exists for it: the diagnostic
    # says so instead of omitting the field.
    assert document["failed_transaction_id"] is None
    assert document["refused_before_send"] is True
    assert kit.traffic.get(WORKER, flow_transaction_id("flow", 4)) is None
    assert len(kit.target.requests) == 4  # never past the approval
    assert result.approval_ref == "APR-dl"
    # A partial sequence is never graded: the run holds no finding, and the chain verifier
    # cannot grade it either.
    verify = _call(kit, "file_download_verify", {
        "transaction_ids": ["base", *document["sent_transaction_ids"]],
    }, "v", "base", *document["sent_transaction_ids"])
    assert verify.findings == ()


def test_sufficient_approval_is_spent_once_per_planned_get(make_kit):
    kit = make_kit(require_permissions=True)
    kit.guard.grant_http_permission(Approval("APR-dl", "http_request", "GET", ORIGIN + PATH, 7))
    _serve(kit)
    _observe(kit)
    result = _flow(kit)
    assert result.status is ToolStatus.OK, result.content
    assert (result.approval_ref, result.approval_remaining) == ("APR-dl", 0)


def test_observed_auth_context_is_reused_for_every_get_and_never_shown(make_kit):
    kit = make_kit()
    kit.auth.register("ctx-dl", origin=ORIGIN, headers={"Authorization": f"Bearer {TOKEN}"})
    _serve(kit)
    _observe(kit, auth_context_id="ctx-dl")
    result = _flow(kit)
    assert result.status is ToolStatus.OK, result.content
    assert len(kit.target.requests) == 7
    assert all(r.headers.get("authorization") == f"Bearer {TOKEN}" for r in kit.target.requests)
    assert TOKEN not in result.content
    for index in range(1, 7):
        stored = kit.traffic.get(WORKER, flow_transaction_id("flow", index))
        assert stored["request"]["auth_context_id"] == "ctx-dl"


# ------------------------------------------------------------- mid-sequence refusal (unit)


class _Sender:
    """A HostGetSender double: every precheck passes; GET number `refuse_at` is refused."""

    def __init__(self, store: TransactionStore, refuse_at: int, *, blocked: bool) -> None:
        self.store, self.refuse_at, self.blocked, self.sent = store, refuse_at, blocked, 0

    def precheck(self, url: str, context: ToolContext, *, auth_context_id=None):
        return None

    def get(self, url: str, context: ToolContext, *, transaction_id: str, auth_context_id=None):
        if self.sent + 1 == self.refuse_at:
            return HostGet(refusal="blocked by policy [x]: no", policy_blocked=self.blocked)
        self.sent += 1
        record = _download_record(transaction_id, url)
        record["producer_call_id"] = context.call_id
        self.store.add(context.run_id, record)
        return HostGet(record=record)


def _download_record(cid: str, url: str, *, run_id: str = WORKER) -> dict[str, Any]:
    return {
        "run_id": run_id, "transaction_id": cid,
        "request": {
            "method": "GET", "url": url, "headers": [],
            "body": {"state": "not_applicable", "text": "", "truncated": False},
        },
        "response": {
            "status": 200, "headers": [{"name": "Content-Type", "value": "application/pdf"}],
            "body": {"state": "captured", "text": "%PDF", "bytes": 4, "truncated": False},
        },
        "execution": {"error": None, "timeout": False},
    }


@pytest.mark.parametrize(("refuse_at", "status"), [(1, True), (3, False)])
def test_refusal_mid_sequence_records_nothing_and_blocks_only_when_nothing_ran(
    refuse_at, status,
):
    store = TransactionStore()
    store.add(WORKER, _download_record("base", URL))
    plans = DownloadPlans()
    spec = file_download_verify_flow_tool(
        store, _Sender(store, refuse_at, blocked=True), plans=plans, profile=PROFILE,
    )
    output = spec.handler(SELECTOR, ToolContext(WORKER, "flow", frozenset({"base"})))
    assert output.is_error and output.findings == ()
    assert output.policy_blocked is status
    assert json.loads(output.content)["stopped_at_planned_request"] == refuse_at
    assert not plans.recorded(WORKER)


def test_a_flow_capture_the_worker_cannot_cite_and_did_not_produce_is_a_failed_attempt():
    """Admission is per capture: a GET on the plan URLs that neither the worker cited nor this
    call produced counts as a failed attempt (REVIEW), never as evidence."""
    store = TransactionStore()
    store.add(WORKER, _download_record("base", URL))

    class Foreign(_Sender):
        def get(self, url, context, *, transaction_id, auth_context_id=None):
            got = super().get(url, context, transaction_id=transaction_id)
            if self.sent == 2:
                got.record["producer_call_id"] = "someone-else"
            return got

    spec = file_download_verify_flow_tool(
        store, Foreign(store, 99, blocked=False), plans=DownloadPlans(), profile=PROFILE,
    )
    output = spec.handler(SELECTOR, ToolContext(WORKER, "flow", frozenset({"base"})))
    (finding,) = output.findings
    assert finding.verdict is Verdict.REVIEW and finding.missing_evidence


# --------------------------------------------------------------------------- loop attestation


def _loop(kit: Kit, *calls: ToolCall, trusted: bool = True, lookup: bool = True):
    kit.bind(WORKER)
    model = ScriptedModel([response(*calls), response(text="done")])
    return AgentLoop(
        model, kit.registry, kit.executor, Sink(), LoopLimits(),
        trusted_file_download_verifiers=trusted,
        evidence_lookup=(lambda cid: kit.traffic.get(WORKER, cid)) if lookup else None,
    ).run("verify one download", run_id=WORKER)


_CHAIN = (
    ToolCall("base", "http_request", {"url": URL}),
    ToolCall("find", "file_download_find_candidates", {"transaction_ids": ["base"]}),
    ToolCall("flow", FILE_DOWNLOAD_VERIFY_FLOW_TOOL, SELECTOR),
)


def test_loop_records_the_flow_execution_with_its_host_produced_chain(make_kit):
    kit = make_kit()
    _serve(kit)
    result = _loop(kit, *_CHAIN)
    (finding,) = result.findings
    assert finding.verdict is Verdict.FAIL
    (proof,) = result.verified_file_download_executions
    assert proof.verifier_call_id == "flow" and proof.finding_index == 0
    assert proof.evidence_call_ids == (
        "base", *(flow_transaction_id("flow", index) for index in range(1, 7)),
    )


@pytest.mark.parametrize("variant", ["untrusted", "no_lookup", "no_finder", "review"])
def test_loop_records_no_flow_execution_without_every_condition(make_kit, variant):
    kit = make_kit()
    _serve(kit, leak=variant != "review")
    calls = _CHAIN if variant != "no_finder" else (_CHAIN[0], _CHAIN[2])
    result = _loop(
        kit, *calls, trusted=variant != "untrusted", lookup=variant != "no_lookup",
    )
    assert len(result.findings) == 1
    assert result.verified_file_download_executions == ()


# --------------------------------------------------------------------------- settlement


FLOW_IDS = ("base", "flow.fd1", "flow.fd2", "flow.fd3")
PROBE_URL = ORIGIN + PATH + "?file=..%2Fetc%2Fpasswd"


def _flow_finding() -> Finding:
    return Finding(
        check="file-download-path-traversal", verdict=Verdict.FAIL, title="Download",
        target=URL, rationale="markers",
        evidence=_flow_evidence(FLOW_IDS),
        reason_code="TRAVERSAL_TARGET_CONTENT_OBSERVED",
    )


def _flow_evidence(ids, disclosing: str = "flow.fd2") -> tuple[EvidenceRef, ...]:
    """The references `evaluate_observed` writes for a FAIL: a status per capture and the
    disclosing probe's body markers."""
    return tuple(EvidenceRef(cid, field="/response/status") for cid in ids) + tuple(
        EvidenceRef(disclosing, field="/response/body/text", quote=marker)
        for marker in ("root:", ":0:0:")
    )


def _flow_artifact(*, activities=None, evidence_ids=("base",), records=None):
    finding = _flow_finding()
    result = RunResult(
        WORKER, "Verify download", StopReason.COMPLETED, "done", (finding,), 2, 3, "", "",
        verified_file_download_executions=(
            VerifiedFileDownloadExecution("flow", 0, FLOW_IDS),
        ),
    )
    activities = activities or (
        ("base", "http_request"), ("find", "file_download_find_candidates"),
        ("flow", FILE_DOWNLOAD_VERIFY_FLOW_TOOL),
    )
    summary = IntentExecutionSummary(
        "intent-1", WORKER, 1, "verify", URL, result.stop_reason, "done", 2, 3,
        tool_activities=tuple(ToolActivitySummary(c, n, ToolStatus.OK) for c, n in activities),
        findings=(finding,), evidence_ids=tuple(evidence_ids), progressed=True,
    )
    transactions = records or _flow_records()
    return WorkerExecutionArtifact(
        "intent-1", WORKER, result, "", "", summary=summary, masked_transactions=transactions,
    )


def _flow_records() -> dict[str, dict[str, Any]]:
    """Masked flow chain captures as send_recorded stores them: the observed download, the
    normal re-request, the disclosing probe and the restoration."""
    urls = {"base": URL, "flow.fd1": URL, "flow.fd2": PROBE_URL, "flow.fd3": URL}
    return {
        cid: {
            "run_id": WORKER, "transaction_id": cid,
            "request": {"method": "GET", "url": urls[cid]},
            "response": {
                "status": 200,
                "body": {
                    "state": "captured", "truncated": False,
                    "text": PASSWD if cid == "flow.fd2" else "%PDF-1.4 report",
                },
            },
            "execution": {"error": None, "timeout": False},
            **({"producer_call_id": "flow"} if cid != "base" else {}),
        }
        for cid in FLOW_IDS
    }


def _flow_snapshots(**changed: dict[str, Any]):
    """One snapshot per chain capture, each holding its masked copy (as run_state builds
    them); `changed` replaces fields of the copy kept for one capture."""
    finding = _flow_finding()
    records = _flow_records()
    return tuple(
        EvidenceSnapshot(
            f"snap-{cid}", RUN, "intent-1", WORKER, cid, cid, finding.check, finding.target,
            masked_transaction={**records[cid], **changed.get(cid, {})},
        )
        for cid in FLOW_IDS
    )


def _rows(artifact, snapshots=None) -> set:
    return _file_download_proofs(
        RUN, {artifact.intent_id: artifact}, snapshots or _flow_snapshots(),
    )


def test_settlement_accepts_a_flow_chain_of_host_produced_captures():
    assert _rows(_flow_artifact()) == {(WORKER, "flow", 0)}


def _with_record(cid: str, **changes: Any):
    base = _flow_artifact()
    records = dict(base.masked_transactions)
    records[cid] = {**records[cid], **changes}
    return _flow_artifact(records=records)


@pytest.mark.parametrize(
    "artifact",
    [
        pytest.param(_with_record("flow.fd2", producer_call_id="other"), id="foreign-producer"),
        pytest.param(_with_record("flow.fd2", run_id="other-worker"), id="cross-worker"),
        pytest.param(_with_record("flow.fd2", response=None), id="no-response"),
        pytest.param(
            _with_record("flow.fd2", request={"method": "POST", "url": PROBE_URL}), id="post",
        ),
        pytest.param(_with_record("flow.fd3", request={"method": "GET", "url": PROBE_URL}),
                     id="not-restored"),
        pytest.param(_flow_artifact(evidence_ids=()), id="baseline-not-cited"),
        pytest.param(_flow_artifact(activities=(
            ("find", "file_download_find_candidates"), ("base", "http_request"),
            ("flow", FILE_DOWNLOAD_VERIFY_FLOW_TOOL),
        )), id="finder-before-baseline"),
        pytest.param(_flow_artifact(activities=(
            ("base", "http_request"), ("flow", FILE_DOWNLOAD_VERIFY_FLOW_TOOL),
        )), id="no-finder"),
        pytest.param(_flow_artifact(activities=(
            ("base", "http_request"), ("find", "file_download_find_candidates"),
            ("flow.fd2", "http_request"), ("flow", FILE_DOWNLOAD_VERIFY_FLOW_TOOL),
        )), id="probe-is-a-worker-call"),
        pytest.param(_flow_artifact(activities=(
            ("base", "http_request"), ("find", "file_download_find_candidates"),
            ("flow", "file_download_verify"),
        )), id="chain-verifier-rules-for-a-verify-call"),
    ],
)
def test_settlement_rejects_a_flow_chain_missing_any_condition(artifact):
    assert _rows(artifact) == set()


def test_settlement_flow_rows_need_snapshots_of_this_finding():
    snaps = tuple(replace(snap, worker_run_id="other") for snap in _flow_snapshots())
    artifact = _flow_artifact()
    assert _file_download_proofs(RUN, {artifact.intent_id: artifact}, snaps) == set()


# ------------------------------------------------------------ independent review P1 fixes


@pytest.mark.parametrize("header", ["Authorization", "Cookie"])
def test_observed_credential_header_is_sent_on_every_planned_get_and_never_shown(
    make_kit, header,
):
    """P1: an observed GET sent with the worker's own credential header (no auth context) is
    an authenticated baseline; every planned GET carries the same header, through the
    worker's own http_request headers argument, and the value never reaches the output."""
    kit = make_kit()
    _serve(kit)
    value = f"Bearer {TOKEN}" if header == "Authorization" else f"sid={TOKEN}"
    _observe(kit, headers={header: value})

    result = _flow(kit)

    assert result.status is ToolStatus.OK, result.content
    (finding,) = result.findings
    assert finding.verdict is Verdict.FAIL
    assert len(kit.target.requests) == 7
    assert all(r.headers.get(header) == value for r in kit.target.requests)
    assert TOKEN not in result.content
    for index in range(1, 7):
        stored = kit.traffic.get(WORKER, flow_transaction_id("flow", index))
        assert {"name": header.lower(), "value": value} in stored["request"]["headers"]
        assert "auth_context_id" not in stored["request"]


def test_an_unauthenticated_observed_get_sends_no_credential_header(make_kit):
    """Paired: without a credential on the observed GET none is added to the planned GETs."""
    kit = make_kit()
    _serve(kit)
    _observe(kit)
    assert _flow(kit).status is ToolStatus.OK
    assert not any(
        r.headers.get("authorization") or r.headers.get("cookie") for r in kit.target.requests
    )


def test_a_credential_header_the_workers_http_request_refuses_sends_nothing(make_kit):
    """Parity: the replayed header passes the worker's own http_request schema; a narrowed
    spec that takes no headers refuses every planned GET before anything is sent."""
    kit = make_kit()
    _serve(kit)
    _observe(kit, headers={"Authorization": f"Bearer {TOKEN}"})
    http = kit.registry.get("http_request")
    narrowed = replace(http, parameters={
        **http.parameters,
        "properties": {
            k: v for k, v in http.parameters["properties"].items() if k != "headers"
        },
    })
    executor = kit.worker(FILE_DOWNLOAD_VERIFY_FLOW_TOOL, extra=(narrowed,))
    result = executor.execute(
        ToolCall("flow", FILE_DOWNLOAD_VERIFY_FLOW_TOOL, SELECTOR),
        ToolContext(WORKER, "flow", evidence_ids=frozenset({"base"})),
    )
    assert result.status is ToolStatus.BLOCKED and result.findings == ()
    assert len(kit.target.requests) == 1
    assert TOKEN not in result.content


def test_a_repeated_observed_credential_header_refuses_before_anything_is_sent():
    store = TransactionStore()
    record = _download_record("base", URL)
    record["request"]["headers"] = [
        {"name": "Authorization", "value": "Bearer a"},
        {"name": "authorization", "value": "Bearer b"},
    ]
    store.add(WORKER, record)
    sender = _Sender(store, 99, blocked=False)
    spec = file_download_verify_flow_tool(store, sender, plans=DownloadPlans(), profile=PROFILE)
    output = spec.handler(SELECTOR, ToolContext(WORKER, "flow", frozenset({"base"})))
    assert output.is_error and output.findings == ()
    assert output.content == CREDENTIAL_NOT_REPLAYABLE
    assert sender.sent == 0 and "Bearer" not in output.content


def test_network_budget_refusal_mid_sequence_stops_spending_and_records_nothing(make_kit):
    """P1: the network budget refuses GET 4 inside the send (a record without a response).
    The flow stops there: no later GET is sent or spends the approval, and no finding (not
    even REVIEW) is recorded."""
    kit = make_kit(require_permissions=True, budget=NetworkRequestBudget(4))
    kit.guard.grant_http_permission(Approval("APR-dl", "http_request", "GET", ORIGIN + PATH, 7))
    _serve(kit)
    _observe(kit)  # budget 1 of 4, approval 1 of 7

    result = _flow(kit)

    assert result.status is ToolStatus.ERROR and result.findings == ()
    document = json.loads(result.content)
    assert document["error"] == "incomplete_download_plan"
    assert document["stopped_at_planned_request"] == 4
    assert document["sent_transaction_ids"] == [
        flow_transaction_id("flow", index) for index in (1, 2, 3)
    ]
    assert document["failed_transaction_id"] == flow_transaction_id("flow", 4)
    assert document["refused_before_send"] is False
    assert kit.traffic.get(WORKER, flow_transaction_id("flow", 4)) is not None
    assert "XSS_NETWORK_REQUEST_BUDGET_EXHAUSTED" in document["refusal"]
    assert len(kit.target.requests) == 4  # the observed GET and three planned GETs
    # One approval call per GET attempted (observed + 4), the remaining two untouched.
    assert (result.approval_ref, result.approval_remaining) == ("APR-dl", 2)
    for index in (5, 6):
        assert kit.traffic.get(WORKER, flow_transaction_id("flow", index)) is None
    # Nothing was recorded: a later chain verifier call still may not grade the run either.
    again = _flow(kit, "flow-2")
    assert again.findings == () and len(kit.target.requests) == 4


class _FailingSender(_Sender):
    """GET number `refuse_at` is stored without a response, as send_recorded stores a
    budget, gate, auth context or transport refusal."""

    def __init__(self, store, fail_at, error):
        super().__init__(store, 0, blocked=False)  # the base never refuses
        self.fail_at, self.error, self.calls = fail_at, error, 0

    def get(self, url, context, *, transaction_id, auth_context_id=None):
        self.calls += 1
        if self.calls != self.fail_at:
            return super().get(url, context, transaction_id=transaction_id)
        record = _download_record(transaction_id, url)
        record["response"] = None
        record["execution"] = {"error": self.error, "timeout": self.error == "ReadTimeout"}
        record["producer_call_id"] = context.call_id
        self.store.add(context.run_id, record)
        return HostGet(record=record, approval_ref="APR", approval_remaining=3)


@pytest.mark.parametrize(
    "error",
    ["XSS_NETWORK_REQUEST_BUDGET_EXHAUSTED", "BOLA_READ_EXACT_GRANT_REQUIRED",
     "AuthContextError", "ConnectError", "ReadTimeout"],
)
@pytest.mark.parametrize("refuse_at", [1, 3, 6])
def test_a_stored_refusal_at_any_position_stops_the_flow_with_no_finding(refuse_at, error):
    store = TransactionStore()
    store.add(WORKER, _download_record("base", URL))
    plans = DownloadPlans()
    sender = _FailingSender(store, refuse_at, error)
    spec = file_download_verify_flow_tool(store, sender, plans=plans, profile=PROFILE)
    output = spec.handler(SELECTOR, ToolContext(WORKER, "flow", frozenset({"base"})))
    assert output.is_error and output.findings == ()
    assert not output.policy_blocked
    document = json.loads(output.content)
    assert document["error"] == "incomplete_download_plan"
    assert document["stopped_at_planned_request"] == refuse_at
    assert error in document["refusal"]
    assert document["failed_transaction_id"] == flow_transaction_id("flow", refuse_at)
    assert document["refused_before_send"] is False
    assert sender.calls == refuse_at  # nothing after the refusal is attempted
    assert not plans.recorded(WORKER)


def test_policy_guard_denial_at_planned_request_4_names_the_stopped_get(make_kit):
    """P1 (delta re-review): the run's policy guard denies planned GET 4 (an out-of-scope
    rule, not an exhausted approval) after three planned GETs ran. The flow stops with no
    finding, and the diagnostic always carries `failed_transaction_id`: null with
    `refused_before_send` because the guard refused before anything was stored."""
    kit = make_kit()
    _serve(kit)
    _observe(kit)
    denied = _planned_urls(kit)[3]
    real = kit.guard.check

    def check(spec, arguments, **kwargs):
        if spec.name == "http_request" and arguments.get("url") == denied:
            return PolicyDecision.deny("scope", "denied", code="DENIED_FOR_TEST")
        return real(spec, arguments, **kwargs)

    kit.guard.check = check  # the host GET binding asks this guard for every planned GET
    result = _flow(kit)

    assert result.status is ToolStatus.ERROR and result.findings == ()
    document = json.loads(result.content)
    assert document["error"] == "incomplete_download_plan"
    assert document["stopped_at_planned_request"] == 4
    assert document["sent_transaction_ids"] == [
        flow_transaction_id("flow", index) for index in (1, 2, 3)
    ]
    assert "blocked by policy [scope:DENIED_FOR_TEST]" in document["refusal"]
    assert document["failed_transaction_id"] is None
    assert document["refused_before_send"] is True
    assert kit.traffic.get(WORKER, flow_transaction_id("flow", 4)) is None
    assert len(kit.target.requests) == 4  # the observed GET and three planned GETs


class _StoreThenRaiseSender(_Sender):
    """GET number `fail_at` is stored by the send, which then raises (no HostGet record)."""

    def __init__(self, store, fail_at):
        super().__init__(store, 0, blocked=False)
        self.fail_at, self.calls = fail_at, 0

    def get(self, url, context, *, transaction_id, auth_context_id=None):
        self.calls += 1
        if self.calls != self.fail_at:
            return super().get(url, context, transaction_id=transaction_id)
        record = _download_record(transaction_id, url)
        record["producer_call_id"] = context.call_id
        self.store.add(context.run_id, record)
        raise RuntimeError("after the store wrote " + url)


def test_a_send_that_raises_after_storing_names_the_stored_record():
    store = TransactionStore()
    store.add(WORKER, _download_record("base", URL))
    plans = DownloadPlans()
    spec = file_download_verify_flow_tool(
        store, _StoreThenRaiseSender(store, 4), plans=plans, profile=PROFILE,
    )
    output = spec.handler(SELECTOR, ToolContext(WORKER, "flow", frozenset({"base"})))
    document = json.loads(output.content)
    assert output.is_error and output.findings == ()
    assert document["stopped_at_planned_request"] == 4
    assert document["failed_transaction_id"] == flow_transaction_id("flow", 4)
    assert document["refused_before_send"] is False
    assert "RuntimeError" in document["refusal"] and URL not in output.content
    assert not plans.recorded(WORKER)


@pytest.mark.parametrize(
    ("arguments", "diagnostic"),
    [
        ({**SELECTOR, "CANARY-KEY": "CANARY-VALUE"}, "$: oneOf"),
        ({**SELECTOR, "baseline_transaction_id": {"CANARY-KEY": "CANARY-VALUE"}}, "$: oneOf"),
        ({**SELECTOR, "mutation_location": "CANARY-LOCATION"}, "$: oneOf"),
        ({"CANARY-KEY": "CANARY-VALUE"}, "$: oneOf"),
    ],
)
def test_invalid_flow_arguments_never_echo_submitted_values_through_the_executor(
    make_kit, arguments, diagnostic,
):
    """P1: the real executor's schema errors for file_download_verify_flow name schema rules
    only, never a submitted value or undeclared key, and send nothing."""
    kit = make_kit()
    _serve(kit)
    _observe(kit)
    rejected = _call(kit, FILE_DOWNLOAD_VERIFY_FLOW_TOOL, arguments, "flow", "base")
    assert rejected.status is ToolStatus.INVALID_ARGS and rejected.findings == ()
    assert "CANARY" not in rejected.content
    assert diagnostic in rejected.content
    assert len(kit.target.requests) == 1
    # Paired: the valid call through the same executor runs.
    assert _flow(kit, "flow-ok").status is ToolStatus.OK


@pytest.mark.parametrize(
    "snapshots",
    [
        pytest.param({"flow.fd2": {"producer_call_id": "someone-else"}}, id="foreign-producer"),
        pytest.param({"flow.fd1": {"producer_call_id": "someone-else"}}, id="foreign-normal"),
        pytest.param({"flow.fd2": {"producer_call_id": None}}, id="no-producer"),
        pytest.param({"flow.fd2": {"run_id": "other-worker"}}, id="cross-worker"),
        pytest.param({"flow.fd2": {"request": {"method": "GET", "url": URL}}}, id="other-url"),
        pytest.param({"flow.fd2": {"response": {"status": 200, "body": {
            "state": "captured", "text": "", "truncated": False}}}}, id="empty-probe-body"),
        pytest.param({"flow.fd2": {"response": {"status": 200}}}, id="no-probe-body"),
        pytest.param({"flow.fd1": {"response": {"status": 200, "body": {
            "state": "captured", "text": "", "truncated": False}}}}, id="empty-normal-body"),
        pytest.param({"flow.fd3": {"response": {"status": 200, "body": {
            "state": "captured", "text": "%PDF", "truncated": True}}}}, id="truncated"),
        pytest.param({"base": {"response": {"status": 200, "body": {
            "state": "not_applicable", "text": "", "truncated": False}}}}, id="no-baseline-body"),
        pytest.param({"flow.fd2": {"response": None}}, id="no-response"),
    ],
)
def test_settlement_rejects_a_flow_snapshot_that_is_not_the_flows_own_capture(snapshots):
    """P1: settlement checks the immutable snapshot copies too, so a probe snapshot with a
    foreign producer or an empty body is no proof even when the artifact record is fine."""
    assert _rows(_flow_artifact(), _flow_snapshots(**snapshots)) == set()


@pytest.mark.parametrize(
    "cid",
    ["flow.fd2", "flow.fd1", "base"],
)
def test_settlement_rejects_a_flow_record_with_an_empty_body(cid):
    """P1: the artifact records need the captured body file_download_verify grades: a
    non-empty download for the observed, normal and restoration GETs, and a disclosing probe."""
    response = {"status": 200, "body": {"state": "captured", "text": "", "truncated": False}}
    artifact = _with_record(cid, response=response)
    snaps = _flow_snapshots(**{cid: {"response": response}})
    assert _rows(artifact, snaps) == set()
    assert _rows(artifact) == set()


EXTRA_IDS = ("base", "flow.fd1", "flow.fd2", "flow.fd3", "flow.fd4")


def _extra_probe_records() -> dict[str, dict[str, Any]]:
    """A five-capture chain: the disclosing probe flow.fd2 (200, passwd body) beside a
    non-disclosing probe flow.fd3 (404, empty body) on its own URL."""
    records = _flow_records()
    records["flow.fd4"] = records.pop("flow.fd3") | {"transaction_id": "flow.fd4"}
    records["flow.fd3"] = {
        **records["flow.fd2"], "transaction_id": "flow.fd3",
        "request": {"method": "GET", "url": PROBE_URL + "x"},
        "response": {"status": 404, "body": {
            "state": "captured", "text": "", "truncated": False}},
    }
    return records


def _extra_probe_rows(
    records: dict[str, dict[str, Any]],
    snapshot_records: dict[str, dict[str, Any]] | None = None,
    *,
    evidence: tuple[EvidenceRef, ...] | None = None,
) -> set:
    finding = replace(_flow_finding(), evidence=evidence or _flow_evidence(EXTRA_IDS))
    base = _flow_artifact(records=records)
    result = replace(
        base.result, findings=(finding,),
        verified_file_download_executions=(
            VerifiedFileDownloadExecution("flow", 0, EXTRA_IDS),
        ),
    )
    artifact = replace(base, result=result)
    kept = snapshot_records or records
    snaps = tuple(
        EvidenceSnapshot(
            f"snap-{cid}", RUN, "intent-1", WORKER, cid, cid, finding.check, finding.target,
            masked_transaction=kept[cid],
        )
        for cid in EXTRA_IDS
    )
    return _file_download_proofs(RUN, {artifact.intent_id: artifact}, snaps)


def _swap_responses(records, first: str, second: str) -> dict[str, dict[str, Any]]:
    swapped = dict(records)
    swapped[first] = {**records[first], "response": records[second]["response"]}
    swapped[second] = {**records[second], "response": records[first]["response"]}
    return swapped


def test_settlement_accepts_an_empty_body_only_on_a_non_disclosing_extra_probe():
    """Paired: an empty-body probe beside the disclosing one is a valid chain capture."""
    assert _extra_probe_rows(_extra_probe_records()) == {(WORKER, "flow", 0)}


def test_settlement_rejects_probe_snapshots_that_swapped_their_responses():
    """P1 (delta re-review): the artifact records are intact, but the stored snapshots of the
    two probes traded responses, so the cited probe's snapshot holds the empty 404 and the
    other probe's snapshot holds the disclosed body. Before the fix settlement accepted the
    row because *some* probe snapshot was a 200 with a body; now each snapshot must carry its
    own capture's response and the cited probe's must disclose."""
    records = _extra_probe_records()
    swapped = _swap_responses(records, "flow.fd2", "flow.fd3")
    assert _extra_probe_rows(records, swapped) == set()


def test_settlement_rejects_probe_records_that_swapped_their_responses():
    """The same swap in the artifact records and their snapshots alike: the finding still
    cites flow.fd2 for the disclosed body, which now holds the empty 404."""
    swapped = _swap_responses(_extra_probe_records(), "flow.fd2", "flow.fd3")
    assert _extra_probe_rows(swapped) == set()
    # Paired: when the finding cites the probe that does hold the disclosed body, it settles.
    evidence = _flow_evidence(EXTRA_IDS, disclosing="flow.fd3")
    assert _extra_probe_rows(swapped, evidence=evidence) == {(WORKER, "flow", 0)}


@pytest.mark.parametrize(
    "evidence",
    [
        pytest.param(tuple(EvidenceRef(cid) for cid in EXTRA_IDS), id="no-body-citation"),
        pytest.param(_flow_evidence(EXTRA_IDS, disclosing="flow.fd3"), id="cites-empty-probe"),
        pytest.param(_flow_evidence(EXTRA_IDS, disclosing="flow.fd1"), id="cites-normal"),
        pytest.param(
            _flow_evidence(EXTRA_IDS) + _flow_evidence((), disclosing="flow.fd3"),
            id="cites-two-probes",
        ),
    ],
)
def test_settlement_binds_the_disclosure_to_the_one_cited_probe(evidence):
    assert _extra_probe_rows(_extra_probe_records(), evidence=evidence) == set()


def _per_reference_rows(swap: tuple[int, int] | None = None) -> set:
    """The five-capture chain with snapshots laid out as run_state's
    `record_findings_and_snapshots` keeps them: one snapshot per evidence reference, each a
    copy of its capture. The finding cites a status and a body size per capture (as
    `evaluate_observed` writes them) and the disclosing probe's two body markers, so every
    capture has several copies. `swap` trades the copies held by two references."""
    records = _extra_probe_records()
    for record in records.values():
        record["response"]["body"]["bytes"] = len(record["response"]["body"]["text"])
    evidence = tuple(
        EvidenceRef(cid, field=field)
        for cid in EXTRA_IDS for field in ("/response/status", "/response/body/bytes")
    ) + _flow_evidence((), disclosing="flow.fd2")
    finding = replace(_flow_finding(), evidence=evidence)
    base = _flow_artifact(records=records)
    result = replace(
        base.result, findings=(finding,),
        verified_file_download_executions=(VerifiedFileDownloadExecution("flow", 0, EXTRA_IDS),),
    )
    artifact = replace(base, result=result)
    copies = [json.loads(json.dumps(records[ref.call_id])) for ref in evidence]
    if swap is not None:
        first, second = swap
        copies[first], copies[second] = copies[second], copies[first]
    snaps = tuple(
        EvidenceSnapshot(
            f"snap-{index}", RUN, "intent-1", WORKER, ref.call_id, ref.call_id,
            finding.check, finding.target, field=ref.field, quote=ref.quote,
            masked_transaction=copy,
        )
        for index, (ref, copy) in enumerate(zip(evidence, copies, strict=True))
    )
    return _file_download_proofs(RUN, {artifact.intent_id: artifact}, snaps)


def test_settlement_rejects_a_conflicting_copy_in_the_per_reference_snapshot_layout():
    """P1-4 (delta re-review): with one snapshot per evidence reference, swapping the cited
    probe's body snapshot with the empty probe's status snapshot leaves each capture another
    copy that still agrees. Before the fix the conflicting copies were filtered out and the
    row settled on the rest; now any conflicting copy of a chain capture rejects the proof."""
    evidence_fields = [
        (cid, field)
        for cid in EXTRA_IDS for field in ("/response/status", "/response/body/bytes")
    ] + [("flow.fd2", "/response/body/text")] * 2
    body = evidence_fields.index(("flow.fd2", "/response/body/text"))
    status = evidence_fields.index(("flow.fd3", "/response/status"))
    # Paired: the intact per-reference layout settles the one proof row.
    assert _per_reference_rows() == {(WORKER, "flow", 0)}
    assert _per_reference_rows(swap=(body, status)) == set()
