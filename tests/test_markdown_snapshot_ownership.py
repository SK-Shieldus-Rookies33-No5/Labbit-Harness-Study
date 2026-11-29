"""Finding Markdown uses only the selected Finding's published snapshot links."""

from dataclasses import replace

import pytest

from base_harness.report.exporter import render_report_markdown
from base_harness.report.reporter import TrafficReporter
from base_harness.run_db import NAME, RunDB
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    EvidenceRef,
    EvidenceSnapshot,
    ExplorationState,
    Finding,
    ObjectiveSpec,
    RunLifecycleStatus,
    Verdict,
    VulnerabilityRecord,
    VulnerabilityStatus,
)

_RUN = "synthetic-ownership"
_TARGET = "https://fixture.invalid/items"
_CALL = "shared-call"
_TX = "shared-transaction"


def _finding(identifier, worker, intent, snapshots):
    finding = Finding(
        "sqli",
        Verdict.FAIL,
        f"Fixture {identifier}",
        _TARGET,
        "synthetic description",
        evidence=(EvidenceRef(_CALL),),
    )
    return VulnerabilityRecord(
        identifier,
        _RUN,
        intent,
        worker,
        finding,
        VulnerabilityStatus.OPEN,
        snapshot_ids=snapshots,
    )


def _snapshot(vuln, sid, marker, status, **transaction):
    tx = {
        "run_id": vuln.worker_run_id,
        "transaction_id": _TX,
        "request": {"method": "GET", "url": _TARGET},
        "response": {"status": status, "body": {"text": f"BODY {marker}"}},
        **transaction,
    }
    return EvidenceSnapshot(
        sid,
        _RUN,
        vuln.intent_id,
        vuln.worker_run_id,
        _CALL,
        _TX,
        "sqli",
        _TARGET,
        note=f"NOTE {marker}",
        masked_transaction=tx,
    )


def _render_pair(tmp_path, vulns, snapshots):
    result = EngineRunResult(
        _RUN,
        ObjectiveSpec("Inspect stored fixture"),
        RunLifecycleStatus.COMPLETED,
        EngineStopReason.PLANNER_COMPLETED,
        ExplorationState(run_id=_RUN),
        vulnerabilities=vulns,
        evidence_snapshots=snapshots,
    )
    initial = render_report_markdown(result)
    folder = tmp_path / _RUN
    revision = TrafficReporter(None)(
        result,
        out_dir=folder,
        auto_discover=False,
        include_persisted_revalidation=False,
    )
    published = RunDB(folder / NAME).report(_RUN, "markdown", revision.revision).decode()
    return initial, published


def _section(text, identifier):
    lines = text.splitlines()
    starts = ("- `", "### `")
    first = next(
        i
        for i, line in enumerate(lines)
        if line.startswith(tuple(prefix + identifier + "`" for prefix in starts))
    )
    end = next(
        (i for i in range(first + 1, len(lines)) if lines[i].startswith((*starts, "## "))),
        len(lines),
    )
    return "\n".join(lines[first:end])


@pytest.mark.parametrize("different", ("worker", "intent"))
def test_body_and_snapshot_details_do_not_cross_finding_scope(tmp_path, different):
    # Both Findings use the same local call and transaction IDs.
    a = _finding("finding-a", "worker-a", "intent-a", ("snap-a", "snap-b"))
    b = _finding(
        "finding-b",
        "worker-b" if different == "worker" else a.worker_run_id,
        "intent-b" if different == "intent" else a.intent_id,
        ("snap-b",),
    )
    own = _snapshot(a, "snap-a", "alpha", 201)
    other = _snapshot(
        b,
        "snap-b",
        "bravo",
        208,
        reference={
            "kind": "read_only_reference",
            "source_worker_run_id": "producer-bravo",
            "source_intent_id": "source-intent",
            "source_transaction_id": _TX,
        },
    )
    initial, published = _render_pair(tmp_path, (a, b), (own, other))
    for text in (initial, published):
        a_section, b_section = (_section(text, key) for key in ("finding-a", "finding-b"))
        assert "BODY alpha" in a_section and "→ 201" in a_section
        assert "snap-b: 저장된 HTTP 기록 없음" in a_section
        assert "연결된 저장 HTTP 응답" in a_section
        for marker in ("BODY bravo", "→ 208", "-> 208", "NOTE bravo", "producer-bravo"):
            assert marker not in a_section
        assert "BODY bravo" in b_section and "→ 208" in b_section
        assert "BODY alpha" not in b_section
    b_published = _section(published, "finding-b")
    assert "NOTE bravo" in b_published and "producer-bravo" in b_published


@pytest.mark.parametrize(
    "damage",
    ("duplicate", "target", "check", "call", "stored-tx", "scope", "proxy-worker", "proxy-intent"),
)
def test_ambiguous_or_mismatched_snapshot_keeps_missing_record_display(tmp_path, damage):
    vuln = _finding("finding-a", "worker-a", "intent-a", ("snap-a",))
    original = _snapshot(vuln, "snap-a", "alpha", 201)
    replacement = {
        "target": {"finding_target": _TARGET + "?shape=other"},
        "check": {"finding_check": "another-check"},
        "call": {"call_id": "other-call"},
        "stored-tx": {
            "masked_transaction": {**original.masked_transaction, "transaction_id": _CALL}
        },
        "scope": {"masked_transaction": {**original.masked_transaction, "run_id": "worker-b"}},
        "proxy-worker": {
            "masked_transaction": {
                **original.masked_transaction,
                "run_id": _RUN,
                "worker_run_id": "worker-b",
                "intent_id": vuln.intent_id,
            },
        },
        "proxy-intent": {
            "masked_transaction": {
                **original.masked_transaction,
                "run_id": _RUN,
                "worker_run_id": vuln.worker_run_id,
                "intent_id": "intent-b",
            },
        },
    }.get(damage, {})
    snapshots = (replace(original, **replacement),)
    if damage == "duplicate":
        snapshots += (_snapshot(vuln, "snap-a", "duplicate", 202),)
    for text in _render_pair(tmp_path, (vuln,), snapshots):
        section = _section(text, "finding-a")
        assert "snap-a: 저장된 HTTP 기록 없음" in section
        assert "증거 참조 있음 (HTTP 여부 미확인)" in section
        for marker in ("BODY alpha", "BODY duplicate", "→ 201", "→ 202", "NOTE alpha"):
            assert marker not in section


def test_owned_request_and_proxy_are_rendered_without_changing_response_basis(tmp_path):
    vuln = _finding("finding-a", "worker-a", "intent-a", ("snap-request", "snap-proxy"))
    request = _snapshot(
        vuln,
        "snap-request",
        "request",
        0,
        response=None,
        request={"method": "POST", "url": _TARGET, "body": {"text": "REQUEST alpha"}},
    )
    proxy = _snapshot(
        vuln,
        "snap-proxy",
        "proxy",
        203,
        run_id=_RUN,
        worker_run_id=vuln.worker_run_id,
        intent_id=vuln.intent_id,
    )
    for text in _render_pair(tmp_path, (vuln,), (request, proxy)):
        section = _section(text, "finding-a")
        assert "REQUEST alpha" in section and "응답 기록 없음" in section
        assert "BODY proxy" in section and "→ 203" in section
        assert "증거 참조 있음 (HTTP 여부 미확인)" in section
