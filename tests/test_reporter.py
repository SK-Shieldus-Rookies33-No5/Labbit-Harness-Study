"""Tests for TrafficReporter: search, scoped binding, redaction, and revisions."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from contextlib import closing
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import httpx
import pytest

from base_harness.config import PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.redaction import public_transaction, resolve_context_scope
from base_harness.report.reporter import (
    EvidenceBindingError,
    EvidenceBindingSpec,
    TrafficReporter,
    VulnerabilityEvidenceStatus,
    load_report_history,
)
from base_harness.report.revalidation import (
    RevalidationError,
    RevalidationHistoryEntry,
    SafeHttpVulnerabilityRevalidator,
)
from base_harness.run_db import NAME, RunDB
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.builtin import default_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    EvidenceRef,
    EvidenceSnapshot,
    ExplorationState,
    Finding,
    IntentExecutionSummary,
    ObjectiveSpec,
    RevalidationResult,
    RevalidationStatus,
    RunConstraints,
    RunLifecycleStatus,
    ScopeSpec,
    StopReason,
    ToolCall,
    ToolContext,
    ToolStatus,
    Verdict,
    VulnerabilityRecord,
    VulnerabilityStatus,
    freeze_mapping,
    to_jsonable,
)


def _report(out, fmt, revision=None):
    db = RunDB(out / NAME)
    return db.report(db.run_id(), fmt, revision).decode()


@dataclass(frozen=True, slots=True)
class _ContractTrafficEntry:
    run_id: str
    intent_id: str
    worker_run_id: str
    transaction_id: str
    source: str
    masked_record: dict[str, Any]


class _LocalDurableTrafficStore:
    """SQLite-backed contract-compliant TrafficStore fixture for offline testing."""

    def __init__(self, path: Path) -> None:
        self._path = Path(path)
        self._conn = sqlite3.connect(str(self._path))
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS traffic (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL,
                intent_id TEXT NOT NULL,
                worker_run_id TEXT NOT NULL,
                transaction_id TEXT NOT NULL,
                source TEXT NOT NULL,
                record_json TEXT NOT NULL,
                UNIQUE(run_id, worker_run_id, transaction_id)
            )
            """
        )
        self._conn.commit()

    def append(
        self,
        *,
        run_id: str,
        intent_id: str,
        worker_run_id: str,
        record: dict[str, Any],
        source: str = "tool",
        context_scope: str | None = None,
    ) -> _ContractTrafficEntry:
        scope = resolve_context_scope(run_id, worker_run_id, context_scope)
        masked = public_transaction(record, scope, reference_copy=source == "reference")
        tx_id = str(masked["transaction_id"])
        self._conn.execute(
            """
            INSERT INTO traffic (
                run_id, intent_id, worker_run_id, transaction_id, source, record_json
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (run_id, intent_id, worker_run_id, tx_id, source, json.dumps(masked)),
        )
        self._conn.commit()
        return _ContractTrafficEntry(
            run_id=run_id,
            intent_id=intent_id,
            worker_run_id=worker_run_id,
            transaction_id=tx_id,
            source=source,
            masked_record=masked,
        )

    def search(
        self,
        *,
        run_id: str,
        intent_id: str | None = None,
        worker_run_id: str | None = None,
        transaction_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[_ContractTrafficEntry, ...]:
        clauses = ["run_id = ?"]
        params: list[Any] = [run_id]
        if intent_id is not None:
            clauses.append("intent_id = ?")
            params.append(intent_id)
        if worker_run_id is not None:
            clauses.append("worker_run_id = ?")
            params.append(worker_run_id)
        if transaction_id is not None:
            clauses.append("transaction_id = ?")
            params.append(transaction_id)
        sql = (
            "SELECT run_id, intent_id, worker_run_id, transaction_id, source, record_json "
            f"FROM traffic WHERE {' AND '.join(clauses)} ORDER BY seq ASC LIMIT ? OFFSET ?"
        )
        params.extend([limit, offset])
        rows = self._conn.execute(sql, params).fetchall()
        return tuple(
            _ContractTrafficEntry(
                run_id=row[0],
                intent_id=row[1],
                worker_run_id=row[2],
                transaction_id=row[3],
                source=row[4],
                masked_record=json.loads(row[5]),
            )
            for row in rows
        )

    def get(
        self,
        *,
        run_id: str,
        worker_run_id: str,
        transaction_id: str,
    ) -> _ContractTrafficEntry | None:
        row = self._conn.execute(
            """
            SELECT run_id, intent_id, worker_run_id, transaction_id, source, record_json
            FROM traffic
            WHERE run_id = ? AND worker_run_id = ? AND transaction_id = ?
            """,
            (run_id, worker_run_id, transaction_id),
        ).fetchone()
        if row is None:
            return None
        return _ContractTrafficEntry(
            run_id=row[0],
            intent_id=row[1],
            worker_run_id=row[2],
            transaction_id=row[3],
            source=row[4],
            masked_record=json.loads(row[5]),
        )

    def close(self) -> None:
        self._conn.close()


def _make_executor(
    tx_store: TransactionStore,
    handler,
    *,
    allowed_hosts: tuple[str, ...] = ("127.0.0.1:18080",),
) -> DefaultToolExecutor:
    registry = ToolRegistry()
    registry.register_all(
        default_tools(tx_store, ToolLimits(), transport=httpx.MockTransport(handler))
    )
    guard = DefaultPolicyGuard(PolicyConfig(allowed_hosts=allowed_hosts))
    return DefaultToolExecutor(registry, guard, ToolLimits())


def _sample_engine_result(
    *,
    run_id: str = "run-1",
    worker_run_id: str = "worker-a",
    intent_id: str = "intent-headers",
    target: str = "http://127.0.0.1:18080/items",
    out_dir: Path | None = None,
    evidence: tuple[EvidenceRef, ...] = (),
    snapshots: tuple[EvidenceSnapshot, ...] = (),
    snapshot_ids: tuple[str, ...] = (),
) -> EngineRunResult:
    finding = Finding(
        check="security-headers",
        verdict=Verdict.FAIL,
        title="Missing security headers",
        target=target,
        rationale="Response omits CSP and X-Frame-Options",
        evidence=evidence,
        remediation="Set Content-Security-Policy and X-Frame-Options headers.",
        reason_code="MISSING_SECURITY_HEADERS",
    )
    vuln = VulnerabilityRecord(
        vulnerability_id="vuln-1",
        run_id=run_id,
        intent_id=intent_id,
        worker_run_id=worker_run_id,
        finding=finding,
        status=VulnerabilityStatus.OPEN,
        revalidation_status=RevalidationStatus.NOT_RUN,
        snapshot_ids=snapshot_ids,
    )
    state = ExplorationState(
        run_id=run_id,
        round_index=1,
        steps_used=2,
        tool_calls_used=1,
        intents_executed=1,
        summaries=(
            IntentExecutionSummary(
                intent_id=intent_id,
                worker_run_id=worker_run_id,
                round_index=1,
                intent="Inspect headers",
                target=target,
                stop_reason=StopReason.COMPLETED,
                final_text="Found missing headers",
                steps=2,
                tool_calls=1,
                findings=(finding,),
                progressed=True,
            ),
        ),
        findings=(finding,),
    )
    reports = (
        {
            "json": str(out_dir / "run.report.json"),
            "markdown": str(out_dir / "run.report.md"),
        }
        if out_dir is not None
        else {}
    )
    return EngineRunResult(
        run_id=run_id,
        objective=ObjectiveSpec(
            "Inspect local API headers",
            scope=ScopeSpec(allowed_hosts=("127.0.0.1:18080",)),
            constraints=RunConstraints(),
        ),
        status=RunLifecycleStatus.COMPLETED,
        stop_reason=EngineStopReason.PLANNER_COMPLETED,
        state=state,
        vulnerabilities=(vuln,),
        evidence_snapshots=snapshots,
        reports=freeze_mapping(reports),
    )


def _synthetic_revalidation(
    vuln: VulnerabilityRecord, fresh_snapshot: EvidenceSnapshot | None = None,
) -> RevalidationHistoryEntry:
    status = RevalidationStatus.REFUTED
    return RevalidationHistoryEntry(
        entry_id="revalidation-valid",
        vulnerability_id=vuln.vulnerability_id,
        run_id=vuln.run_id,
        intent_id=vuln.intent_id,
        original_worker_run_id=vuln.worker_run_id,
        revalidation_worker_run_id="worker-c",
        check=vuln.finding.check,
        target=vuln.finding.target,
        initial_verdict=vuln.finding.verdict,
        initial_status=vuln.status,
        previous_revalidation_status=vuln.revalidation_status,
        status=status,
        result=RevalidationResult(vuln.vulnerability_id, status),
        reason_code="SYNTHETIC_REVALIDATION",
        detail="synthetic accepted history",
        fresh_snapshot=fresh_snapshot,
        original_snapshot_ids=vuln.snapshot_ids,
    )


@pytest.mark.parametrize("source", ["argument", "sqlite"])
@pytest.mark.parametrize(
    ("entry_changes", "fresh_changes"),
    [
        pytest.param({"original_worker_run_id": "worker-b"}, {}, id="other-owner"),
        pytest.param({"original_worker_run_id": ""}, {}, id="legacy-owner-missing"),
        pytest.param({"intent_id": "intent-b"}, {}, id="other-intent"),
        pytest.param({"run_id": "run-2"}, {}, id="other-run"),
        pytest.param({}, {"worker_run_id": "worker-a"}, id="fresh-from-owner"),
        pytest.param({}, {"intent_id": "intent-b"}, id="fresh-other-intent"),
        pytest.param({}, {"run_id": "run-2"}, id="fresh-other-run"),
    ],
)
def test_published_revalidation_requires_original_owner_and_fresh_producer(
    tmp_path: Path, source: str, entry_changes: dict[str, str], fresh_changes: dict[str, str]
) -> None:
    original = EvidenceSnapshot(
        snapshot_id="original-a",
        run_id="run-1",
        intent_id="intent-headers",
        worker_run_id="worker-a",
        call_id="reused-local-id",
        transaction_id="reused-local-id",
        finding_check="security-headers",
        finding_target="https://fixture.invalid/items",
        masked_transaction={},
    )
    run = _sample_engine_result(
        target=original.finding_target,
        snapshots=(original,),
        snapshot_ids=(original.snapshot_id,),
    )
    (a,) = run.vulnerabilities
    b = replace(
        a, vulnerability_id="vuln-b", worker_run_id="worker-b",
        intent_id="intent-b", snapshot_ids=(),
    )
    run = replace(run, vulnerabilities=(a, b))
    fresh = replace(original, snapshot_id="fresh-valid", worker_run_id="worker-c")
    valid = _synthetic_revalidation(a, fresh)
    status = RevalidationStatus.CONFIRMED
    foreign = replace(
        valid,
        entry_id="revalidation-foreign",
        detail="synthetic foreign history",
        status=status,
        result=RevalidationResult(a.vulnerability_id, status),
        fresh_snapshot=replace(
            fresh,
            snapshot_id="fresh-foreign",
            note="synthetic foreign snapshot",
            **fresh_changes,
        ),
        **entry_changes,
    )
    archive = RunDB(tmp_path / NAME)
    archive.initialize(run.run_id)
    archive.append_revalidation(run.run_id, to_jsonable(valid))
    if source == "sqlite" and foreign.run_id != run.run_id:
        # Model an imported row even when the current writer would reject its run ID.
        with closing(sqlite3.connect(archive.path)) as db, db:
            db.execute(
                "INSERT INTO public_revalidation VALUES (?, ?)",
                (foreign.entry_id, json.dumps(to_jsonable(foreign))),
            )
    elif source == "sqlite":
        archive.append_revalidation(run.run_id, to_jsonable(foreign))
    if source == "sqlite":
        supplied = (replace(foreign, entry_id=valid.entry_id),)
    else:
        supplied = (foreign, replace(foreign, entry_id=valid.entry_id))
    stored = archive.revalidation(run.run_id)

    reporter = TrafficReporter(None)
    rejected = reporter.verify_and_bind(
        run, out_dir=tmp_path, auto_discover=False,
        include_persisted_revalidation=source == "sqlite",
        revalidation=supplied if source == "argument" else (),
    )
    with pytest.raises(EvidenceBindingError, match="conflict"):
        reporter.verify_and_bind(
            run, out_dir=tmp_path, auto_discover=False, revalidation=supplied,
        )
    revised = reporter.verify_and_bind(
        run, out_dir=tmp_path, auto_discover=False, revalidation=(foreign,),
        vulnerability_ids=(a.vulnerability_id,),
    )
    for revision, accepted in ((rejected, source == "sqlite"), (revised, True)):
        expected_status = RevalidationStatus.REFUTED if accepted else RevalidationStatus.NOT_RUN
        assert revision.updated_vulnerabilities == (
            replace(a, revalidation_status=expected_status), b,
        )
        expected_snapshots = (original, fresh) if accepted else (original,)
        assert revision.result.evidence_snapshots == expected_snapshots
        assert revision.history.revisions[-1].revalidation_statuses == {
            a.vulnerability_id: expected_status.value, b.vulnerability_id: "not_run",
        }
        rendered_json = _report(tmp_path, "json", revision.revision)
        data = json.loads(rendered_json)
        assert data["revalidation_history"] == ([to_jsonable(valid)] if accepted else [])
        assert data["summary"]["evidence_snapshots_total"] == len(expected_snapshots)
        assert data["summary"]["verdicts"]["FAIL"] == 2
        markdown = _report(tmp_path, "markdown", revision.revision)
        a_section, b_section = markdown.split(f"### `{b.vulnerability_id}`", 1)
        assert f"**재검증 상태:** `{expected_status.value}`" in a_section
        assert ("synthetic accepted history" in a_section) is accepted
        assert "synthetic accepted history" not in b_section
        for marker in ("synthetic foreign", "fresh-foreign", "revalidation-foreign"):
            assert marker not in rendered_json and marker not in markdown
    assert archive.revalidation(run.run_id) == stored


def test_published_revalidation_accepts_owned_history_without_fresh_snapshot(
    tmp_path: Path,
) -> None:
    run = _sample_engine_result(target="https://fixture.invalid/items")
    (vuln,) = run.vulnerabilities
    entry = _synthetic_revalidation(vuln)
    revision = TrafficReporter(None).verify_and_bind(
        run, out_dir=tmp_path, auto_discover=False, revalidation=(entry,),
    )
    assert revision.updated_vulnerabilities == (replace(vuln, revalidation_status=entry.status),)
    assert revision.result.evidence_snapshots == ()
    assert json.loads(_report(tmp_path, "json"))["revalidation_history"] == [to_jsonable(entry)]


@pytest.mark.parametrize("events", [False, True])
def test_report_history_uses_exact_run_database(tmp_path, events):
    run = _sample_engine_result()
    archive = RunDB(tmp_path / "specific.sqlite3")
    archive.initialize(run.run_id)
    other = tmp_path / "elsewhere"
    run = replace(run, reports={"run_db": str(archive.path)},
                  events_path=str(other / "events.jsonl") if events else "")
    reporter = TrafficReporter(None)
    first = reporter.verify_and_bind(run, auto_discover=False)
    assert first.result.reports == run.reports
    storage = SafeHttpVulnerabilityRevalidator(None)
    # A fixed, unsupported record never calls a transport.
    record = run.vulnerabilities[0]
    record = replace(record, finding=replace(record.finding, check="fixture-offline"))
    source = replace(first.result, vulnerabilities=(record,))
    saved = storage.revalidate_run(source)
    assert saved.history_path == str(archive.path)
    assert not other.exists() and not (tmp_path / NAME).exists()
    frozen = [to_jsonable(saved.outcomes[0])]
    copy = tmp_path / "detached" / NAME
    copy.parent.mkdir()
    archive.backup(copy)
    code = (
        "import json,sys; from pathlib import Path; "
        "from base_harness.report.revalidation import load_revalidation_history; "
        "from base_harness.types import to_jsonable; "
        "print(json.dumps(to_jsonable(load_revalidation_history(Path(sys.argv[1])).entries)))"
    )
    assert json.loads(subprocess.check_output([sys.executable, "-c", code, str(copy)])) == frozen
    next_revision = reporter.verify_and_bind(source, auto_discover=False)
    assert next_revision.revision == 2
    assert json.loads(archive.report(run.run_id, "json", 2))["revalidation_history"] == frozen
    archive.path.chmod(0o444)
    before = archive.path.read_bytes()
    with pytest.raises(RevalidationError, match="read-only"):
        storage.revalidate_run(source)
    explicit = tmp_path / "explicit"
    assert storage.revalidate_run(source, out_dir=explicit).history_path == str(explicit / NAME)
    assert archive.path.read_bytes() == before
    assert not other.exists()


def test_history_order_is_stable_and_conflicts_preserve_head(tmp_path):
    run = _sample_engine_result()
    record = run.vulnerabilities[0]
    snap = EvidenceSnapshot("stable", run.run_id, record.intent_id, "worker-c",
                            "call", "tx", "fixture", "offline")
    recent = replace(_synthetic_revalidation(record, snap), recorded_at="2026-10-01T00:00:00Z")
    archive = RunDB(tmp_path / NAME)
    archive.initialize(run.run_id)
    archive.append_revalidation(run.run_id, to_jsonable(recent))
    storage = SafeHttpVulnerabilityRevalidator(None)
    storage._record_entry(recent, tmp_path)
    with pytest.raises(RevalidationError, match="conflict"):
        storage._record_entry(
            replace(recent, entry_id="another", fresh_snapshot=replace(snap, note="changed")),
            tmp_path,
        )
    assert archive.revalidation(run.run_id) == [to_jsonable(recent)]
    status = RevalidationStatus.INCONCLUSIVE
    old = replace(recent, entry_id="old", recorded_at="2026-09-01T00:00:00Z",
                  fresh_snapshot=None, status=status, result=replace(recent.result, status=status))
    same = replace(old, entry_id="tie", recorded_at=recent.recorded_at)
    reporter = TrafficReporter(None)
    for n, entries in enumerate(((same, old, recent), (recent, old, same)), 1):
        revision = reporter.verify_and_bind(run, out_dir=tmp_path, auto_discover=False,
                                            revalidation=entries)
        assert revision.result.vulnerabilities[0].revalidation_status == recent.status
        assert revision.result.evidence_snapshots == (snap,)
        saved = json.loads(archive.report(run.run_id, "json", n))
        assert saved["revalidation_history"] == [to_jsonable(e) for e in (old, same, recent)]
    frozen = [archive.report(run.run_id, fmt) for fmt in ("json", "markdown")]
    for conflict in (replace(recent, detail="changed"),
                     replace(recent, original_worker_run_id="other"),
                     replace(recent, entry_id="other", fresh_snapshot=replace(snap, note="other"))):
        with pytest.raises(EvidenceBindingError, match="conflict"):
            reporter.verify_and_bind(run, out_dir=tmp_path, auto_discover=False,
                                     revalidation=(conflict,))
        assert len(archive.history(run.run_id)) == 2
        assert [archive.report(run.run_id, fmt) for fmt in ("json", "markdown")] == frozen


def test_search_durable_traffic_after_worker_discard_and_bind_immutable_snapshots(
    tmp_path: Path,
) -> None:
    def transport_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/items":
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json", "X-Custom": "banner-1"},
                json={"service": "catalog", "status": "vulnerable-banner"},
            )
        return httpx.Response(404, text="not found")

    tx_store = TransactionStore()
    executor = _make_executor(tx_store, transport_handler)
    db_path = tmp_path / "traffic.sqlite3"
    traffic = _LocalDurableTrafficStore(db_path)

    # Execute guarded http_request as worker-a, store durably, then discard worker-local store.
    res_ok = executor.execute(
        ToolCall("tx-1", "http_request", {"url": "http://127.0.0.1:18080/items"}),
        ToolContext(run_id="worker-a", call_id="tx-1"),
    )
    assert res_ok.status is ToolStatus.OK
    tx_records = tx_store.records("worker-a")
    traffic.append(
        run_id="run-1",
        intent_id="intent-headers",
        worker_run_id="worker-a",
        record=tx_records["tx-1"],
    )
    tx_store.discard("worker-a")
    assert tx_store.ids("worker-a") == []
    traffic.close()

    # Reopen durable traffic store across restart to verify durability after worker discard.
    reopened = _LocalDurableTrafficStore(db_path)
    try:
        reporter = TrafficReporter(reopened)
        hits = reporter.search_traffic(
            run_id="run-1",
            target="http://127.0.0.1:18080/items",
            status_code=200,
            text_query="vulnerable-banner",
        )
        assert len(hits) == 1
        assert hits[0].transaction_id == "tx-1"

        # Original engine result already has an initial snapshot that must be retained.
        orig_snap = EvidenceSnapshot(
            snapshot_id="snap-orig-1",
            run_id="run-1",
            intent_id="intent-headers",
            worker_run_id="worker-a",
            call_id="tx-orig",
            transaction_id="tx-orig",
            finding_check="security-headers",
            finding_target="http://127.0.0.1:18080/items",
            note="Original snapshot",
            masked_transaction={"request": {"method": "GET", "url": "http://127.0.0.1:18080/items"}},
        )
        run_dir = tmp_path / "run-1"
        engine_result = _sample_engine_result(
            snapshots=(orig_snap,),
            snapshot_ids=("snap-orig-1",),
            out_dir=run_dir,
        )

        # Call reporter directly (__call__) with explicit scoped pointer/quote binding.
        rev = reporter(
            engine_result,
            bindings_by_vulnerability={
                "vuln-1": [
                    EvidenceBindingSpec(
                        transaction_id="tx-1",
                        field="/response/body/text",
                        quote="vulnerable-banner",
                        note="Verified from durable traffic after discard",
                    )
                ]
            },
            out_dir=run_dir,
            note="Bind durable HTTP evidence",
        )

        assert rev.revision == 1
        assert len(rev.added_snapshots) == 1
        new_snap = rev.added_snapshots[0]
        assert new_snap.transaction_id == "tx-1"
        assert new_snap.quote == "vulnerable-banner"

        # Original snapshot and original EngineRunResult remain untouched & immutable.
        assert len(engine_result.evidence_snapshots) == 1
        assert engine_result.vulnerabilities[0].snapshot_ids == ("snap-orig-1",)
        assert len(rev.result.evidence_snapshots) == 2
        assert rev.result.evidence_snapshots[0] == orig_snap
        assert rev.updated_vulnerabilities[0].snapshot_ids == ("snap-orig-1", new_snap.snapshot_id)

        with pytest.raises(TypeError):
            new_snap.masked_transaction["tamper"] = True  # type: ignore[index]
    finally:
        reopened.close()


def test_cross_run_and_cross_worker_isolation_rejected(tmp_path: Path) -> None:
    traffic = _LocalDurableTrafficStore(tmp_path / "traffic.sqlite3")
    try:
        base_record = {
            "schema_version": "base-harness-tx-1",
            "transaction_id": "tx-foreign-run",
            "run_id": "worker-other",
            "request": {"method": "GET", "url": "http://127.0.0.1:18080/items", "headers": []},
            "response": {
                "status": 200,
                "reason": "OK",
                "headers": [],
                "body": {"state": "captured", "text": "body-ok", "bytes": 7, "truncated": False},
            },
        }
        traffic.append(
            run_id="run-other",
            intent_id="intent-headers",
            worker_run_id="worker-a",
            record=base_record,
        )
        same_run_other_worker = dict(base_record, transaction_id="tx-other-worker")
        traffic.append(
            run_id="run-1",
            intent_id="intent-headers",
            worker_run_id="worker-b",
            record=same_run_other_worker,
        )

        reporter = TrafficReporter(traffic)
        with pytest.raises(ValueError, match="run_id"):
            reporter.search_traffic(run_id="   ")

        # Search scoped to run-1 must never return run-other traffic.
        assert all(e.run_id == "run-1" for e in reporter.search_traffic(run_id="run-1"))

        result = _sample_engine_result(out_dir=tmp_path / "run-1")
        rev = reporter.verify_and_bind(
            result,
            bindings_by_vulnerability={
                "vuln-1": [
                    EvidenceBindingSpec(transaction_id="tx-foreign-run"),
                    EvidenceBindingSpec(transaction_id="tx-other-worker"),
                ]
            },
            auto_discover=False,
        )
        assert rev.added_snapshots == ()
        assert [o.reason_code for o in rev.binding_outcomes] == [
            "CROSS_RUN_OR_MISSING_TRAFFIC",
            "WORKER_SCOPE_MISMATCH",
        ]
        assert all(not o.accepted for o in rev.binding_outcomes)

        with pytest.raises(EvidenceBindingError, match="different worker_run_id"):
            reporter.verify_and_bind(
                result,
                bindings_by_vulnerability={
                    "vuln-1": [EvidenceBindingSpec(transaction_id="tx-other-worker")]
                },
                strict=True,
            )
    finally:
        traffic.close()


def test_invalid_target_pointer_and_quote_rejected(tmp_path: Path) -> None:
    traffic = _LocalDurableTrafficStore(tmp_path / "traffic.sqlite3")
    try:
        traffic.append(
            run_id="run-1",
            intent_id="intent-headers",
            worker_run_id="worker-a",
            record={
                "transaction_id": "tx-wrong-target",
                "request": {
                    "method": "GET",
                    "url": "http://127.0.0.1:18080/different-path",
                    "headers": [],
                },
                "response": {
                    "status": 200,
                    "reason": "OK",
                    "headers": [],
                    "body": {"state": "captured", "text": "hello", "bytes": 5, "truncated": False},
                },
            },
        )
        traffic.append(
            run_id="run-1",
            intent_id="intent-headers",
            worker_run_id="worker-a",
            record={
                "transaction_id": "tx-right-target",
                "request": {
                    "method": "GET",
                    "url": "http://127.0.0.1:18080/items",
                    "headers": [],
                },
                "response": {
                    "status": 200,
                    "reason": "OK",
                    "headers": [],
                    "body": {
                        "state": "captured",
                        "text": '{"status": "expected-token"}',
                        "bytes": 28,
                        "truncated": False,
                    },
                },
            },
        )
        reporter = TrafficReporter(traffic)
        result = _sample_engine_result(out_dir=tmp_path / "run-1")

        rev = reporter.verify_and_bind(
            result,
            bindings_by_vulnerability={
                "vuln-1": [
                    EvidenceBindingSpec(transaction_id="tx-wrong-target"),
                    EvidenceBindingSpec(
                        transaction_id="tx-right-target",
                        field="/response/missing_field",
                        quote="expected-token",
                    ),
                    EvidenceBindingSpec(
                        transaction_id="tx-right-target",
                        field="/response/body/text",
                        quote="nonexistent-quote",
                    ),
                    EvidenceBindingSpec(
                        transaction_id="tx-right-target",
                        field="/response/body/text",
                        quote="expected-token",
                    ),
                ]
            },
        )

        codes = [(o.transaction_id, o.accepted, o.reason_code) for o in rev.binding_outcomes]
        assert codes == [
            ("tx-wrong-target", False, "TARGET_MISMATCH"),
            ("tx-right-target", False, "INVALID_POINTER"),
            ("tx-right-target", False, "QUOTE_MISMATCH"),
            ("tx-right-target", True, "BOUND"),
        ]
        assert len(rev.added_snapshots) == 1
    finally:
        traffic.close()


def test_secret_redaction_and_atomic_revision_history_retention(tmp_path: Path) -> None:
    traffic = _LocalDurableTrafficStore(tmp_path / "traffic.sqlite3")
    try:
        traffic.append(
            run_id="run-1",
            intent_id="intent-headers",
            worker_run_id="worker-a",
            record={
                "transaction_id": "tx-secret",
                "request": {
                    "method": "GET",
                    "url": "http://127.0.0.1:18080/items?api_key=raw-query-secret",
                    "headers": [
                        {"name": "Authorization", "value": "Bearer raw-bearer-secret"},
                        {"name": "Cookie", "value": "sid=raw-cookie-secret"},
                    ],
                },
                "response": {
                    "status": 200,
                    "reason": "OK",
                    "headers": [
                        {"name": "Set-Cookie", "value": "session=raw-set-cookie; HttpOnly"},
                    ],
                    "body": {
                        "state": "captured",
                        "text": '{"public": "visible-banner", "access_token": "raw-body-secret"}',
                        "bytes": 62,
                        "truncated": False,
                    },
                },
            },
        )

        run_dir = tmp_path / "run-1"
        run_dir.mkdir(parents=True, exist_ok=True)
        initial_json = run_dir / "run.report.json"
        initial_md = run_dir / "run.report.md"
        initial_json.write_text('{"initial": true}\n', encoding="utf-8")
        initial_md.write_text("# Initial Engine Report\n", encoding="utf-8")

        result = _sample_engine_result(out_dir=run_dir)
        reporter = TrafficReporter(traffic)

        # Revision 1: archive initial report as rev-0000 and bind masked traffic as rev-0001.
        rev1 = reporter.verify_and_bind(
            result,
            bindings_by_vulnerability={
                "vuln-1": [
                    EvidenceBindingSpec(
                        transaction_id="tx-secret",
                        field="/response/body/text",
                        quote="visible-banner",
                    )
                ]
            },
            out_dir=run_dir,
            note="First binding revision",
        )
        assert rev1.revision == 1
        with pytest.raises(KeyError):
            _report(run_dir,"json",0)  # Arbitrary sidecars are not imported.
        assert initial_json.read_text(encoding="utf-8") == '{"initial": true}\n'
        assert initial_md.read_text(encoding="utf-8") == "# Initial Engine Report\n"
        assert rev1.revision == 1 and not rev1.json_path

        # Revision 2: integrate independent revalidation outcome and verify history accumulates.
        def fixed_headers_transport(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={
                    "Content-Security-Policy": "default-src 'self'",
                    "X-Content-Type-Options": "nosniff",
                    "X-Frame-Options": "DENY",
                    "Set-Cookie": "reval_sid=raw-reval-secret; HttpOnly",
                },
                text="ok",
            )

        reval_tx_store = TransactionStore()
        reval_executor = _make_executor(reval_tx_store, fixed_headers_transport)
        revalidator = SafeHttpVulnerabilityRevalidator(
            reval_executor, transaction_store=reval_tx_store, out_dir=run_dir
        )
        reval_report = revalidator(rev1.result, out_dir=run_dir)

        rev2 = reporter.verify_and_bind(
            rev1.result,
            revalidation=reval_report,
            out_dir=run_dir,
            note="After independent revalidation",
        )
        assert rev2.revision == 2
        assert rev2.updated_vulnerabilities[0].revalidation_status is RevalidationStatus.REFUTED
        # Original bound snapshot preserved alongside revalidation status update.
        assert (
            rev2.updated_vulnerabilities[0].snapshot_ids
            == rev1.updated_vulnerabilities[0].snapshot_ids
        )
        assert reval_report.outcomes[0].fresh_snapshot is not None
        assert reval_report.outcomes[0].fresh_snapshot in rev2.result.evidence_snapshots

        history = load_report_history(run_dir)
        assert [r.revision for r in history.revisions] == [1, 2]
        for fmt in ("json","markdown"):
            assert _report(run_dir,fmt,1) != _report(run_dir,fmt,2)
            assert _report(run_dir,fmt) == _report(run_dir,fmt,2)

        # Verify no raw secrets leak into snapshots, JSON, or Markdown reports.
        all_text = "\n".join(
            [
                _report(run_dir,"json"),
                _report(run_dir,"markdown"),
                json.dumps(to_jsonable(rev2.result.evidence_snapshots[0].masked_transaction)),
            ]
        )
        for secret in (
            "raw-query-secret",
            "raw-bearer-secret",
            "raw-cookie-secret",
            "raw-set-cookie",
            "raw-body-secret",
            "raw-reval-secret",
        ):
            assert secret not in all_text
        assert "[masked]" in all_text
        assert "독립 재검증 이력" in _report(run_dir,"markdown")
        # No dangling temp files left behind.
        assert not list(run_dir.rglob("*.tmp"))
    finally:
        traffic.close()


def test_auto_discover_scoped_binding_without_explicit_specs(tmp_path: Path) -> None:
    traffic = _LocalDurableTrafficStore(tmp_path / "traffic.sqlite3")
    try:
        traffic.append(
            run_id="run-1",
            intent_id="intent-headers",
            worker_run_id="worker-a",
            record={
                "transaction_id": "tx-auto-1",
                "request": {
                    "method": "GET",
                    "url": "http://127.0.0.1:18080/items",
                    "headers": [],
                },
                "response": {
                    "status": 200,
                    "reason": "OK",
                    "headers": [],
                    "body": {"state": "captured", "text": "ok", "bytes": 2, "truncated": False},
                },
            },
        )
        # Revalidation traffic in same run under revalidation intent must NOT auto-bind.
        traffic.append(
            run_id="run-1",
            intent_id="revalidation:intent-headers",
            worker_run_id="reval-123",
            source="revalidation",
            record={
                "transaction_id": "tx-reval-ignore",
                "request": {
                    "method": "GET",
                    "url": "http://127.0.0.1:18080/items",
                    "headers": [],
                },
                "response": {
                    "status": 200,
                    "reason": "OK",
                    "headers": [],
                    "body": {"state": "captured", "text": "ok", "bytes": 2, "truncated": False},
                },
            },
        )
        reporter = TrafficReporter(traffic)
        result = _sample_engine_result(out_dir=tmp_path / "run-1")
        rev = reporter(result, auto_discover=True)
        assert len(rev.added_snapshots) == 1
        assert rev.added_snapshots[0].transaction_id == "tx-auto-1"
    finally:
        traffic.close()


def test_concrete_traffic_store_and_bound_transaction_store_end_to_end(
    tmp_path: Path,
) -> None:
    from base_harness.traffic import TrafficStore

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/items":
            return httpx.Response(
                200,
                headers={"Set-Cookie": "sess=real-store-secret; HttpOnly"},
                json={"item": "demo-payload", "token": "real-json-secret"},
            )
        return httpx.Response(404, text="missing")

    db_path = tmp_path / "concrete.traffic.sqlite3"
    traffic_store = TrafficStore(db_path, max_search_limit=20)
    try:
        tx_store = TransactionStore(traffic_store=traffic_store)
        executor = _make_executor(tx_store, handler)

        with tx_store.worker_binding("worker-a", "run-1", "intent-headers"):
            res = executor.execute(
                ToolCall(
                    "tx-live-1",
                    "http_request",
                    {
                        "url": "http://127.0.0.1:18080/items?token=real-url-secret",
                        "headers": {"Authorization": "Bearer real-auth-secret"},
                    },
                ),
                ToolContext(run_id="worker-a", call_id="tx-live-1"),
            )
            assert res.status is ToolStatus.OK
        tx_store.discard("worker-a")
        assert tx_store.ids("worker-a") == []
    finally:
        traffic_store.close()

    reopened = TrafficStore(db_path, max_search_limit=20)
    try:
        reporter = TrafficReporter(reopened)
        found = reporter.search_traffic(
            run_id="run-1",
            target="http://127.0.0.1:18080/items",
            text_query="demo-payload",
            limit=10,
        )
        assert len(found) == 1
        assert found[0].transaction_id == "tx-live-1"

        run_dir = tmp_path / "run-1"
        engine_res = _sample_engine_result(out_dir=run_dir)
        rev = reporter(
            engine_res,
            bindings_by_vulnerability={
                "vuln-1": [
                    EvidenceBindingSpec(
                        transaction_id="tx-live-1",
                        field="/response/body/text",
                        quote="demo-payload",
                    )
                ]
            },
            out_dir=run_dir,
            note="Concrete TrafficStore end-to-end bind",
        )
        assert len(rev.added_snapshots) == 1
        snap_json = json.dumps(to_jsonable(rev.added_snapshots[0]))
        assert "demo-payload" in snap_json
        for secret in (
            "real-store-secret",
            "real-json-secret",
            "real-url-secret",
            "real-auth-secret",
        ):
            assert secret not in snap_json

        # Verify revalidator shares TransactionStore cleanly without duplicate rows.
        reval_tx = TransactionStore(traffic_store=reopened)
        reval_exec = _make_executor(reval_tx, handler)
        revalidator = SafeHttpVulnerabilityRevalidator(
            reval_exec,
            transaction_store=reval_tx,
            traffic_store=reopened,
            out_dir=run_dir,
        )
        reval_report = revalidator(rev.result, out_dir=run_dir)
        assert reval_report.outcomes[0].status is RevalidationStatus.CONFIRMED
        all_run_entries = reopened.search(run_id="run-1", limit=20)
        assert len(all_run_entries) == 2
        assert reval_tx.ids(reval_report.outcomes[0].revalidation_worker_run_id) == []
    finally:
        reopened.close()


def test_report_history_run_id_validation_query_masking_and_concurrent_revisions(
    tmp_path: Path,
) -> None:
    from concurrent.futures import ThreadPoolExecutor

    traffic = _LocalDurableTrafficStore(tmp_path / "traffic.sqlite3")
    try:
        traffic.append(
            run_id="run-1",
            intent_id="intent-headers",
            worker_run_id="worker-a",
            record={
                "transaction_id": "tx-mask-target",
                "request": {
                    "method": "GET",
                    "url": "http://127.0.0.1:18080/items?api_key=raw-target-secret",
                    "headers": [],
                },
                "response": {
                    "status": 200,
                    "reason": "OK",
                    "headers": [],
                    "body": {"state": "captured", "text": "ok", "bytes": 2, "truncated": False},
                },
            },
        )
        run_dir = tmp_path / "run-1"
        reporter = TrafficReporter(traffic)
        res_with_secret_target = _sample_engine_result(
            target="http://127.0.0.1:18080/items?api_key=raw-target-secret",
            out_dir=run_dir,
        )

        # Verify query secret on Finding.target is masked across snapshot, vuln, JSON, and MD.
        rev1 = reporter(
            res_with_secret_target,
            bindings_by_vulnerability={
                "vuln-1": [EvidenceBindingSpec(transaction_id="tx-mask-target")]
            },
            out_dir=run_dir,
            note="Mask finding target",
        )
        assert "raw-target-secret" not in rev1.updated_vulnerabilities[0].finding.target
        assert "raw-target-secret" not in rev1.added_snapshots[0].finding_target
        assert "raw-target-secret" not in _report(run_dir,"json")
        assert "raw-target-secret" not in _report(run_dir,"markdown")

        # Run-ID mismatch on load_report_history and writing foreign run_id into run_dir.
        with pytest.raises(ValueError, match="identity"):
            load_report_history(run_dir, expected_run_id="run-other")
        foreign_res = _sample_engine_result(run_id="run-other", out_dir=run_dir)
        with pytest.raises(ValueError, match="identity"):
            reporter(foreign_res, auto_discover=False, out_dir=run_dir)

        # Concurrent revisions to the same out_dir must retain all revision entries.
        def write_rev(idx: int) -> int:
            out = reporter(
                rev1.result,
                auto_discover=False,
                out_dir=run_dir,
                note=f"concurrent-{idx}",
            )
            return out.revision

        with ThreadPoolExecutor(max_workers=4) as pool:
            rev_nums = list(pool.map(write_rev, range(6)))

        history = load_report_history(run_dir, expected_run_id="run-1")
        assert [r.revision for r in history.revisions] == [1, 2, 3, 4, 5, 6, 7]
        assert sorted(rev_nums) == [2, 3, 4, 5, 6, 7]
    finally:
        traffic.close()


# --- Evidence workflow outcomes -------------------------------------------------------------

_ST = VulnerabilityEvidenceStatus


def _tx(tx_id: str, path: str, text: str = "ok", *, response: bool = True) -> dict[str, Any]:
    record: dict[str, Any] = {
        "transaction_id": tx_id,
        "request": {"method": "GET", "url": f"http://127.0.0.1:18080{path}", "headers": []},
    }
    if response:
        record["response"] = {
            "status": 200,
            "reason": "OK",
            "headers": [],
            "body": {"state": "captured", "text": text, "bytes": len(text), "truncated": False},
        }
    return record


def _multi_result(
    specs: list[tuple[str, str, str]],
    *,
    out_dir: Path | None = None,
    run_id: str = "run-1",
) -> EngineRunResult:
    """specs: (vulnerability_id, worker_run_id, path)."""
    base = _sample_engine_result(run_id=run_id, out_dir=out_dir)
    vulns = []
    for vid, worker, path in specs:
        finding = replace(base.vulnerabilities[0].finding, target=f"http://127.0.0.1:18080{path}")
        vulns.append(
            replace(
                base.vulnerabilities[0],
                vulnerability_id=vid,
                worker_run_id=worker,
                finding=finding,
            )
        )
    return replace(base, vulnerabilities=tuple(vulns))


def _store(tmp_path: Path) -> _LocalDurableTrafficStore:
    return _LocalDurableTrafficStore(tmp_path / "traffic.sqlite3")


def test_revision_markdown_embeds_bound_stored_http_below_verdict(tmp_path: Path) -> None:
    traffic = _store(tmp_path)
    try:
        traffic.append(
            run_id="run-1",
            intent_id="intent-headers",
            worker_run_id="worker-a",
            record=_tx("tx-a", "/a?token=secret-value", "<b>observed</b>"),
        )
        result = _multi_result([("v-a", "worker-a", "/a")], out_dir=tmp_path / "out")
        revision = TrafficReporter(traffic)(result)
        markdown = _report(tmp_path / "out","markdown",revision.revision)
        assert markdown.index("[FAIL]") < markdown.index("저장된 HTTP 증거:")
        assert "GET http://127.0.0.1:18080/a?token=[masked] → 200 OK" in markdown
        assert "&lt;b&gt;observed&lt;/b&gt;" in markdown
        assert "secret-value" not in markdown
    finally:
        traffic.close()


def test_multi_vulnerability_each_searches_own_scope_and_no_hit(tmp_path: Path) -> None:
    traffic = _store(tmp_path)
    try:
        for tx_id, worker, path in (
            ("tx-a", "worker-a", "/a"),
            ("tx-b", "worker-b", "/b"),
        ):
            traffic.append(
                run_id="run-1", intent_id="intent-headers", worker_run_id=worker,
                record=_tx(tx_id, path),
            )
        result = _multi_result(
            [("v-a", "worker-a", "/a"), ("v-b", "worker-b", "/b"), ("v-c", "worker-c", "/c")]
        )
        rev = TrafficReporter(traffic)(result)
        by_id = {o.vulnerability_id: o for o in rev.vulnerability_outcomes}
        assert [o.vulnerability_id for o in rev.vulnerability_outcomes] == ["v-a", "v-b", "v-c"]
        assert by_id["v-a"].status is _ST.BOUND
        assert by_id["v-b"].status is _ST.BOUND
        assert by_id["v-c"].status is _ST.NO_EVIDENCE
        assert by_id["v-c"].searched and by_id["v-c"].discovered_count == 0
        assert by_id["v-a"].search_filters["worker_run_id"] == "worker-a"
        assert {s.transaction_id for s in rev.added_snapshots} == {"tx-a", "tx-b"}
        assert by_id["v-a"].added_snapshot_ids != by_id["v-b"].added_snapshot_ids
        assert by_id["v-a"].bound_snapshot_ids == by_id["v-a"].added_snapshot_ids
        # verdicts untouched
        assert all(v.finding.verdict is Verdict.FAIL for v in rev.result.vulnerabilities)
    finally:
        traffic.close()


def test_auto_discovery_disabled_without_candidates_is_no_evidence(tmp_path: Path) -> None:
    traffic = _store(tmp_path)
    try:
        traffic.append(
            run_id="run-1", intent_id="intent-headers", worker_run_id="worker-a",
            record=_tx("tx-a", "/a"),
        )
        rev = TrafficReporter(traffic)(
            _multi_result([("v-a", "worker-a", "/a")]), auto_discover=False
        )
        (outcome,) = rev.vulnerability_outcomes
        assert outcome.status is _ST.NO_EVIDENCE
        assert not outcome.searched
        assert not rev.added_snapshots
    finally:
        traffic.close()


def test_all_candidates_rejected_is_rejected_with_reason_codes(tmp_path: Path) -> None:
    traffic = _store(tmp_path)
    try:
        traffic.append(
            run_id="run-1", intent_id="intent-headers", worker_run_id="worker-a",
            record=_tx("tx-a", "/a", "hello"),
        )
        traffic.append(
            run_id="run-1", intent_id="intent-headers", worker_run_id="worker-other",
            record=_tx("tx-other", "/a"),
        )
        traffic.append(
            run_id="run-2", intent_id="intent-headers", worker_run_id="worker-a",
            record=_tx("tx-x-run", "/a"),
        )
        result = _multi_result([("v-a", "worker-a", "/a")], out_dir=tmp_path / "out")
        rev = TrafficReporter(traffic)(
            result,
            auto_discover=False,
            bindings_by_vulnerability={
                "v-a": [
                    EvidenceBindingSpec(transaction_id="tx-x-run"),
                    EvidenceBindingSpec(transaction_id="tx-a", quote="absent"),
                    {"transaction_id": "tx-other"},
                ]
            },
        )
        (outcome,) = rev.vulnerability_outcomes
        assert outcome.status is _ST.REJECTED
        assert outcome.rejected_count == 3 and outcome.accepted_count == 0
        assert outcome.reason_codes == tuple(
            sorted({"CROSS_RUN_OR_MISSING_TRAFFIC", "QUOTE_MISMATCH", "WORKER_SCOPE_MISMATCH"})
        )
        assert not rev.added_snapshots and outcome.bound_snapshot_ids == ()
        md = _report(tmp_path / "out","markdown")
        assert "모든 후보 증거가 거부됨" in md
    finally:
        traffic.close()


def test_vulnerability_ids_selects_subset_and_rejects_unknown(tmp_path: Path) -> None:
    traffic = _store(tmp_path)
    try:
        for tx_id, worker, path in (("tx-a", "worker-a", "/a"), ("tx-b", "worker-b", "/b")):
            traffic.append(
                run_id="run-1", intent_id="intent-headers", worker_run_id=worker,
                record=_tx(tx_id, path),
            )
        out = tmp_path / "out"
        result = _multi_result([("v-a", "worker-a", "/a"), ("v-b", "worker-b", "/b")], out_dir=out)
        reporter = TrafficReporter(traffic)
        with pytest.raises(ValueError, match="unknown vulnerability_ids"):
            reporter(result, vulnerability_ids=["v-a", "nope"])
        assert not out.exists()
        rev = reporter(result, vulnerability_ids=["v-a"])
        by_id = {o.vulnerability_id: o for o in rev.vulnerability_outcomes}
        assert by_id["v-a"].status is _ST.BOUND
        assert by_id["v-b"].status is _ST.SKIPPED
        assert not by_id["v-b"].searched
        skipped = next(v for v in rev.result.vulnerabilities if v.vulnerability_id == "v-b")
        assert skipped == result.vulnerabilities[1]
        assert [s.transaction_id for s in rev.added_snapshots] == ["tx-a"]
    finally:
        traffic.close()


def test_max_auto_candidates_truncation_and_validation(tmp_path: Path) -> None:
    traffic = _store(tmp_path)
    try:
        for i in range(4):
            traffic.append(
                run_id="run-1", intent_id="intent-headers", worker_run_id="worker-a",
                record=_tx(f"tx-{i}", "/a"),
            )
        traffic.append(
            run_id="run-1", intent_id="intent-headers", worker_run_id="worker-a",
            record=_tx("tx-noresp", "/a", response=False),
        )
        reporter = TrafficReporter(traffic)
        result = _multi_result([("v-a", "worker-a", "/a")])
        for bad in (0, 51, True, "3"):
            with pytest.raises(ValueError, match="max_auto_candidates"):
                reporter(result, max_auto_candidates=bad)  # type: ignore[arg-type]
        rev = reporter(result, max_auto_candidates=3)
        (outcome,) = rev.vulnerability_outcomes
        assert outcome.search_truncated and outcome.discovered_count == 3
        assert len(rev.added_snapshots) == 3
        assert outcome.search_filters["limit"] == 3
        exact = reporter(result, max_auto_candidates=4)
        assert not exact.vulnerability_outcomes[0].search_truncated
        assert exact.vulnerability_outcomes[0].discovered_count == 4
    finally:
        traffic.close()


def test_repeated_invocation_is_already_bound_without_duplicates(tmp_path: Path) -> None:
    traffic = _store(tmp_path)
    try:
        traffic.append(
            run_id="run-1", intent_id="intent-headers", worker_run_id="worker-a",
            record=_tx("tx-a", "/a"),
        )
        out = tmp_path / "out"
        reporter = TrafficReporter(traffic)
        first = reporter(_multi_result([("v-a", "worker-a", "/a")], out_dir=out))
        second = reporter(first.result)
        assert first.revision == 1 and second.revision == 2
        o1, o2 = first.vulnerability_outcomes[0], second.vulnerability_outcomes[0]
        assert o1.status is _ST.BOUND and o2.status is _ST.ALREADY_BOUND
        assert not o2.searched and not second.added_snapshots
        assert o2.bound_snapshot_ids == o1.bound_snapshot_ids
        assert len(second.result.evidence_snapshots) == len(first.result.evidence_snapshots) == 1
        history = load_report_history(out, expected_run_id="run-1")
        assert [r.vulnerability_outcomes[0].status for r in history.revisions if r.revision] == [
            _ST.BOUND,
            _ST.ALREADY_BOUND,
        ]
    finally:
        traffic.close()


def test_mapping_bindings_validated(tmp_path: Path) -> None:
    traffic = _store(tmp_path)
    try:
        traffic.append(
            run_id="run-1", intent_id="intent-headers", worker_run_id="worker-a",
            record=_tx("tx-a", "/a", "needle text"),
        )
        reporter = TrafficReporter(traffic)
        result = _multi_result([("v-a", "worker-a", "/a")])
        rev = reporter(
            result,
            auto_discover=False,
            bindings_by_vulnerability={
                "v-a": [{"transaction_id": "tx-a", "quote": "needle", "note": "n"}]
            },
        )
        snap = rev.added_snapshots[0]
        assert snap.quote == "needle" and snap.field == "/response/body/text"
        for bad in ({"transaction_id": "tx-a", "bogus": "x"}, {"transaction_id": 5}):
            with pytest.raises(ValueError):
                reporter(result, bindings_by_vulnerability={"v-a": [bad]})
    finally:
        traffic.close()


def test_history_round_trip_and_old_history_compat(tmp_path: Path) -> None:
    traffic = _store(tmp_path)
    try:
        traffic.append(
            run_id="run-1", intent_id="intent-headers", worker_run_id="worker-a",
            record=_tx("tx-a", "/a?token=abc"),
        )
        out = tmp_path / "out"
        rev = TrafficReporter(traffic)(
            _multi_result([("v-a", "worker-a", "/a")], out_dir=out), auto_discover=True
        )
        loaded = load_report_history(out, expected_run_id="run-1")
        assert loaded.revisions[-1].vulnerability_outcomes == rev.vulnerability_outcomes
        doc = json.loads(_report(out,"json"))
        assert doc["vulnerability_outcomes"][0]["status"] in {"bound", "no_evidence"}
        assert doc["summary"]["evidence_workflow_statuses"]["bound"] + doc["summary"][
            "evidence_workflow_statuses"
        ]["no_evidence"] == 1
        md = _report(out,"markdown")
        assert "증거 처리" in md

        db = RunDB(out / NAME)
        raw = db.history("run-1")[0]
        raw.pop("vulnerability_outcomes",None)
        with db.connect(write=True) as conn:
            conn.execute("UPDATE public_reports SET meta=?", (json.dumps(raw),))
        old = load_report_history(out, expected_run_id="run-1")
        assert all(r.vulnerability_outcomes == () for r in old.revisions)

        raw["vulnerability_outcomes"] = [
            {"vulnerability_id": "v-a", "status": "mystery"}
        ]
        with db.connect(write=True) as conn:
            conn.execute("UPDATE public_reports SET meta=?", (json.dumps(raw),))
        with pytest.raises(EvidenceBindingError):
            load_report_history(out, expected_run_id="run-1")
    finally:
        traffic.close()


def test_new_revision_keeps_legacy_history_artifact_paths(tmp_path: Path) -> None:
    traffic = _store(tmp_path)
    try:
        out = tmp_path / "out"
        reporter = TrafficReporter(traffic)
        first = reporter(
            _multi_result([("v-a", "worker-a", "/a")], out_dir=out),
            auto_discover=False,
        )
        old = _report(out,"json",1)
        (out / "revisions").mkdir()
        (out / "revisions/report.history.json").write_text("arbitrary private sidecar")

        second = reporter(first.result, auto_discover=False, out_dir=out)
        assert second.revision == 2
        assert not second.history.revisions[0].json_path
        assert old == _report(out,"json",1)
        assert "arbitrary private sidecar" not in _report(out,"json",2)
    finally:
        traffic.close()


def test_snapshot_id_collision_is_avoided(tmp_path: Path) -> None:
    traffic = _store(tmp_path)
    try:
        traffic.append(
            run_id="run-1", intent_id="intent-headers", worker_run_id="worker-a",
            record=_tx("tx-a", "/a"),
        )
        # Existing unrelated snapshot already occupies the id the scheme would generate next.
        squatter = EvidenceSnapshot(
            snapshot_id="snap-worker-a-3",
            run_id="run-1",
            intent_id="intent-headers",
            worker_run_id="worker-a",
            call_id="other",
            transaction_id="other",
            finding_check="x",
            finding_target="http://127.0.0.1:18080/z",
        )
        base = _multi_result([("v-a", "worker-a", "/a")])
        result = replace(base, evidence_snapshots=(squatter, replace(squatter, snapshot_id="s2")))
        rev = TrafficReporter(traffic)(result)
        ids = [s.snapshot_id for s in rev.result.evidence_snapshots]
        assert len(ids) == len(set(ids)) == 3
        assert rev.added_snapshots[0].snapshot_id == "snap-worker-a-4"
    finally:
        traffic.close()


def test_bindings_for_unselected_known_vulnerability_raise(tmp_path: Path) -> None:
    traffic = _store(tmp_path)
    try:
        out = tmp_path / "out"
        result = _multi_result([("v-a", "worker-a", "/a"), ("v-b", "worker-b", "/b")], out_dir=out)
        with pytest.raises(ValueError, match="not selected"):
            TrafficReporter(traffic)(
                result,
                vulnerability_ids=["v-a"],
                bindings_by_vulnerability={"v-b": [{"transaction_id": "tx"}]},
            )
        assert not out.exists()
    finally:
        traffic.close()


def test_auto_discovery_uses_bounded_single_pass_store_scan(tmp_path: Path) -> None:
    traffic = _store(tmp_path)
    try:
        for i in range(120):
            traffic.append(
                run_id="run-1", intent_id="intent-headers", worker_run_id="worker-a",
                record=_tx(f"tx-{i}", "/a"),
            )
        calls: list[int] = []
        real_search = traffic.search

        def counting_search(**kwargs: Any) -> Any:
            calls.append(kwargs["offset"])
            return real_search(**kwargs)

        traffic.search = counting_search  # type: ignore[method-assign]
        rev = TrafficReporter(traffic)(
            _multi_result([("v-a", "worker-a", "/a")]), max_auto_candidates=5
        )
        assert rev.vulnerability_outcomes[0].search_truncated
        assert len(rev.added_snapshots) == 5
        # 1 discovery page (6 usable hits found in first 50 rows); the rest are tx lookups
        # via get(), which does not call search().
        assert calls == [0]
    finally:
        traffic.close()


@pytest.mark.parametrize(
    ("synthesis_status", "synthesis_body"),
    [("completed", "SQLi was NOT performed."), ("failed", "최종 합성 실패.")],
)
def test_revision_report_exposes_objective_outcome_and_synthesis(
    tmp_path: Path, synthesis_status: str, synthesis_body: str
) -> None:
    from base_harness.report.exporter import render_report_markdown
    from base_harness.types import IncompleteWork, SynthesisStatus

    traffic = _store(tmp_path)
    try:
        traffic.append(
            run_id="run-1", intent_id="intent-headers", worker_run_id="worker-a",
            record=_tx("tx-a", "/a"),
        )
        out = tmp_path / "out"
        base = _multi_result([("v-a", "worker-a", "/a")], out_dir=out)
        state = replace(
            base.state,
            incomplete_work=(IncompleteWork("probe_1", 1, "tool_errors", "boom", 2),),
            final_synthesis="SQLi was NOT performed. Authorization: Bearer topsecret-token-123",
            synthesis_status=SynthesisStatus(synthesis_status),
        )
        result = replace(
            base,
            status=RunLifecycleStatus.COMPLETED,
            stop_reason=EngineStopReason.NO_PROGRESS,
            state=state,
        )
        synthesis_section = f"## 최종 요약 ({synthesis_status})\n\n{synthesis_body}"
        initial_markdown = render_report_markdown(result)
        assert synthesis_section in initial_markdown
        if synthesis_status == "failed":
            assert "SQLi was NOT performed." not in initial_markdown

        revision = TrafficReporter(traffic)(result)
        assert revision.revision == 1
        for number in (1,None):
            doc = json.loads(_report(out,"json",number))
            assert doc["status"] == "completed"
            assert doc["objective_outcome"] == "incomplete"
            assert doc["exit_code"] == 2
            assert doc["synthesis_status"] == synthesis_status
            assert "SQLi was NOT performed" in doc["final_synthesis"]
            assert "topsecret-token-123" not in json.dumps(doc)
            assert doc["incomplete_work"][0]["intent_id"] == "probe_1"
            assert doc["summary"]["objective_outcome"] == "incomplete"
            assert doc["summary"]["incomplete_work_total"] == 1
        for number in (1,None):
            md = _report(out,"markdown",number)
            assert "| 목표 결과 | `incomplete` |" in md
            assert "## 미완료 작업" in md and "probe_1" in md
            assert synthesis_section in md
            if synthesis_status == "failed":
                assert "SQLi was NOT performed." not in md
            assert "목표 달성 여부는 목표 결과를 확인하세요" in md
            assert "topsecret-token-123" not in md
    finally:
        traffic.close()
