"""Tests for TrafficReporter: search, scoped binding, redaction, and revisions."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest

from base_harness.config import PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.redaction import mask_record
from base_harness.report.reporter import (
    EvidenceBindingError,
    EvidenceBindingSpec,
    TrafficReporter,
    load_report_history,
)
from base_harness.report.revalidation import SafeHttpVulnerabilityRevalidator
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
    ) -> _ContractTrafficEntry:
        masked = mask_record(record)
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
        rev0_json = run_dir / "revisions" / "run.report.rev-0000.json"
        rev0_md = run_dir / "revisions" / "run.report.rev-0000.md"
        assert rev0_json.read_text(encoding="utf-8") == '{"initial": true}\n'
        assert rev0_md.read_text(encoding="utf-8") == "# Initial Engine Report\n"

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
        assert [r.revision for r in history.revisions] == [0, 1, 2]
        assert Path(rev1.revision_json_path).exists()
        assert Path(rev1.revision_markdown_path).exists()
        assert Path(rev2.revision_json_path).exists()
        assert Path(rev2.revision_markdown_path).exists()
        assert Path(rev2.json_path).read_text(encoding="utf-8") == Path(
            rev2.revision_json_path
        ).read_text(encoding="utf-8")
        assert Path(rev2.markdown_path).read_text(encoding="utf-8") == Path(
            rev2.revision_markdown_path
        ).read_text(encoding="utf-8")

        # Verify no raw secrets leak into snapshots, JSON, or Markdown reports.
        all_text = "\n".join(
            [
                Path(rev2.json_path).read_text(encoding="utf-8"),
                Path(rev2.markdown_path).read_text(encoding="utf-8"),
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
        assert "Independent Revalidation History" in Path(rev2.markdown_path).read_text(
            encoding="utf-8"
        )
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
        assert "raw-target-secret" not in Path(rev1.json_path).read_text(encoding="utf-8")
        assert "raw-target-secret" not in Path(rev1.markdown_path).read_text(encoding="utf-8")

        # Run-ID mismatch on load_report_history and writing foreign run_id into run_dir.
        with pytest.raises(EvidenceBindingError, match="run_id"):
            load_report_history(run_dir, expected_run_id="run-other")
        foreign_res = _sample_engine_result(run_id="run-other", out_dir=run_dir)
        with pytest.raises(EvidenceBindingError, match="run_id"):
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
