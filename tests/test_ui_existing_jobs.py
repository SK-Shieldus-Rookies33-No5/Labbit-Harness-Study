"""Acceptance tests for Labbit Loop UI over existing CLI job definitions."""

from __future__ import annotations

import email
import http.client
import json
import os
import sqlite3
import threading
import urllib.error
import urllib.request
from contextlib import closing, contextmanager
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from base_harness import ui_jobs
from base_harness.errors import RevisionReadError, TrafficStoreBusy
from base_harness.model.scripted import ScriptedClient
from base_harness.redaction import sanitize_output
from base_harness.report.exporter import EXPORT_SCHEMA_VERSION
from base_harness.run_db import NAME as RUN_DB_NAME
from base_harness.run_db import RunDB, archive_revision_head, publication
from base_harness.run_plan import load_experiment, run_experiment
from base_harness.settlement import VERSION as V2_RULESET
from base_harness.settlement import Criteria, SettlementStore
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    ExplorationState,
    FinishReason,
    Message,
    ModelResponse,
    ObjectiveSpec,
    RunLifecycleStatus,
    RunSnapshot,
)
from base_harness.ui_jobs import UiJobServer, UiJobService


class _ScriptedModel:
    """Minimal deterministic ModelClient that completes on the first planner call."""

    def __init__(self, responses: list[ModelResponse] | None = None) -> None:
        self._responses = list(responses or [])
        self._lock = threading.Lock()
        self.calls = 0

    def complete(self, messages, tools) -> ModelResponse:  # noqa: ANN001
        with self._lock:
            self.calls += 1
            if self._responses:
                return self._responses.pop(0)
        return ModelResponse(
            text=json.dumps(
                {
                    "action": "COMPLETE",
                    "rationale": "scripted completion",
                    "intents": [],
                    "permission_requests": [],
                    "permission_intents": {},
                    "final_synthesis": "done",
                }
            )
        )


def _write_cli_job(
    experiments_dir: Path,
    *,
    name: str = "sample-job",
    with_auth: bool = False,
    objective: str = "Inspect security headers on {base_url}.",
) -> Path:
    experiments_dir.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any] = {
        "schema_version": "experiment-1",
        "name": name,
        "objective": objective,
        "target": {
            "base_url": "http://127.0.0.1:18080/",
            "allowed_hosts": ["127.0.0.1:18080"],
        },
        "budgets": {
            "max_rounds": 2,
            "max_intents_per_round": 2,
            "max_total_intents": 4,
            "max_total_steps": 6,
            "max_total_tool_calls": 6,
            "max_concurrency": 1,
            "max_no_progress_rounds": 1,
            "max_planner_steps_per_round": 1,
            "max_planner_tool_calls_per_round": 0,
        },
        "loop": {"max_steps": 2, "max_tool_calls": 2, "repeat_call_limit": 2},
        "timeouts": {
            "run_s": 30,
            "planner_round_s": 10,
            "request_s": 5,
            "finalize_reserve_s": 5,
            "tool_s": 5,
        },
        "output": {"dir": "../runs/sample"},
    }
    if with_auth:
        payload["auth_header"] = {"name": "Authorization", "value_env": "TEST_UI_JOB_SECRET"}
    path = experiments_dir / f"{name}.json"
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _http_json(
    url: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    token: str | None = None,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with _NO_PROXY_OPENER.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def _http_bytes(url: str, *, token: str | None = None) -> tuple[int, bytes]:
    headers = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, method="GET", headers=headers)
    try:
        with _NO_PROXY_OPENER.open(req, timeout=5) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _publish_v2_revision(
    db_path: Path,
    *,
    run_id: str,
    revision: int,
    outcome: str = "achieved",
    decision_id: str | None = None,
    markdown_body: str = "Report body",
    evidence: tuple[dict[str, str], ...] = (),
) -> tuple[bytes, bytes]:
    dec_id = decision_id or f"{revision:064x}"
    settlement = {
        "id": dec_id,
        "parent": f"{revision - 1:064x}" if revision > 0 else None,
        "run": run_id,
        "version": V2_RULESET,
        "criteria_hash": "0" * 64,
        "cutoff": 1,
        "status": "completed",
        "stop_reason": "planner_completed",
        "deadline_phase": "work",
        "assessment": "complete" if outcome == "achieved" else "incomplete",
        "objective_outcome": outcome,
        "reason": f"rev {revision} reason",
        "reasons": [f"rev {revision} reason"],
        "validations": {},
        "work_items": [],
        "unfinished": [],
    }
    report_obj = {
        "schema_version": EXPORT_SCHEMA_VERSION,
        "run_id": run_id,
        "revision": revision,
        "generated_at": "2026-11-28T00:00:00Z",
        "objective": {"objective": "Inspect security headers"},
        "status": "completed",
        "stop_reason": "planner_completed",
        "objective_outcome": outcome,
        "exit_code": 0 if outcome == "achieved" else 2,
        "steps": 0,
        "tool_calls": 0,
        "rounds": 1,
        "final_synthesis": "done",
        "synthesis_status": "complete",
        "incomplete_work": [],
        "state": {"run_id": run_id, "nodes": [], "edges": [], "summaries": []},
        "settlement": sanitize_output(settlement),
        "vulnerabilities": [],
        "evidence_snapshots": list(evidence),
        "worker_artifacts": {},
    }
    meta = {
        "run_id": run_id,
        "revision": revision,
        "created_at": "2026-11-28T00:00:00Z",
        "note": f"note-{revision}",
        "vulnerabilities_count": 0,
        "evidence_snapshots_count": len(evidence),
        "added_snapshot_ids": [item["snapshot_id"] for item in evidence],
        "binding_outcomes": [],
        "revalidation_statuses": {},
        "vulnerability_outcomes": [],
    }
    md_text = (
        f"# 반복 탐색 보고서\n\n"
        f"- **목표 결과:** `{outcome}`\n"
        f"- **판정:** `{dec_id}` · `{settlement['assessment']}` · rev {revision} reason\n\n"
        f"{markdown_body}\n"
    )
    if revision > 0:
        md_text += (
            f"\n## 운영자 정정 · {revision}\n\n"
            f"- 이전 판정: `{settlement['parent']}`\n"
            f"- 정정 판정: `{dec_id}` · `{outcome}`\n"
            f"- 종료 코드: `{'0' if outcome == 'achieved' else '2'}`\n"
            f"- 정정 사유: rev {revision} reason\n"
        )
    json_bytes = json.dumps(report_obj, ensure_ascii=False).encode("utf-8")
    md_bytes = md_text.encode("utf-8")

    with publication(db_path):
        archive = RunDB(db_path)
        with archive.connect(write=True) as conn:
            parent_key = settlement["parent"] or ""
            conn.execute(
                "INSERT OR REPLACE INTO decisions(id, run, parent, body) VALUES (?, ?, ?, ?)",
                (dec_id, run_id, parent_key, json.dumps(settlement)),
            )
            conn.execute(
                "UPDATE runs SET current=? WHERE run=?",
                (dec_id, run_id),
            )
            conn.execute(
                "INSERT OR REPLACE INTO public_reports(revision, meta, json, markdown) "
                "VALUES (?, ?, ?, ?)",
                (revision, json.dumps(meta), json_bytes, md_bytes),
            )
            conn.execute("UPDATE archive SET head=? WHERE singleton=1", (revision,))
    return json_bytes, md_bytes


def test_case1_shared_cli_config_new_run_requery_and_distinct_cli_vs_ui_ids(
    tmp_path: Path, monkeypatch
) -> None:
    exp_dir = tmp_path / "experiments"
    out_dir = tmp_path / "runs"
    cli_out = tmp_path / "cli_runs"
    job_path = _write_cli_job(
        exp_dir,
        name="shared-job",
        with_auth=True,
        objective="Log in with {{ENV:PROBE_PW}} on {base_url}.",
    )
    monkeypatch.setenv("TEST_UI_JOB_SECRET", "Bearer super-secret-value-123")
    monkeypatch.setenv("PROBE_PW", "hunter2-PlainSecret-XYZ")

    cli_cfg = load_experiment(job_path)
    cli_res = run_experiment(cli_cfg, model=_ScriptedModel(), out_dir=cli_out)

    service = UiJobService(
        experiments_dir=exp_dir,
        out_dir=out_dir,
        model_factory=lambda _cfg: _ScriptedModel(),
    )
    try:
        with UiJobServer(service, port=0) as srv:
            status, catalog = _http_json(f"{srv.url}/jobs")
            assert status == 200
            assert catalog["total"] == 1
            job = catalog["jobs"][0]
            assert job["job_id"] == "shared-job"
            assert job["auth_header"] == {
                "name": "Authorization",
                "value_env": "TEST_UI_JOB_SECRET",
            }
            assert "super-secret-value-123" not in json.dumps(job)
            assert "hunter2-PlainSecret-XYZ" not in json.dumps(job)

            # Start 1st UI run; secret must NOT leak in start response, list, or detail
            st1, body1 = _http_json(
                f"{srv.url}/jobs/shared-job/start",
                method="POST",
                body={"start_request_id": "req-first-0001"},
            )
            assert st1 == 201
            assert "hunter2-PlainSecret-XYZ" not in json.dumps(body1)
            run1_id = body1["run_id"]
            assert run1_id != cli_res.run_id
            service.wait_run(run1_id, timeout_s=5.0)

            st_get, snap_get = _http_json(f"{srv.url}/runs/{run1_id}")
            assert st_get == 200
            assert snap_get["run_id"] == run1_id
            assert "hunter2-PlainSecret-XYZ" not in json.dumps(snap_get)

            # Explicit second UI run gets a distinct run_id; previous run remains intact.
            st2, body2 = _http_json(
                f"{srv.url}/jobs/shared-job/start",
                method="POST",
                body={"start_request_id": "req-second-0002"},
            )
            assert st2 == 201
            run2_id = body2["run_id"]
            assert run2_id != run1_id
            assert run2_id != cli_res.run_id
            service.wait_run(run2_id, timeout_s=5.0)

            _, runs_list = _http_json(f"{srv.url}/runs")
            assert "hunter2-PlainSecret-XYZ" not in json.dumps(runs_list)
            ids = {r["run_id"] for r in runs_list["runs"]}
            assert ids == {run1_id, run2_id}

            # Reopen from disk and verify objective matches memory snapshot identically
            reopened = UiJobService(experiments_dir=exp_dir, out_dir=out_dir, state_dir=out_dir)
            try:
                disk_snap = reopened.get_run("local", run1_id)
                assert disk_snap["objective"] == snap_get["objective"]
                assert "hunter2-PlainSecret-XYZ" not in json.dumps(disk_snap)
            finally:
                reopened.close()
    finally:
        service.close()


def test_case2_duplicate_clicks_and_lost_response_recovery(tmp_path: Path) -> None:
    exp_dir = tmp_path / "experiments"
    out_dir = tmp_path / "runs"
    _write_cli_job(exp_dir, name="dup-job")

    service = UiJobService(
        experiments_dir=exp_dir,
        out_dir=out_dir,
        model_factory=lambda _cfg: _ScriptedModel(),
    )
    try:
        with UiJobServer(service, port=0) as srv:
            results: list[tuple[int, dict[str, Any]]] = []
            lock = threading.Lock()

            def fire() -> None:
                res = _http_json(
                    f"{srv.url}/jobs/dup-job/start",
                    method="POST",
                    body={"start_request_id": "req-dup-00000001"},
                )
                with lock:
                    results.append(res)

            threads = [threading.Thread(target=fire) for _ in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            statuses = sorted(r[0] for r in results)
            assert statuses.count(201) == 1
            assert all(s in (200, 201, 409) for s in statuses)
            run_ids = {r[1]["run_id"] for r in results if r[0] in (200, 201)}
            assert len(run_ids) == 1
            created_run_id = next(iter(run_ids))
            service.wait_run(created_run_id, timeout_s=5.0)

            # Lost response recovery via GET /starts/{start_request_id}
            st_lookup, lookup = _http_json(f"{srv.url}/starts/req-dup-00000001")
            assert st_lookup == 200
            assert lookup["status"] == "created"
            assert lookup["run_id"] == created_run_id

            # Unknown start request returns 404 AND fences that ID against late creation
            st_missing, _ = _http_json(f"{srv.url}/starts/req-never-00000009")
            assert st_missing == 404
            st_fenced, fenced_body = _http_json(
                f"{srv.url}/jobs/dup-job/start",
                method="POST",
                body={"start_request_id": "req-never-00000009"},
            )
            assert st_fenced == 409
            assert fenced_body["error"]["code"] == "start_request_abandoned"

            # Pending reservation returns 200 status='pending' (never 404)
            service._store.reserve_start("local", "req-pend-00000001", "dup-job", "dup-job-pend")
            st_pend, pend_body = _http_json(f"{srv.url}/starts/req-pend-00000001")
            assert st_pend == 200
            assert pend_body["status"] == "pending"

            # Cross-job reuse of existing start_request_id returns 409 conflict
            _write_cli_job(exp_dir, name="other-job")
            st_conflict, conflict_body = _http_json(
                f"{srv.url}/jobs/other-job/start",
                method="POST",
                body={"start_request_id": "req-dup-00000001"},
            )
            assert st_conflict == 409
            assert conflict_body["error"]["code"] == "start_request_conflict"

            # Verify only 1 run directory exists on disk.
            assert len([p for p in out_dir.iterdir() if p.is_dir()]) == 1
    finally:
        service.close()


def test_case3_start_denial_in_run_permission_and_owner_isolation(tmp_path: Path) -> None:
    exp_dir = tmp_path / "experiments"
    out_dir = tmp_path / "runs"
    _write_cli_job(exp_dir, name="auth-job")

    def authorizer(owner: str, _job_id: str, _cfg) -> tuple[bool, str]:  # noqa: ANN001
        if owner == "blocked-user":
            return False, "start_permission_denied"
        return True, "ok"

    service = UiJobService(
        experiments_dir=exp_dir,
        out_dir=out_dir,
        model_factory=lambda _cfg: _ScriptedModel(),
        start_authorizer=authorizer,
    )
    tokens = {"tok-a": "user-a", "tok-b": "user-b", "tok-blocked": "blocked-user"}
    try:
        with UiJobServer(service, port=0, token_principals=tokens) as srv:
            # Denied start creates 0 runs and records denial in audit log
            st_deny, deny_body = _http_json(
                f"{srv.url}/jobs/auth-job/start",
                method="POST",
                body={"start_request_id": "req-blocked-0001"},
                token="tok-blocked",
            )
            assert st_deny == 403
            assert deny_body["error"]["code"] == "start_permission_denied"
            assert [p for p in out_dir.iterdir() if p.is_dir()] == []

            # Allowed start for user-a creates 1 run
            st_ok, ok_body = _http_json(
                f"{srv.url}/jobs/auth-job/start",
                method="POST",
                body={"start_request_id": "req-allow-000001"},
                token="tok-a",
            )
            assert st_ok == 201
            run_id = ok_body["run_id"]
            service.wait_run(run_id, timeout_s=5.0)

            # Simulate an in-run permission denial, independent continuation,
            # and narrowed re-application.
            review_file = out_dir / run_id / ".permission-review.jsonl"
            review_records = [
                {
                    "status": "original_denial",
                    "run_id": run_id,
                    "round": 1,
                    "denial_seq": 3,
                    "request_index": 0,
                    "reason_code": "gate_denied",
                    "intent_ids": ["intent-blocked"],
                },
                {
                    "status": "submitted",
                    "run_id": run_id,
                    "round": 1,
                    "denial_seq": 3,
                    "request_index": 0,
                    "intent_ids": ["intent-blocked"],
                },
            ]
            review_file.write_text(
                "\n".join(json.dumps(r) for r in review_records) + "\n", encoding="utf-8"
            )

            st_perm, perm_body = _http_json(f"{srv.url}/runs/{run_id}/permissions", token="tok-a")
            assert st_perm == 200
            assert len(perm_body["records"]) == 2
            assert all(r["approved"] is False for r in perm_body["records"])
            assert perm_body["records"][1]["status"] == "submitted"

            # Unauthorized user-b cannot list, read detail, events, permissions, or reports
            _, list_b = _http_json(f"{srv.url}/runs", token="tok-b")
            assert list_b["runs"] == []
            for path in (
                f"/runs/{run_id}",
                f"/runs/{run_id}/events",
                f"/runs/{run_id}/permissions",
                f"/runs/{run_id}/report/revisions",
                f"/runs/{run_id}/report/revisions/0/published/json",
            ):
                code, _ = _http_json(f"{srv.url}{path}", token="tok-b")
                assert code == 403

            audits = service.audit_rows()
            outcomes = [a["outcome"] for a in audits]
            assert "denied" in outcomes
            assert "started" in outcomes
            assert "read_denied" in outcomes
    finally:
        service.close()


_SNAPSHOT_START = "2026-11-28T00:01:00Z"
_SNAPSHOT_END = "2026-11-28T00:02:00Z"


def _register_snapshot_run(service: UiJobService, run: str, run_dir: Path) -> None:
    request = f"request-{run}"
    service._store.reserve_start("alice", request, "pub-job", run)
    service._store.mark_started("alice", request, "pub-job", run, run_dir, "Inspect")


def _snapshot_archive(root: Path, run: str) -> RunDB:
    path = root / run / RUN_DB_NAME
    path.parent.mkdir(parents=True)
    archive = RunDB(path)
    archive.initialize(run)
    SettlementStore(path).start(run, Criteria())
    return archive


def _snapshot_service(root: Path) -> UiJobService:
    return UiJobService(experiments_dir=root / "experiments", out_dir=root, state_dir=root)


def _snapshot_event(archive: RunDB, status: str) -> None:
    with closing(sqlite3.connect(archive.path)) as db, db:
        db.execute("UPDATE archive SET started_at=?, ended_at=?", (_SNAPSHOT_START, _SNAPSHOT_END))
        db.execute(
            "INSERT OR REPLACE INTO public_events VALUES(17, '', 'engine_run_finished', ?)",
            (json.dumps({"data": {"status": status, "stop_reason": "planner_completed"}}),),
        )


def _expected_read_error(run: str, *, started_at=None, ended_at=None, last_event_seq=0) -> dict:
    return {
        "run_id": run,
        "job_id": "pub-job",
        "objective": "Inspect",
        "status": "read_error",
        "read_error": True,
        "is_terminal": False,
        "stop_reason": None,
        "objective_outcome": None,
        "settlement_missing": False,
        "started_at": started_at,
        "ended_at": ended_at,
        "last_event_seq": last_event_seq,
    }


def test_case4_settlement_revisions_isolation_corrupt_and_sqlite_restore(tmp_path: Path) -> None:
    run_a, run_b = "run-a", "run-b"
    source = tmp_path / "source"
    archive_a = _snapshot_archive(source, run_a)
    archive_b = _snapshot_archive(source, run_b)
    expected = {
        (run_a, 0): _publish_v2_revision(
            archive_a.path, run_id=run_a, revision=0, outcome="incomplete", markdown_body="A0"
        ),
        (run_a, 1): _publish_v2_revision(
            archive_a.path, run_id=run_a, revision=1, outcome="achieved", markdown_body="A1"
        ),
        (run_b, 0): _publish_v2_revision(
            archive_b.path, run_id=run_b, revision=0, outcome="achieved", markdown_body="B0"
        ),
    }
    _snapshot_event(archive_a, "failed")
    _snapshot_event(archive_b, "failed")
    active = _snapshot_service(source)
    try:
        for archive, run in ((archive_a, run_a), (archive_b, run_b)):
            _register_snapshot_run(active, run, archive.path.parent)
            assert active.get_run("alice", run)["objective_outcome"] == "achieved"
    finally:
        active.close()

    restored_root = tmp_path / "restored"
    restored_root.mkdir()
    restored = _snapshot_service(restored_root)
    try:
        copies = {}
        for archive, run in ((archive_a, run_a), (archive_b, run_b)):
            run_dir = restored_root / run
            run_dir.mkdir()
            archive.backup(run_dir / RUN_DB_NAME)
            copies[run] = RunDB(run_dir / RUN_DB_NAME)
            _register_snapshot_run(restored, run, run_dir)
        with UiJobServer(restored, port=0, token_principals={"a": "alice", "b": "bob"}) as server:
            collection = f"{server.url}/runs"
            for (run, revision), (json_blob, md_blob) in expected.items():
                url = f"{collection}/{run}/report/revisions/{revision}/published"
                assert _http_bytes(f"{url}/json", token="a") == (200, json_blob)
                assert _http_bytes(f"{url}/markdown", token="a") == (200, md_blob)
                document = json.loads(json_blob)
                assert document["settlement"]["id"] == f"{revision:064x}"
                assert document["evidence_snapshots"] == []
            for run in (run_a, run_b):
                status, detail = _http_json(f"{collection}/{run}", token="a")
                assert status == 200
                assert (detail["status"], detail["objective_outcome"]) == ("completed", "achieved")
                assert detail["settlement_missing"] is False
            assert _http_json(collection, token="b") == (200, {"runs": [], "total": 0})

            # The 7b92dec event fallback applies to unpublished runs only. Head 0
            # still identifies a publication when its settlement has been lost.
            with closing(sqlite3.connect(copies[run_b].path)) as db, db:
                db.execute("DELETE FROM decisions")
            status, error = _http_json(
                f"{collection}/{run_b}/report/revisions/0/published/json", token="a"
            )
            assert (status, error["error"]["code"]) == (422, "revision_unreadable")

            for event_status in ("failed", "completed"):
                _snapshot_event(copies[run_b], event_status)
                read_error = _expected_read_error(
                    run_b, started_at=_SNAPSHOT_START, ended_at=_SNAPSHOT_END, last_event_seq=17
                )
                assert _http_json(f"{collection}/{run_b}", token="a") == (
                    200, {**read_error, "attachments": []},
                )
                status, listing = _http_json(collection, token="a")
                assert status == 200 and listing["total"] == 2
                rows = {row["run_id"]: row for row in listing["runs"]}
                assert rows[run_b] == read_error
                assert rows[run_a]["objective_outcome"] == "achieved"

            with closing(sqlite3.connect(copies[run_b].path)) as db, db:
                db.execute("DELETE FROM public_events")
                db.execute("UPDATE archive SET ended_at=''")
            assert _http_json(f"{collection}/{run_b}", token="a") == (
                200,
                {
                    **_expected_read_error(run_b, started_at=_SNAPSHOT_START, ended_at=""),
                    "attachments": [],
                },
            )

            # Another detached copy retains the older publication in both cases.
            for mutation in (
                "DELETE FROM decisions WHERE id=(SELECT current FROM runs)",
                f"UPDATE runs SET current='{0:064x}'",
            ):
                damaged_dir = tmp_path / f"damaged-{mutation.split()[0].lower()}"
                damaged_dir.mkdir()
                path = damaged_dir / RUN_DB_NAME
                archive_a.backup(path)
                with closing(sqlite3.connect(path)) as db, db:
                    db.execute(mutation)
                damaged = _snapshot_service(tmp_path / f"service-{damaged_dir.name}")
                try:
                    _register_snapshot_run(damaged, run_a, damaged_dir)
                    assert damaged.get_run("alice", run_a) == _expected_read_error(
                        run_a, started_at=_SNAPSHOT_START, ended_at=_SNAPSHOT_END, last_event_seq=17
                    )
                    for fmt, original in zip(
                        ("json", "markdown"), expected[(run_a, 0)], strict=True
                    ):
                        assert damaged.get_published_report("alice", run_a, 0, fmt)[0] == original
                finally:
                    damaged.close()
    finally:
        restored.close()


@pytest.mark.parametrize(
    ("event_status", "expected_outcome", "settlement_missing"),
    [
        ("failed", "failed", False),
        ("cancelled", "cancelled", False),
        ("completed", "incomplete", True),
        (None, None, False),
    ],
)
def test_unpublished_terminal_snapshot(
    tmp_path, event_status, expected_outcome, settlement_missing
):
    archive = _snapshot_archive(tmp_path, "unpublished")
    if event_status is not None:
        _snapshot_event(archive, event_status)
    else:
        with closing(sqlite3.connect(archive.path)) as db, db:
            db.execute("UPDATE archive SET ended_at=?", (_SNAPSHOT_END,))
    service = _snapshot_service(tmp_path)
    try:
        _register_snapshot_run(service, "unpublished", archive.path.parent)
        snap = service.get_run("alice", "unpublished")
        if event_status is None:
            assert snap == _expected_read_error(
                "unpublished", started_at="", ended_at=_SNAPSHOT_END
            )
        else:
            assert snap["status"] == event_status
            assert snap["is_terminal"] is True
            assert snap["objective_outcome"] == expected_outcome
            assert snap["settlement_missing"] is settlement_missing
        assert service.list_runs("alice") == {"runs": [snap], "total": 1}
        assert service.list_report_revisions("alice", "unpublished") == {
            "run_id": "unpublished",
            "published": False,
            "revisions": [],
        }
    finally:
        service.close()


@pytest.mark.parametrize(
    ("status", "reason", "outcome"),
    [
        ("cancelled", "cancelled", "cancelled"),
        ("failed", "planner_aborted", "failed"),
        ("completed", "planner_completed", "incomplete"),
    ],
)
def test_summary_publication_snapshot_after_sqlite_restore(tmp_path, status, reason, outcome):
    run = "summary-run"
    archive = _snapshot_archive(tmp_path / "source", run)
    decision = SettlementStore(archive.path).settle(run, status, reason)
    archive.publish_summary(
        EngineRunResult(
            run_id=run,
            objective=ObjectiveSpec("Inspect"),
            status=RunLifecycleStatus(status),
            stop_reason=EngineStopReason(reason),
            state=ExplorationState(run_id=run),
            ended_at=_SNAPSHOT_END,
            settlement=decision,
        )
    )
    with closing(sqlite3.connect(archive.path)) as db:
        json_blob, markdown_blob = db.execute(
            "SELECT json, markdown FROM public_reports WHERE revision=0"
        ).fetchone()
    published = json.loads(json_blob)
    assert "revision" not in published
    assert published["settlement"]["id"] == decision["id"]
    assert published["evidence_snapshots"] == []

    restored = tmp_path / "restored" / run
    restored.mkdir(parents=True)
    archive.backup(restored / RUN_DB_NAME)
    service = _snapshot_service(restored.parent)
    try:
        _register_snapshot_run(service, run, restored)
        snap = service.get_run("alice", run)
        assert (snap["status"], snap["stop_reason"], snap["objective_outcome"]) == (
            status,
            reason,
            outcome,
        )
        assert snap["settlement_missing"] is False
        assert snap["is_terminal"] is True
        assert "read_error" not in snap
        assert service.list_runs("alice") == {"runs": [snap], "total": 1}
        assert service.get_published_report("alice", run, 0, "json")[0] == json_blob
        assert service.get_published_report("alice", run, 0, "markdown")[0] == markdown_blob
    finally:
        service.close()


@pytest.mark.parametrize(
    ("case", "status", "code"),
    [
        ("unregistered", 404, "run_not_found"),
        ("other-owner", 403, "forbidden"),
        ("absent", 404, "run_not_found"),
        ("file-link", 403, "unsafe_revision_path"),
        ("parent-link", 403, "unsafe_revision_path"),
        ("sidecar-link", 403, "unsafe_revision_path"),
        ("head-mismatch", 200, None),
        ("registration-without-head", 200, None),
        ("run-identity", 200, None),
        ("revision-identity", 200, None),
        ("missing-decision", 200, None),
        ("missing-current", 200, None),
        ("missing-run-row", 200, None),
        ("decision-identity", 200, None),
        ("invalid-type", 200, None),
        ("invalid-enum", 200, None),
        ("unsupported-schema", 422, "revision_schema_unsupported"),
        ("internal-sqlite", 500, "internal_error"),
    ],
)
def test_published_snapshot_http_errors(tmp_path, monkeypatch, case, status, code):
    run = "error-run"
    archive = _snapshot_archive(tmp_path, run)
    _publish_v2_revision(archive.path, run_id=run, revision=0)
    service = _snapshot_service(tmp_path)
    try:
        if case != "unregistered":
            _register_snapshot_run(service, run, archive.path.parent)
        before_timing = {"head-mismatch", "registration-without-head", "run-identity"}
        mutations = {
            "head-mismatch": "UPDATE archive SET head=1",
            "registration-without-head": "UPDATE archive SET head=NULL",
            "run-identity": "UPDATE archive SET run='other-run'",
            "revision-identity": "UPDATE public_reports SET meta=json_set(meta,'$.revision',1)",
            "missing-decision": "DELETE FROM decisions",
            "missing-current": "UPDATE runs SET current=NULL",
            "missing-run-row": "DELETE FROM runs",
            "unsupported-schema": "UPDATE archive SET version=99",
        }
        if case in ("decision-identity", "invalid-type", "invalid-enum"):
            field, value = {
                "decision-identity": ("id", "1" * 64),
                "invalid-type": ("status", 3),
                "invalid-enum": ("objective_outcome", "unknown"),
            }[case]
            # Keep embedded and stored decision bodies in agreement.
            with closing(sqlite3.connect(archive.path)) as db, db:
                db.execute("UPDATE decisions SET body=json_set(body,?,?)", (f"$.{field}", value))
                db.execute(
                    "UPDATE public_reports SET json=CAST(json_set(json,?,?) AS BLOB)",
                    (f"$.settlement.{field}", value),
                )
        elif case in mutations:
            with closing(sqlite3.connect(archive.path)) as db, db:
                db.execute(mutations[case])
        elif case == "absent":
            archive.path.unlink()
        elif case in ("file-link", "parent-link"):
            source = archive.path if case == "file-link" else archive.path.parent
            target = tmp_path / "original"
            source.rename(target)
            source.symlink_to(target)
        elif case == "sidecar-link":
            Path(f"{archive.path}-wal").symlink_to(tmp_path / "missing-target")
        elif case == "internal-sqlite":

            def read_failure(*args, **kwargs):
                raise sqlite3.OperationalError("synthetic I/O failure")

            monkeypatch.setattr("base_harness.ui_jobs.verified_revision_decision", read_failure)

        with UiJobServer(service, port=0, token_principals={"a": "alice", "b": "bob"}) as server:
            token = "b" if case == "other-owner" else "a"
            actual, body = _http_json(f"{server.url}/runs/{run}", token=token)
            assert actual == status
            if code is None:
                date = None if case in before_timing else ""
                assert body == {
                    **_expected_read_error(run, started_at=date, ended_at=date),
                    "attachments": [],
                }
            else:
                assert body["error"]["code"] == code
                assert str(tmp_path) not in json.dumps(body)
            assert _http_json(f"{server.url}/runs", token="b") == (200, {"runs": [], "total": 0})
    finally:
        service.close()


def _fake_running_manager(run: str):
    snapshot = RunSnapshot(run, ObjectiveSpec("Inspect"), RunLifecycleStatus.RUNNING)
    return SimpleNamespace(get_snapshot=lambda _run: snapshot)


def test_cancel_run_requires_owner_and_active_manager(tmp_path, monkeypatch):
    run = "stop-run"
    archive = _snapshot_archive(tmp_path, run)
    service = _snapshot_service(tmp_path)
    try:
        _register_snapshot_run(service, run, archive.path.parent)
        state = {"status": RunLifecycleStatus.RUNNING, "calls": 0}

        def snapshot(_run):
            return RunSnapshot(run, ObjectiveSpec("Inspect"), state["status"])

        def cancel(_run, *, reason):
            assert reason == "stopped by operator"
            state["calls"] += 1
            state["status"] = RunLifecycleStatus.CANCEL_REQUESTED
            return snapshot(_run)

        manager = SimpleNamespace(get_snapshot=snapshot, cancel_run=cancel)
        monkeypatch.setattr(service, "_manager_for", lambda _: manager)
        with UiJobServer(service, port=0, token_principals={"a": "alice", "b": "bob"}) as server:
            url = f"{server.url}/runs/{run}/cancel"
            assert _http_json(url, method="POST", body={})[0] == 401
            assert (
                _http_json(f"{server.url}/runs/absent/cancel", method="POST", body={}, token="a")[0]
                == 404
            )
            assert _http_json(url, method="POST", body={}, token="b")[0] == 403
            assert state["calls"] == 0
            assert any(row["outcome"] == "read_denied" and row["run_id"] == run
                       for row in service.audit_rows())
            assert _http_json(url, method="POST", body={"unexpected": 1}, token="a")[0] == 400
            assert state["calls"] == 0
            status, stopped = _http_json(url, method="POST", body={}, token="a")
            assert status == 200
            assert stopped["run_id"] == run
            assert stopped["status"] == "cancel_requested"
            assert state["calls"] == 1
            state["status"] = RunLifecycleStatus.CANCELLED
            assert _http_json(url, method="POST", body={}, token="a")[0] == 409
            assert state["calls"] == 1
        monkeypatch.setattr(service, "_manager_for", lambda _: None)
        state["status"] = RunLifecycleStatus.RUNNING
        with UiJobServer(service, port=0, token_principals={"a": "alice"}) as server:
            assert (
                _http_json(f"{server.url}/runs/{run}/cancel", method="POST", body={}, token="a")[0]
                == 409
            )
    finally:
        service.close()


@pytest.mark.parametrize("mode", ("v2", "approval"))
def test_active_snapshot_reads_publication_head_before_memory(tmp_path, monkeypatch, mode):
    if mode == "approval":
        from test_approval_publication_roundtrip import _build_public_copies

        source = tmp_path / "source"
        source.mkdir()
        copies, initial, correction, _ = _build_public_copies(source)
        head_archive = RunDB(copies[1])
        run = correction.run
        outcome = "incomplete"
    else:
        run = "active"
        head_archive = _snapshot_archive(tmp_path / "source", run)
        _publish_v2_revision(head_archive.path, run_id=run, revision=0)
        outcome = "achieved"

    root = tmp_path / "restored"
    run_dir = root / run
    run_dir.mkdir(parents=True)
    path = run_dir / RUN_DB_NAME
    head_archive.backup(path)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE archive SET head=NULL")
        db.execute("DELETE FROM public_reports")

    service = _snapshot_service(root)
    try:
        _register_snapshot_run(service, run, run_dir)
        with monkeypatch.context() as active:
            active.setattr(service, "_manager_for", lambda _: _fake_running_manager(run))
            running = service.get_run("alice", run)
            assert running["status"] == "running"
            assert running["objective_outcome"] is None
            assert running["is_terminal"] is False
            assert service.list_runs("alice") == {"runs": [running], "total": 1}
            if mode == "approval":
                with (
                    pytest.raises(RevisionReadError, match="revision unreadable"),
                    RunDB(path).revision_snapshot(run),
                ):
                    pytest.fail("the default reader accepted unpublished decision rows")
                # Registration is still enforced in the active reader.
                with closing(sqlite3.connect(path)) as db, db:
                    db.execute("INSERT INTO public_reports VALUES(0, '{}', X'7B7D', X'')")
                assert service.get_run("alice", run) == _expected_read_error(run)

            path.unlink()
            assert service.get_run("alice", run) == running
            head_archive.backup(path)
            published = service.get_run("alice", run)
            assert (published["status"], published["objective_outcome"]) == ("completed", outcome)
            if mode == "approval":
                for candidate in (initial, correction):
                    content, _, _ = service.get_published_report(
                        "alice", run, candidate.revision, "json"
                    )
                    assert content == candidate.json_blob
                    document = json.loads(content)
                    assert document["settlement"]["id"] == candidate.decision_id
                    supply = json.loads(candidate.frozen_supply)
                    for kind, group in document["reviewed_evidence_supply"].items():
                        assert [(item["id"], item["worker_run_id"]) for item in group["items"]] == [
                            (item["id"], item["worker_run_id"]) for item in supply[kind]["items"]
                        ]
                    assert (
                        service.get_published_report("alice", run, candidate.revision, "markdown")[
                            0
                        ]
                        == candidate.markdown_blob
                    )
        assert service.get_run("alice", run) == published
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("DELETE FROM decisions WHERE id=(SELECT current FROM runs)")
        damaged = service.get_run("alice", run)
        assert damaged["status"] == "read_error"
        with monkeypatch.context() as active:
            active.setattr(service, "_manager_for", lambda _: _fake_running_manager(run))
            assert service.get_run("alice", run) == damaged
            assert service.list_runs("alice") == {"runs": [damaged], "total": 1}
    finally:
        service.close()


def test_active_snapshot_preserves_completed_memory_without_settlement(tmp_path, monkeypatch):
    run = "active-completed"
    archive = _snapshot_archive(tmp_path, run)
    service = _snapshot_service(tmp_path)
    try:
        _register_snapshot_run(service, run, archive.path.parent)
        snapshot = RunSnapshot(run, ObjectiveSpec("Inspect"), RunLifecycleStatus.COMPLETED)
        monkeypatch.setattr(
            service, "_manager_for", lambda _: SimpleNamespace(get_snapshot=lambda _run: snapshot)
        )
        detail = service.get_run("alice", run)
        assert (detail["status"], detail["objective_outcome"]) == ("completed", "incomplete")
        assert detail["is_terminal"] is True
        assert detail["settlement_missing"] is True
    finally:
        service.close()


@pytest.mark.parametrize("busy", ("exception", "sqlite", "replaced", "unpublished"))
def test_snapshot_busy_and_replacement_are_isolated_per_row(tmp_path, monkeypatch, busy):
    from base_harness.run_db import verified_revision_decision

    run_a, run_b = "busy-a", "busy-b"
    archive_a = _snapshot_archive(tmp_path, run_a)
    archive_b = _snapshot_archive(tmp_path, run_b)
    if busy != "unpublished":
        _publish_v2_revision(archive_a.path, run_id=run_a, revision=0, outcome="incomplete")
    _publish_v2_revision(archive_b.path, run_id=run_b, revision=0, outcome="achieved")
    service = _snapshot_service(tmp_path)
    try:
        _register_snapshot_run(service, run_a, archive_a.path.parent)
        _register_snapshot_run(service, run_b, archive_b.path.parent)
        # A stale manager must not hide transient storage failures.
        monkeypatch.setattr(
            service,
            "_manager_for",
            lambda run: _fake_running_manager(run) if run == run_a else None,
        )
        original_path_check = RunDB._check_revision_path

        replaced = False

        def busy_decision(db, run, *args, **kwargs):
            nonlocal replaced
            if run == run_a:
                if busy == "sqlite":
                    error = sqlite3.OperationalError("database is locked")
                    error.sqlite_errorcode = sqlite3.SQLITE_BUSY
                    raise error
                if busy == "replaced":
                    replaced = True
                    raise RevisionReadError(422, "revision_unreadable")
                raise TrafficStoreBusy("synthetic contention")
            return verified_revision_decision(db, run, *args, **kwargs)

        def replaced_path(self, *, legacy_available=False):
            identity = original_path_check(self, legacy_available=legacy_available)
            if self.path == archive_a.path and replaced:
                return [*identity, (-1, -1)]
            return identity

        def busy_unpublished_head(db, run):
            if run == run_a:
                raise TrafficStoreBusy("synthetic contention before publication")
            return archive_revision_head(db, run)

        with UiJobServer(service, port=0, token_principals={"a": "alice", "b": "bob"}) as server:
            collection = f"{server.url}/runs"
            detail = f"{collection}/{run_a}"
            with monkeypatch.context() as fault:
                fault.setattr("base_harness.ui_jobs.verified_revision_decision", busy_decision)
                fault.setattr(RunDB, "_check_revision_path", replaced_path)
                if busy == "unpublished":
                    fault.setattr(
                        "base_harness.run_db.archive_revision_head", busy_unpublished_head
                    )
                status, listing = _http_json(collection, token="a")
                assert status == 200 and listing["total"] == 2
                rows = {row["run_id"]: row for row in listing["runs"]}
                assert rows[run_a] == _expected_read_error(run_a)
                assert rows[run_b]["objective_outcome"] == "achieved"
                replaced = False
                status, body = _http_json(detail, token="a")
                assert (status, body["error"]["code"]) == (500, "internal_error")
            assert _http_json(collection, token="b") == (200, {"runs": [], "total": 0})
            status, recovered = _http_json(detail, token="a")
            expected = ("running", None) if busy == "unpublished" else ("completed", "incomplete")
            assert status == 200
            assert (recovered["status"], recovered["objective_outcome"]) == expected
    finally:
        service.close()


def test_published_snapshot_reads_head_verdict_and_timing_in_one_transaction(tmp_path, monkeypatch):
    from base_harness.run_db import verified_revision_decision

    run = "one-transaction"
    archive = _snapshot_archive(tmp_path, run)
    _publish_v2_revision(archive.path, run_id=run, revision=0, outcome="incomplete")
    _publish_v2_revision(archive.path, run_id=run, revision=1, outcome="achieved")
    _snapshot_event(archive, "failed")
    service = _snapshot_service(tmp_path)
    try:
        _register_snapshot_run(service, run, archive.path.parent)
        opened, statements, observed = [], [], []
        original_connect = RunDB.connect

        @contextmanager
        def record_connect(self, **kwargs):
            with original_connect(self, **kwargs) as db:
                opened.append((db, kwargs))
                db.set_trace_callback(
                    lambda sql: statements.append((sql.lower(), db.in_transaction))
                )
                yield db

        def record_head(db, run):
            observed.append(("head", db, db.in_transaction))
            return archive_revision_head(db, run)

        def record_decision(db, *args, **kwargs):
            observed.append(("settlement", db, db.in_transaction))
            return verified_revision_decision(db, *args, **kwargs)

        def unexpected_read(*args, **kwargs):
            pytest.fail("read opened a separate summary, outcome or event connection")

        monkeypatch.setattr(RunDB, "connect", record_connect)
        monkeypatch.setattr("base_harness.run_db.archive_revision_head", record_head)
        monkeypatch.setattr("base_harness.ui_jobs.verified_revision_decision", record_decision)
        for method in ("summary", "outcome", "events", "result"):
            monkeypatch.setattr(RunDB, method, unexpected_read)
        snap = service.get_run("alice", run)
        assert (
            snap["status"],
            snap["objective_outcome"],
            snap["started_at"],
            snap["ended_at"],
            snap["last_event_seq"],
        ) == ("completed", "achieved", _SNAPSHOT_START, _SNAPSHOT_END, 17)
        [(db, options)] = opened
        assert options == {"private_read": True}
        assert observed == [("head", db, True), ("settlement", db, True)]
        for expression in ("started_at, ended_at", "max(seq)"):
            assert [in_transaction for sql, in_transaction in statements if expression in sql] == [
                True
            ]
    finally:
        service.close()


@pytest.mark.parametrize(
    ("damage", "status", "code"),
    [
        ("row-key-and-current", 422, "revision_unreadable"),
        ("row-run", 409, "revision_identity_mismatch"),
        ("body-run", 422, "revision_unreadable"),
        ("body-id", 422, "revision_unreadable"),
        ("body-version", 422, "revision_unreadable"),
        ("body-type", 422, "revision_unreadable"),
        ("body-enum", 422, "revision_unreadable"),
        ("body-json", 422, "revision_unreadable"),
        ("embedded-type", 422, "revision_unreadable"),
        ("embedded-id", 422, "revision_unreadable"),
        ("no-embedded-head", 422, "revision_unreadable"),
        ("no-embedded-past", 422, "revision_unreadable"),
        ("no-ledger", 422, "revision_unreadable"),
        ("legacy-version", 422, "revision_unreadable"),
    ],
)
def test_attachment_rejects_selected_decision_damage(tmp_path, damage, status, code):
    run = "selection"
    archive = _snapshot_archive(tmp_path / "source", run)
    originals = [
        _publish_v2_revision(archive.path, run_id=run, revision=0, outcome="incomplete"),
        _publish_v2_revision(archive.path, run_id=run, revision=1, outcome="achieved"),
    ]
    run_dir = tmp_path / "restored" / run
    run_dir.mkdir(parents=True)
    path = run_dir / RUN_DB_NAME
    archive.backup(path)
    selected = 0 if damage == "no-embedded-past" else 1
    other = 1 - selected
    key = f"{selected:064x}"
    body_changes = {
        "body-run": ("run", "foreign"),
        "body-id": ("id", "body-key"),
        "body-version": ("version", "wrong-version"),
        "legacy-version": ("version", "wrong-version"),
        "body-type": ("status", 42),
        "body-enum": ("objective_outcome", "unknown"),
    }
    with closing(sqlite3.connect(path)) as db, db:
        if damage == "legacy-version":
            db.execute("ALTER TABLE runs DROP COLUMN version")
        if damage in body_changes:
            field, value = body_changes[damage]
            db.execute(
                "UPDATE decisions SET body=json_set(body,?,?) WHERE id=?",
                (
                    f"$.{field}",
                    value,
                    key,
                ),
            )
            db.execute(
                "UPDATE public_reports SET json=CAST(json_set(json,?,?) AS BLOB) WHERE revision=?",
                (f"$.settlement.{field}", value, selected),
            )
        elif damage == "row-key-and-current":
            db.execute("UPDATE decisions SET id='wrong-key' WHERE id=?", (key,))
            db.execute("UPDATE runs SET current='wrong-key'")
        elif damage == "row-run":
            db.execute("UPDATE decisions SET run='foreign' WHERE id=?", (key,))
        elif damage == "body-json":
            db.execute("UPDATE decisions SET body='{' WHERE id=?", (key,))
        elif damage in ("embedded-type", "embedded-id"):
            field, value = ("cutoff", 1.0) if damage == "embedded-type" else ("id", "wrong-key")
            db.execute(
                "UPDATE public_reports SET json=CAST(json_set(json,?,?) AS BLOB) WHERE revision=?",
                (f"$.settlement.{field}", value, selected),
            )
        elif damage in ("no-embedded-head", "no-embedded-past"):
            if damage == "no-embedded-head":
                from base_harness.report.reporter import REPORT_REVISION_SCHEMA_VERSION

                # A detailed publication's schema is independent of the embedded parent.
                db.execute(
                    "UPDATE public_reports "
                    "SET json=CAST(json_set(json,'$.schema_version',?) AS BLOB) WHERE revision=?",
                    (REPORT_REVISION_SCHEMA_VERSION, selected),
                )
            db.execute(
                "UPDATE public_reports SET json=CAST(json_remove(json,'$.settlement') AS BLOB)"
                " WHERE revision=?",
                (selected,),
            )
        else:
            assert damage == "no-ledger"
            db.execute("DROP TABLE decisions")
            db.execute("DROP TABLE runs")
    before = path.read_bytes()

    service = _snapshot_service(run_dir.parent)
    try:
        _register_snapshot_run(service, run, run_dir)
        with UiJobServer(service, port=0, token_principals={"a": "alice"}) as server:
            base = f"{server.url}/runs/{run}"
            for fmt, original in zip(("json", "markdown"), originals[other], strict=True):
                actual, error = _http_json(
                    f"{base}/report/revisions/{selected}/published/{fmt}", token="a"
                )
                assert actual == status
                assert error["error"]["code"] == code
                if damage != "no-ledger":
                    assert _http_bytes(
                        f"{base}/report/revisions/{other}/published/{fmt}", token="a"
                    ) == (200, original)
            actual, detail = _http_json(base, token="a")
            assert actual == 200
            if selected == 1:
                assert detail == {
                    **_expected_read_error(run, started_at="", ended_at=""),
                    "attachments": [],
                }
            else:
                assert detail["objective_outcome"] == "achieved"
        assert path.read_bytes() == before
    finally:
        service.close()


def test_revision_decision_legacy_embedded_policy_and_result_contract(tmp_path):
    from base_harness.run_db import verified_revision_decision

    run = "legacy-ledger"
    archive = _snapshot_archive(tmp_path, run)
    json0, md0 = _publish_v2_revision(archive.path, run_id=run, revision=0, outcome="incomplete")
    json1, md1 = _publish_v2_revision(archive.path, run_id=run, revision=1, outcome="achieved")
    with closing(sqlite3.connect(archive.path)) as db, db:
        db.execute("ALTER TABLE runs DROP COLUMN version")

    service = _snapshot_service(tmp_path)
    try:
        _register_snapshot_run(service, run, archive.path.parent)
        for revision, original in enumerate(((json0, md0), (json1, md1))):
            for fmt, content in zip(("json", "markdown"), original, strict=True):
                assert service.get_published_report("alice", run, revision, fmt)[0] == content
        head_doc = json.loads(json1)
        head_decision = head_doc.pop("settlement")
        former_doc = json.loads(json0)
        del former_doc["settlement"]
        with closing(sqlite3.connect(archive.path)) as db, db:
            db.execute(
                "UPDATE public_reports SET json=? WHERE revision=1",
                (json.dumps(head_doc).encode(),),
            )
        with archive.revision_snapshot(run) as (db, ruleset, head):
            assert (ruleset, head) == (None, 1)
            selected = verified_revision_decision(db, run, head, head, ruleset, head_doc)
            assert selected == head_decision
            with pytest.raises(RevisionReadError, match="revision unreadable"):
                verified_revision_decision(db, run, 0, head, ruleset, former_doc)
        assert archive.result(run).settlement["id"] == head_decision["id"]
        assert archive.result(run).objective_outcome.value == "achieved"
    finally:
        service.close()


def test_genuinely_unledgered_publication_keeps_existing_ui_and_plain_report_contract(tmp_path):
    from base_harness.run_db import verified_revision_decision

    run = "plain"
    path = tmp_path / run / RUN_DB_NAME
    path.parent.mkdir()
    archive = RunDB(path)
    archive.initialize(run)
    archive.publish_summary(
        EngineRunResult(
            run,
            ObjectiveSpec("Inspect"),
            RunLifecycleStatus.COMPLETED,
            EngineStopReason.PLANNER_COMPLETED,
            ExplorationState(run_id=run),
        )
    )
    original = archive.report(run, "json", 0)
    report = json.loads(original)
    with archive.revision_snapshot(run) as (db, ruleset, head):
        assert (ruleset, head) == (None, 0)
        assert verified_revision_decision(db, run, 0, head, ruleset, report) is None

    service = _snapshot_service(tmp_path)
    try:
        _register_snapshot_run(service, run, path.parent)
        with UiJobServer(service, port=0, token_principals={"a": "alice"}) as server:
            base = f"{server.url}/runs/{run}"
            for suffix in ("", "/report/revisions/0/published/json"):
                status, body = _http_json(base + suffix, token="a")
                assert (status, body["error"]["code"]) == (500, "internal_error")
            assert service.list_runs("alice") == {"runs": [_expected_read_error(run)], "total": 1}
        assert archive.report(run, "json", 0) == original
    finally:
        service.close()


def test_long_job_id_prestart_exceptions_and_archive_edge_cases(tmp_path: Path) -> None:
    exp_dir = tmp_path / "experiments"
    out_dir = tmp_path / "runs"
    long_id = "a" * 56
    _write_cli_job(exp_dir, name=long_id)
    _write_cli_job(exp_dir, name="edge-job")

    service = UiJobService(
        experiments_dir=exp_dir,
        out_dir=out_dir,
        model_factory=lambda _cfg: _ScriptedModel(),
    )
    try:
        with UiJobServer(service, port=0) as srv:
            # Astra #4: 56-char job_id produces <= 64-char run_id that can be re-queried
            st_long, body_long = _http_json(
                f"{srv.url}/jobs/{long_id}/start",
                method="POST",
                body={"start_request_id": "req-long-00000001"},
            )
            assert st_long == 201
            long_run_id = body_long["run_id"]
            assert len(long_run_id) <= 64
            service.wait_run(long_run_id, timeout_s=5.0)
            st_get, snap_get = _http_json(f"{srv.url}/runs/{long_run_id}")
            assert st_get == 200
            assert snap_get["run_id"] == long_run_id

            # Astra #3 / Claude R3: second service instance does NOT clobber active pending row
            service._store.reserve_start("local", "req-active-pend1", "edge-job", "edge-pend-1")
            second = UiJobService(experiments_dir=exp_dir, out_dir=out_dir, state_dir=out_dir)
            try:
                st_p, body_p = _http_json(f"{srv.url}/starts/req-active-pend1")
                assert st_p == 200
                assert body_p["status"] == "pending"
            finally:
                second.close()

            # Astra #7: missing run.sqlite3 on a reopened owned run -> 422 archive_missing
            st_e, body_e = _http_json(
                f"{srv.url}/jobs/edge-job/start",
                method="POST",
                body={"start_request_id": "req-edge-00000001"},
            )
            assert st_e == 201
            edge_run = body_e["run_id"]
            service.wait_run(edge_run, timeout_s=5.0)
    finally:
        service.close()

    # Astra #5: closed DB with ended_at and NO engine_run_finished -> read_error
    edge_db = out_dir / edge_run / RUN_DB_NAME
    with sqlite3.connect(str(edge_db)) as conn:
        conn.execute("DELETE FROM runs")
        conn.execute("DELETE FROM public_events WHERE event='engine_run_finished'")
        conn.execute("UPDATE archive SET ended_at='2026-11-28T00:00:00Z' WHERE singleton=1")
        conn.commit()

    reopened = UiJobService(experiments_dir=exp_dir, out_dir=out_dir, state_dir=out_dir)
    try:
        with UiJobServer(reopened, port=0) as srv:
            st_r, body_r = _http_json(f"{srv.url}/runs/{edge_run}")
            assert st_r == 200
            assert body_r["status"] == "read_error"

            edge_db.unlink()
            st_rev, body_rev = _http_json(f"{srv.url}/runs/{edge_run}/report/revisions")
            assert st_rev == 422
            assert body_rev["error"]["code"] == "archive_missing"
    finally:
        reopened.close()

    # Claude R2: unexpected pre-start exception marks failed_before_start (never stuck pending)
    def boom(_cfg) -> _ScriptedModel:  # noqa: ANN001
        raise RuntimeError("boom")

    failing_svc = UiJobService(experiments_dir=exp_dir, out_dir=out_dir, model_factory=boom)
    try:
        with UiJobServer(failing_svc, port=0) as srv:
            st_f, body_f = _http_json(
                f"{srv.url}/jobs/edge-job/start",
                method="POST",
                body={"start_request_id": "req-boom-00000001"},
            )
            assert st_f == 500
            assert body_f["error"]["code"] == "start_preparation_failed"
            st_l, body_l = _http_json(f"{srv.url}/starts/req-boom-00000001")
            assert st_l == 200
            assert body_l["status"] == "failed_before_start"
    finally:
        failing_svc.close()


def test_provider_edit_preserves_validated_environment_name(tmp_path: Path, monkeypatch) -> None:
    providers = tmp_path / "providers"
    secret = "synthetic-provider-secret-value"
    env_name = "EXAMPLE_MODEL_KEY"
    replacement = "EXAMPLE_OTHER_MODEL_KEY"
    monkeypatch.setenv(env_name, secret)
    monkeypatch.delenv(replacement, raising=False)
    service = UiJobService(
        experiments_dir=tmp_path / "experiments",
        providers_dir=providers,
        out_dir=tmp_path / "runs",
    )
    try:
        with UiJobServer(service, port=0) as server:
            collection = f"{server.url}/providers"
            detail = f"{collection}/sample"
            original = {
                "base_url": "http://127.0.0.1:18080/v1",
                "model": "sample",
                "api_key_env": env_name,
            }
            status, created = _http_json(
                collection, method="POST", body={"provider_id": "sample", **original}
            )
            assert status == 201
            assert created["api_key_env"] == env_name
            assert created["env_configured"] is True
            status, listed = _http_json(collection)
            assert status == 200
            assert listed["providers"] == [created]
            assert _http_json(detail) == (200, created)

            summary = listed["providers"][0]
            edit = {
                "base_url": summary["base_url"],
                "model": "sample-edited",
                "api_key_env": summary["api_key_env"],
            }
            status, updated = _http_json(detail, method="PUT", body=edit)
            assert status == 200
            assert updated["model"] == "sample-edited"
            assert updated["api_key_env"] == env_name
            assert updated["timeout_s"] is None
            path = providers / "sample.json"
            assert json.loads(path.read_bytes()) == {"schema_version": "provider-1", **edit}
            assert _http_json(detail) == (200, updated)

            edit["api_key_env"] = replacement
            status, replaced = _http_json(detail, method="PUT", body=edit)
            assert status == 200
            assert replaced["api_key_env"] == replacement
            assert replaced["env_configured"] is False
            monkeypatch.setenv(replacement, "")
            assert _http_json(detail) == (200, replaced)
            assert _http_json(detail, method="PUT", body=edit) == (200, replaced)

            for response in (created, listed, updated, replaced):
                encoded = json.dumps(response)
                assert secret not in encoded
                assert str(tmp_path) not in encoded
                assert '"provider_file"' not in encoded
                assert '"api_key"' not in encoded
            assert sanitize_output({"api_key_env": env_name}) == {"api_key_env": "[masked]"}

            saved = path.read_bytes()
            for invalid in (
                {"api_key_env": "not an identifier"},
                {"api_key_env": "[masked]"},
                {"api_key": secret},
            ):
                body = {**edit, **invalid}
                assert _http_json(detail, method="PUT", body=body)[0] == 400
                assert path.read_bytes() == saved
                assert _http_json(
                    collection, method="POST", body={"provider_id": "invalid", **body}
                )[0] == 400
                assert not (providers / "invalid.json").exists()

            invalid_file = providers / "invalid.json"
            invalid_file.write_text(
                json.dumps({"schema_version": "provider-1", **edit, "api_key_env": ""}),
                encoding="utf-8",
            )
            assert _http_json(collection) == (200, {"providers": [replaced], "total": 1})
            status, error = _http_json(f"{collection}/invalid")
            assert status == 422
            assert error["error"]["code"] == "invalid_provider_config"

            load_config = ui_jobs.load_model_config

            def load_replaced_config(path, env):
                return replace(load_config(path, env), api_key_env=env_name)

            monkeypatch.setattr(ui_jobs, "load_model_config", load_replaced_config)
            assert _http_json(collection) == (200, {"providers": [], "total": 0})
            status, error = _http_json(detail)
            assert status == 422
            assert error["error"]["code"] == "invalid_provider_config"
            assert path.read_bytes() == saved
    finally:
        service.close()


def test_start_with_ephemeral_api_key_is_validated_and_not_persisted(
    tmp_path: Path, monkeypatch
) -> None:
    exp_dir = tmp_path / "experiments"
    out_dir = tmp_path / "runs"
    provider_file = tmp_path / "provider.json"
    provider_file.write_text(
        json.dumps({
            "schema_version": "provider-1",
            "base_url": "http://127.0.0.1:18080/v1",
            "model": "ephemeral-test-model",
            "api_key_env": "TEST_EPHEMERAL_UI_KEY",
        }),
        encoding="utf-8",
    )
    monkeypatch.delenv("TEST_EPHEMERAL_UI_KEY", raising=False)
    job_file = _write_cli_job(exp_dir, name="ephemeral-key-job")
    job = json.loads(job_file.read_text(encoding="utf-8"))
    job["provider_file"] = str(provider_file)
    job_file.write_text(json.dumps(job), encoding="utf-8")

    captured_keys: list[str] = []
    real_harness = ui_jobs.Harness

    def scripted_harness(config, *, model=None, **kwargs):  # noqa: ANN001
        captured_keys.append(config.model.api_key)
        return real_harness(config, model=_ScriptedModel(), **kwargs)

    monkeypatch.setattr(ui_jobs, "Harness", scripted_harness)
    svc = UiJobService(experiments_dir=exp_dir, out_dir=out_dir)
    secret = "transient-only-secret-value"
    try:
        with UiJobServer(svc, port=0) as srv:
            start_url = f"{srv.url}/jobs/ephemeral-key-job/start"
            invalid_values = (None, 5, "", "  ", "line\nbreak", "x" * 4097)
            for index, value in enumerate(invalid_values):
                request_id = f"invalid-key-{index:08d}"
                status, result = _http_json(
                    start_url,
                    method="POST",
                    body={"start_request_id": request_id, "api_key": value},
                )
                assert status == 400
                assert result["error"]["code"] in {"invalid_api_key", "invalid_request"}
                assert svc._store.get_start("local", request_id) is None
            assert captured_keys == []

            request_id = "valid-key-00000001"
            status, started = _http_json(
                start_url,
                method="POST",
                body={"start_request_id": request_id, "api_key": secret},
            )
            assert status == 201
            assert started["idempotent_replay"] is False
            assert captured_keys == [secret]
            assert secret not in json.dumps(started)
            assert "TEST_EPHEMERAL_UI_KEY" not in os.environ

            status, replay = _http_json(
                start_url,
                method="POST",
                body={"start_request_id": request_id, "api_key": "different-valid-key"},
            )
            assert status == 200
            assert replay["idempotent_replay"] is True
            assert replay["run_id"] == started["run_id"]
            assert captured_keys == [secret]
            assert secret not in json.dumps(replay)
            assert secret not in json.dumps(_http_json(f"{srv.url}/starts/{request_id}"))
            assert secret not in json.dumps(_http_json(f"{srv.url}/jobs"))

    finally:
        svc.close()
    for path in (job_file, provider_file, *out_dir.rglob("*")):
        if path.is_file():
            data = path.read_bytes()
            assert secret.encode() not in data, str(path)
            assert b"different-valid-key" not in data, str(path)


def test_provider_context_budget_round_trips_and_survives_legacy_put(tmp_path: Path) -> None:
    providers = tmp_path / "providers"
    path = providers / "sample.json"
    service = UiJobService(
        experiments_dir=tmp_path / "experiments",
        providers_dir=providers,
        out_dir=tmp_path / "runs",
    )
    legacy = {
        "base_url": "https://provider.example.invalid/v1",
        "model": "sample",
        "api_key_env": "EXAMPLE_MODEL_KEY",
    }
    window = "context_window_tokens"
    reserve = "context_output_reserve_tokens"
    budget = {window: 8192, reserve: 1024}
    try:
        with UiJobServer(service, port=0) as server:
            collection = f"{server.url}/providers"
            detail = f"{collection}/sample"
            status, created = _http_json(
                collection, method="POST", body={"provider_id": "sample", **legacy, **budget}
            )
            assert status == 201
            assert {key: created[key] for key in budget} == budget
            assert _http_json(detail) == (200, created)
            assert _http_json(collection) == (200, {"providers": [created], "total": 1})

            edit = {**legacy, "model": "edited"}
            status, updated = _http_json(detail, method="PUT", body=edit)
            assert status == 200
            assert updated["model"] == "edited"
            assert {key: updated[key] for key in budget} == budget
            assert _http_json(detail) == (200, updated)
            saved = path.read_bytes()
            assert json.loads(saved) == {"schema_version": "provider-1", **edit, **budget}

            for invalid in (
                {window: True},
                {window: 0},
                {window: -1},
                {reserve: False},
                {reserve: "1024"},
                {reserve: 1.5},
                {reserve: 8192},
                {"max_output_tokens": 8192},
                {window: None},
            ):
                status, error = _http_json(detail, method="PUT", body={**edit, **invalid})
                assert status == 400, invalid
                assert error["error"]["code"] == "invalid_provider_config"
                assert path.read_bytes() == saved

            status, cleared_reserve = _http_json(detail, method="PUT", body={**edit, reserve: None})
            assert status == 200
            assert cleared_reserve[reserve] is None
            assert cleared_reserve[window] == budget[window]
            assert json.loads(path.read_bytes()) == {
                "schema_version": "provider-1",
                **edit,
                window: budget[window],
            }

            status, cleared = _http_json(detail, method="PUT", body={**edit, window: ""})
            assert status == 200
            assert cleared[window] is None
            assert cleared[reserve] is None
            assert json.loads(path.read_bytes()) == {"schema_version": "provider-1", **edit}
            assert _http_json(detail) == (200, cleared)
    finally:
        service.close()


def test_provider_and_full_experiment_crud_roundtrip(tmp_path: Path, monkeypatch) -> None:
    exp_dir = tmp_path / "experiments"
    prov_dir = tmp_path / "providers"
    out_dir = tmp_path / "runs"
    monkeypatch.setenv("UI_PROV_KEY", "sk-secret-provider-key-xyz")
    monkeypatch.setenv("LAB_AUTH_HEADER", "Bearer test-token-123")

    svc = UiJobService(
        experiments_dir=exp_dir,
        providers_dir=prov_dir,
        out_dir=out_dir,
        model_factory=lambda _cfg: _ScriptedModel(),
    )
    try:
        with UiJobServer(svc, port=0) as srv:
            # Reject plaintext api_key in provider-1
            st_bad_p, _ = _http_json(
                f"{srv.url}/providers",
                method="POST",
                body={
                    "provider_id": "bad-prov",
                    "base_url": "https://api.example.com/v1",
                    "model": "gpt-4.1",
                    "api_key_env": "UI_PROV_KEY",
                    "api_key": "sk-never",
                },
            )
            assert st_bad_p == 400
            assert not (prov_dir / "bad-prov.json").exists()

            # Create + update + list provider-1
            st_p1, p1 = _http_json(
                f"{srv.url}/providers",
                method="POST",
                body={
                    "provider_id": "custom-prov",
                    "base_url": "https://api.example.com/v1",
                    "model": "gpt-4.1",
                    "api_key_env": "UI_PROV_KEY",
                    "timeout_s": 120,
                    "temperature": 0.2,
                    "max_output_tokens": 4096,
                    "reasoning": {"effort": "low"},
                    "max_retries": 3,
                },
            )
            assert st_p1 == 201
            assert p1["env_configured"] is True
            assert "sk-secret-provider-key-xyz" not in json.dumps(p1)

            st_pu, pu = _http_json(
                f"{srv.url}/providers/custom-prov",
                method="PUT",
                body={
                    "base_url": "https://api.example.com/v1",
                    "model": "gpt-4.1-mini",
                    "api_key_env": "UI_PROV_KEY",
                },
            )
            assert st_pu == 200
            assert pu["model"] == "gpt-4.1-mini"

            # Create full-schema experiment-1 via UI API
            st_j1, j1 = _http_json(
                f"{srv.url}/jobs",
                method="POST",
                body={
                    "job_id": "ui-full-job",
                    "name": "ui-full-job",
                    "objective": "Inspect {base_url}.",
                    "provider_id": "custom-prov",
                    "output_subdir": "ui-full-out",
                    "target": {
                        "base_url": "http://127.0.0.1:18080/",
                        "allowed_hosts": ["127.0.0.1:18080"],
                    },
                    "budgets": {
                        "max_rounds": 3,
                        "max_intents_per_round": 2,
                        "max_total_intents": 4,
                        "max_total_steps": 12,
                        "max_total_tool_calls": 16,
                        "min_intent_steps": 0,
                        "min_intent_tool_calls": 0,
                        "max_concurrency": 1,
                        "max_no_progress_rounds": 2,
                        "max_planner_steps_per_round": 2,
                        "max_planner_tool_calls_per_round": 0,
                        "max_permission_revisions": 1,
                        "stop_on_worker_failure": True,
                    },
                    "loop": {
                        "max_steps": 5,
                        "max_tool_calls": 8,
                        "repeat_call_limit": 2,
                        "max_truncated_retries": 1,
                        "stop_after_findings": 0,
                    },
                    "timeouts": {
                        "run_s": 120,
                        "planner_round_s": 60,
                        "request_s": 30,
                        "finalize_reserve_s": 20,
                        "tool_s": 10,
                        "run_wait_s": 150,
                    },
                    "auth_header": {"name": "Authorization", "value_env": "LAB_AUTH_HEADER"},
                    "file_download": {
                        "target_path": "/etc/passwd",
                        "max_depth": 4,
                        "expected_markers": ["root:"],
                    },
                },
            )
            assert st_j1 == 201
            # required_work is no longer accepted from the UI: rejected, nothing written.
            st_rw, rw = _http_json(
                f"{srv.url}/jobs",
                method="POST",
                body={
                    "job_id": "ui-rw-job",
                    "objective": "Inspect {base_url}.",
                    "target": {
                        "base_url": "http://127.0.0.1:18080/",
                        "allowed_hosts": ["127.0.0.1:18080"],
                    },
                    "required_work": {"intent-1": ["http_request"]},
                },
            )
            assert (st_rw, rw["error"]["code"]) == (400, "invalid_job_config")
            assert "no longer supported" in rw["error"]["message"]
            assert "criteria" in rw["error"]["message"]
            assert not (exp_dir / "ui-rw-job.json").exists()
            assert j1["provider_id"] == "custom-prov"
            assert j1["output_subdir"] == "ui-full-out"
            assert j1["budgets"]["stop_on_worker_failure"] is True

            # CLI load_experiment must parse the UI-written file cleanly
            loaded = load_experiment(exp_dir / "ui-full-job.json")
            assert loaded.name == "ui-full-job"
            assert loaded.constraints.max_permission_revisions == 1

            # Start a run from the UI-created experiment
            st_run, body_run = _http_json(
                f"{srv.url}/jobs/ui-full-job/start",
                method="POST",
                body={"start_request_id": "req-uifull-0001"},
            )
            assert st_run == 201
            svc.wait_run(body_run["run_id"], timeout_s=5.0)
    finally:
        svc.close()


def test_job_sqlmap_request_cap_is_per_job_on_create_read_and_update(tmp_path: Path) -> None:
    # BUG-10: each UI job keeps its own sqlmap max_requests with no global ceiling (was 200);
    # a non-positive or non-integer value is refused and leaves the stored job untouched.
    exp_dir = tmp_path / "experiments"
    sqlmap = tmp_path / ".local-tools" / "sqlmap" / "sqlmap.py"
    sqlmap.parent.mkdir(parents=True)
    sqlmap.write_text("# stub\n", encoding="utf-8")
    scan = {"approval_url": "http://127.0.0.1:18080/*", "methods": ["GET", "POST"]}
    target = {"base_url": "http://127.0.0.1:18080/", "allowed_hosts": ["127.0.0.1:18080"]}
    base = {"objective": "Inspect {base_url}.", "target": target}
    svc = UiJobService(
        experiments_dir=exp_dir, providers_dir=tmp_path / "providers",
        out_dir=tmp_path / "runs", model_factory=lambda _cfg: _ScriptedModel(),
    )

    def stored(job_id: str) -> dict[str, Any]:
        return json.loads((exp_dir / f"{job_id}.json").read_text(encoding="utf-8"))

    def cap(job_id: str) -> int:
        return stored(job_id)["private_tools"]["sqlmap_sqli_scan"].get("max_requests", 40)

    try:
        with UiJobServer(svc, port=0) as srv:
            for job_id, declared in (("small", 40), ("full", 600), ("default", None)):
                body = {
                    "job_id": job_id, "objective": "Inspect {base_url}.", "target": target,
                    "private_tools": {"sqlmap_sqli_scan": {**scan, "max_requests": declared}},
                }
                status, created = _http_json(f"{srv.url}/jobs", method="POST", body=body)
                assert status == 201, created
                expected = 40 if declared is None else declared
                assert created["private_tools"]["sqlmap_sqli_scan"]["max_requests"] == expected
                status, read = _http_json(f"{srv.url}/jobs/{job_id}")
                assert status == 200
                assert read["private_tools"]["sqlmap_sqli_scan"]["max_requests"] == expected
                assert load_experiment(exp_dir / f"{job_id}.json").private_sqlmap.max_requests \
                    == expected
            assert "max_requests" not in stored("default")["private_tools"]["sqlmap_sqli_scan"]

            for value in (2000, 5000):
                status, updated = _http_json(
                    f"{srv.url}/jobs/full", method="PUT",
                    body={**base,
                          "private_tools": {"sqlmap_sqli_scan": {**scan, "max_requests": value}}},
                )
                assert status == 200, updated
                assert updated["private_tools"]["sqlmap_sqli_scan"]["max_requests"] == value
                assert cap("full") == value
            # Another job's cap is not touched by this job's update.
            assert (cap("small"), cap("default")) == (40, 40)

            before = (exp_dir / "full.json").read_bytes()
            for invalid in (0, -5, True, 600.5, "600"):
                status, refused = _http_json(
                    f"{srv.url}/jobs/full", method="PUT",
                    body={**base,
                          "private_tools": {"sqlmap_sqli_scan": {**scan, "max_requests": invalid}}},
                )
                assert (status, refused["error"]["code"]) == (400, "invalid_job_config"), invalid
                assert "sqlmap_sqli_scan.max_requests" in refused["error"]["message"]
                assert (exp_dir / "full.json").read_bytes() == before

            # An edit that omits private_tools keeps the stored per-job cap.
            status, kept = _http_json(
                f"{srv.url}/jobs/full", method="PUT",
                body={**base, "objective": "Audit {base_url}."},
            )
            assert status == 200, kept
            assert kept["private_tools"]["sqlmap_sqli_scan"]["max_requests"] == 5000
            assert cap("full") == 5000
    finally:
        svc.close()


def test_job_auto_criteria_crud_and_start_roundtrip(tmp_path: Path) -> None:
    exp_dir = tmp_path / "experiments"
    prov_dir = tmp_path / "providers"
    out_dir = tmp_path / "runs"

    svc = UiJobService(
        experiments_dir=exp_dir,
        providers_dir=prov_dir,
        out_dir=out_dir,
        model_factory=lambda _cfg: _ScriptedModel(),
    )
    try:
        with UiJobServer(svc, port=0) as srv:
            base_target = {
                "base_url": "http://127.0.0.1:18080/",
                "allowed_hosts": ["127.0.0.1:18080"],
            }
            # Reject auto_criteria=True paired with explicit criteria
            st_conflict, conflict_body = _http_json(
                f"{srv.url}/jobs",
                method="POST",
                body={
                    "job_id": "conflict-job",
                    "name": "conflict-job",
                    "objective": "Audit {base_url}/",
                    "target": base_target,
                    "auto_criteria": True,
                    "criteria": {"rules": []},
                },
            )
            assert st_conflict == 400
            assert conflict_body["error"]["code"] == "invalid_job_config"

            # Create job with auto_criteria=True and arbitrary objective
            st_create, created = _http_json(
                f"{srv.url}/jobs",
                method="POST",
                body={
                    "job_id": "auto-crit-job",
                    "name": "auto-crit-job",
                    "objective": "Audit {base_url}/",
                    "target": base_target,
                    "auto_criteria": True,
                },
            )
            assert st_create == 201
            assert created["auto_criteria"] is True

            # Start run -> applies evidence-inventory-v1 and records criteria_approval
            st_start, started = _http_json(
                f"{srv.url}/jobs/auto-crit-job/start",
                method="POST",
                body={"start_request_id": "req-autocrit-0001"},
            )
            assert st_start == 201
            run_id = started["run_id"]
            svc.wait_run(run_id, timeout_s=5.0)

            effective = json.loads((out_dir / run_id / "experiment.effective.json").read_text())
            assert effective["auto_criteria"] is True
            assert effective["criteria_approval"] == "auto_proposed:evidence-inventory-v1"
            assert effective["criteria"]["rules"][0]["artifact"] == "evidence_inventory"
            decision = RunDB(out_dir / run_id / RUN_DB_NAME).outcome(run_id)
            assert decision["reason"] == "required_evidence_unverified"

            # Update job to auto_criteria=False
            st_upd, updated = _http_json(
                f"{srv.url}/jobs/auto-crit-job",
                method="PUT",
                body={
                    "name": "auto-crit-job",
                    "objective": "Audit {base_url}/",
                    "target": base_target,
                    "auto_criteria": False,
                },
            )
            assert st_upd == 200
            assert updated["auto_criteria"] is False
    finally:
        svc.close()


def test_run_state_live_and_persisted_and_authz(tmp_path: Path) -> None:
    exp_dir = tmp_path / "experiments"
    prov_dir = tmp_path / "providers"
    out_dir = tmp_path / "runs"
    _write_cli_job(exp_dir, name="live-state-job")

    worker_entered = threading.Event()
    release_worker = threading.Event()

    class _BlockingResponses:
        def __iter__(self):
            yield ModelResponse(
                Message(
                    "assistant",
                    json.dumps(
                        {
                            "action": "continue",
                            "summary": "schedule live intent",
                            "intents": [
                                {
                                    "id": "intent-live-1",
                                    "intent": "Inspect headers",
                                    "task": "Inspect headers on target",
                                    "instructions": "Inspect security headers.",
                                    "profile_id": "general",
                                    "max_steps": 1,
                                    "max_tool_calls": 0,
                                    "target": "http://127.0.0.1:18080/",
                                }
                            ],
                        }
                    ),
                ),
                FinishReason.STOP,
            )
            worker_entered.set()
            release_worker.wait(timeout=5.0)
            yield ModelResponse(Message("assistant", "worker finished"), FinishReason.STOP)
            yield ModelResponse(
                Message(
                    "assistant",
                    json.dumps({"action": "complete", "proposed_outcome": "achieved",
                        "summary": "done", "intents": []}),
                ),
                FinishReason.STOP,
            )

    principals = {"tok-alice": "alice", "tok-bob": "bob"}
    svc = UiJobService(
        experiments_dir=exp_dir,
        providers_dir=prov_dir,
        out_dir=out_dir,
        model_factory=lambda _cfg: ScriptedClient(_BlockingResponses()),  # type: ignore[arg-type]
    )
    try:
        with UiJobServer(svc, port=0, token_principals=principals) as srv:
            st_start, started = _http_json(
                f"{srv.url}/jobs/live-state-job/start",
                method="POST",
                body={"start_request_id": "req-livestate-0001"},
                token="tok-alice",
            )
            assert st_start == 201
            run_id = started["run_id"]
            assert worker_entered.wait(timeout=5.0), "worker did not start in time"

            # Live state while run is still active
            st_live, live_state = _http_json(f"{srv.url}/runs/{run_id}/state", token="tok-alice")
            assert st_live == 200
            assert live_state["run_id"] == run_id
            assert {"node_id": f"objective:{run_id}", "kind": "objective"} in live_state["nodes"]
            assert {"node_id": "intent:intent-live-1", "kind": "intent"} in live_state["nodes"]
            assert {
                "source_id": f"objective:{run_id}",
                "target_id": "intent:intent-live-1",
                "relation": "scheduled",
            } in live_state["edges"]
            assert all(n["kind"] in {"objective", "intent"} for n in live_state["nodes"])
            assert "127.0.0.1:18080" not in json.dumps(live_state)

            # Authorization and query validation
            st_unauth, _ = _http_json(f"{srv.url}/runs/{run_id}/state")
            assert st_unauth == 401
            st_forbidden, _ = _http_json(f"{srv.url}/runs/{run_id}/state", token="tok-bob")
            assert st_forbidden == 403
            st_missing, _ = _http_json(f"{srv.url}/runs/no-such-run/state", token="tok-alice")
            assert st_missing == 404
            st_bad_q, bad_q_body = _http_json(
                f"{srv.url}/runs/{run_id}/state?foo=bar", token="tok-alice"
            )
            assert st_bad_q == 400
            assert bad_q_body["error"]["code"] == "invalid_query_param"

            release_worker.set()
            snap = svc.wait_run(run_id, timeout_s=5.0)
            assert snap is not None and snap.status == RunLifecycleStatus.COMPLETED

            st_done, done_state = _http_json(f"{srv.url}/runs/{run_id}/state", token="tok-alice")
            assert st_done == 200
            assert len(done_state["summaries"]) == 1
            assert set(done_state["summaries"][0]) == {
                "intent_id",
                "worker_run_id",
                "round_index",
                "stop_reason",
            }
            assert done_state["summaries"][0]["intent_id"] == "intent-live-1"
            assert done_state["summaries"][0]["worker_run_id"]
            assert "worker finished" not in json.dumps(done_state)
    finally:
        release_worker.set()
        svc.close()

    # After service restart (no in-memory RunManager), state is served from run.sqlite3
    restarted = UiJobService(
        experiments_dir=exp_dir,
        providers_dir=prov_dir,
        out_dir=out_dir,
        model_factory=lambda _cfg: _ScriptedModel(),
    )
    try:
        with UiJobServer(restarted, port=0, token_principals=principals) as srv2:
            st_persisted, persisted = _http_json(
                f"{srv2.url}/runs/{run_id}/state", token="tok-alice"
            )
            assert st_persisted == 200
            assert persisted["run_id"] == run_id
            assert any(n["node_id"] == "intent:intent-live-1" for n in persisted["nodes"])
            assert len(persisted["summaries"]) == 1

            # Unpublished/missing DB after restart returns 409 run_not_finished
            (out_dir / run_id / RUN_DB_NAME).unlink()
            st_unpub, unpub_body = _http_json(
                f"{srv2.url}/runs/{run_id}/state", token="tok-alice"
            )
            assert st_unpub == 409
            assert unpub_body["error"]["code"] == "run_not_finished"
    finally:
        restarted.close()


class _HarnessCloseRecorder:
    def __init__(self, monkeypatch) -> None:
        self.events: list[str] = []
        original = ui_jobs.Harness.close
        recorder = self

        def close(harness) -> None:  # noqa: ANN001
            recorder.events.append("harness_close")
            original(harness)

        monkeypatch.setattr(ui_jobs.Harness, "close", close)


def _start_service(tmp_path: Path) -> tuple[UiJobService, str]:
    exp_dir = tmp_path / "experiments"
    _write_cli_job(exp_dir, name="close-job")
    service = UiJobService(
        experiments_dir=exp_dir,
        out_dir=tmp_path / "runs",
        model_factory=lambda _cfg: _ScriptedModel(),
    )
    return service, "close-job"


def test_service_close_shuts_managers_down_before_closing_harnesses(tmp_path, monkeypatch):
    rec = _HarnessCloseRecorder(monkeypatch)
    service, job = _start_service(tmp_path)
    original_shutdown = ui_jobs.RunManager.shutdown

    def shutdown(manager, *a, **k):  # noqa: ANN001
        rec.events.append(f"shutdown_wait={k.get('wait', True)}")
        return original_shutdown(manager, *a, **k)

    monkeypatch.setattr(ui_jobs.RunManager, "shutdown", shutdown)
    status, body = service.start_job("alice", job, "req-close-00000001")
    assert status == 201
    assert len(service._harnesses) == 1
    service.close()
    assert rec.events == ["shutdown_wait=True", "harness_close"]
    assert service._harnesses == {}


def test_start_registration_failure_joins_and_releases_harness(tmp_path, monkeypatch):
    rec = _HarnessCloseRecorder(monkeypatch)
    service, job = _start_service(tmp_path)

    def fail(*_a, **_k):
        raise RuntimeError("mark_started failed")

    monkeypatch.setattr(service._store, "mark_started", fail)
    with pytest.raises(ui_jobs.UiJobApiError) as info:
        service.start_job("alice", job, "req-close-00000002")
    assert info.value.code == "start_record_failed"
    assert service._managers == {}
    assert not service._harnesses
    assert rec.events == ["harness_close"]
    service.close()
    assert rec.events == ["harness_close"]


def test_start_run_failure_closes_harness_immediately(tmp_path, monkeypatch):
    rec = _HarnessCloseRecorder(monkeypatch)
    service, job = _start_service(tmp_path)

    def fail(*_a, **_k):
        raise RuntimeError("start_run failed")

    monkeypatch.setattr(ui_jobs.RunManager, "start_run", fail)
    try:
        with pytest.raises(ui_jobs.UiJobApiError) as info:
            service.start_job("alice", job, "req-close-00000003")
        assert info.value.code == "start_failed"
        assert rec.events == ["harness_close"]
        assert service._harnesses == {}
    finally:
        service.close()


_SPLIT_TARGET = {
    "base_url": "http://127.0.0.1:18080/",
    "allowed_hosts": ["127.0.0.1:18080"],
}


def _write_provider(providers: Path, name: str, key_env: str, model: str = "m") -> None:
    providers.mkdir(parents=True, exist_ok=True)
    (providers / f"{name}.json").write_text(
        json.dumps(
            {
                "schema_version": "provider-1",
                "base_url": "https://api.example.com/v1",
                "model": model,
                "api_key_env": key_env,
            }
        ),
        encoding="utf-8",
    )


def _save(service: UiJobService, job_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    return service.create_job({"job_id": job_id, **payload})


def _split_service(tmp_path: Path, *, model_factory=None) -> UiJobService:
    return UiJobService(
        experiments_dir=tmp_path / "experiments",
        providers_dir=tmp_path / "providers",
        out_dir=tmp_path / "runs",
        model_factory=model_factory,
    )


def test_t15_split_job_summary_roundtrip_does_not_create_provider_file(tmp_path: Path) -> None:
    _write_provider(tmp_path / "providers", "planner-p", "UI_T15_KEY")
    _write_provider(tmp_path / "providers", "worker-p", "UI_T15_KEY")
    service = _split_service(tmp_path, model_factory=lambda _cfg: _ScriptedModel())
    try:
        with UiJobServer(service, port=0) as srv:
            status, created = _http_json(
                f"{srv.url}/jobs",
                method="POST",
                body={
                    "job_id": "split-job",
                    "name": "split-job",
                    "objective": "Audit {base_url}/",
                    "target": _SPLIT_TARGET,
                    "planner_provider_id": "planner-p",
                    "worker_provider_id": "worker-p",
                },
            )
            assert status == 201
            assert created["provider_id"] is None
            assert created["planner_provider_id"] == "planner-p"
            assert created["worker_provider_id"] == "worker-p"
            assert created["provider"]["file_name"] == "worker-p.json"
            assert created["worker_provider"] == created["provider"]
            assert created["planner_provider"]["file_name"] == "planner-p.json"
            assert created["planner_provider"]["source"] == "config"
            path = tmp_path / "experiments" / "split-job.json"
            before = json.loads(path.read_text(encoding="utf-8"))
            assert "provider_file" not in before
            assert before["planner_provider_file"].endswith("planner-p.json")
            keys = (
                "name", "objective", "target", "budgets", "loop", "timeouts", "provider_id",
                "planner_provider_id", "worker_provider_id", "output_subdir", "auto_criteria",
            )
            status, _ = _http_json(
                f"{srv.url}/jobs/split-job",
                method="PUT",
                body={key: created[key] for key in keys},
            )
            assert status == 200
            after = json.loads(path.read_text(encoding="utf-8"))
            assert "provider_file" not in after
            assert after["planner_provider_file"] == before["planner_provider_file"]
            assert after["worker_provider_file"] == before["worker_provider_file"]
    finally:
        service.close()


def test_t16_split_job_uses_job_providers_not_server_role_env(tmp_path, monkeypatch) -> None:
    _write_provider(tmp_path / "providers", "planner-p", "UI_T16_KEY")
    _write_provider(tmp_path / "providers", "worker-p", "UI_T16_KEY")
    monkeypatch.setenv("LLM_PLANNER_PROVIDER_FILE", str(tmp_path / "server-env.json"))
    monkeypatch.setenv("LLM_PROVIDER_FILE", str(tmp_path / "server-shared.json"))
    service = _split_service(tmp_path, model_factory=lambda _cfg: _ScriptedModel())
    try:
        _save(service,
            "split-job",
            {
                "name": "split-job",
                "objective": "Audit {base_url}/",
                "target": _SPLIT_TARGET,
                "planner_provider_id": "planner-p",
                "worker_provider_id": "worker-p",
            },
        )
        status, body = service.start_job("alice", "split-job", "req-t16-split-0001")
        assert status == 201
        service.wait_run(body["run_id"], timeout_s=5.0)
        record = json.loads(
            (tmp_path / "runs" / body["run_id"] / "experiment.effective.json").read_text()
        )
        planner = record["provider_selections"]["planner"]
        assert planner["source"] == "config"
        assert planner["file"] == str((tmp_path / "providers" / "planner-p.json").resolve())
        assert record["provider_selection"] == record["provider_selections"]["worker"]
        assert "server-env" not in json.dumps(record)
    finally:
        service.close()

    calls: list[dict] = []

    def fake_from_env(cls, *a, **k):  # noqa: ANN001
        calls.append(k)
        raise ui_jobs.ConfigError("stop")

    monkeypatch.setattr(ui_jobs.HarnessConfig, "from_env", classmethod(fake_from_env))
    real = _split_service(tmp_path)
    try:
        with pytest.raises(ui_jobs.UiJobApiError):
            real.start_job("alice", "split-job", "req-t16-split-0002")
    finally:
        real.close()
    root = (tmp_path / "providers").resolve()
    assert calls == [
        {
            "planner_provider_file": root / "planner-p.json",
            "worker_provider_file": root / "worker-p.json",
        }
    ]


def test_t17_planner_provider_failure_message_names_role_only(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("UI_T17_WORKER_KEY", "worker-secret")
    monkeypatch.delenv("UI_T17_MISSING_PLANNER_KEY", raising=False)
    _write_provider(tmp_path / "providers", "planner-p", "UI_T17_MISSING_PLANNER_KEY")
    _write_provider(tmp_path / "providers", "worker-p", "UI_T17_WORKER_KEY")
    service = _split_service(tmp_path)
    try:
        _save(service,
            "split-job",
            {
                "name": "split-job",
                "objective": "Audit {base_url}/",
                "target": _SPLIT_TARGET,
                "planner_provider_id": "planner-p",
                "worker_provider_id": "worker-p",
            },
        )
        with pytest.raises(ui_jobs.UiJobApiError) as info:
            service.start_job("alice", "split-job", "req-t17-split-0001")
    finally:
        service.close()
    assert info.value.code == "provider_config_error"
    assert info.value.status == 400
    message = info.value.message
    assert "planner" in message
    for hidden in (str(tmp_path), "UI_T17_MISSING_PLANNER_KEY", "LLM_", "planner-p", ".json"):
        assert hidden not in message


@pytest.mark.parametrize("field", ("provider_id", "planner_provider_id", "worker_provider_id"))
def test_t18_provider_id_fields_share_validation(tmp_path: Path, field: str) -> None:
    providers = tmp_path / "providers"
    _write_provider(providers, "good", "UI_T18_KEY")
    outside = tmp_path / "outside.json"
    outside.write_text((providers / "good.json").read_text(encoding="utf-8"), encoding="utf-8")
    (providers / "link.json").symlink_to(outside)
    service = _split_service(tmp_path)
    try:
        for bad in ("../x", "link", "missing"):
            with pytest.raises(ui_jobs.UiJobApiError) as info:
                _save(service,
                    "job-x",
                    {
                        "name": "job-x",
                        "objective": "Audit {base_url}/",
                        "target": _SPLIT_TARGET,
                        field: bad,
                    },
                )
            assert info.value.status == 400
            assert not (tmp_path / "experiments" / "job-x.json").exists()
        _save(service,
            "job-x",
            {
                "name": "job-x",
                "objective": "Audit {base_url}/",
                "target": _SPLIT_TARGET,
                field: "good",
                "worker_provider_id" if field != "worker_provider_id" else "provider_id": "",
            },
        )
        saved = json.loads((tmp_path / "experiments" / "job-x.json").read_text())
        assert list(k for k in saved if k.endswith("provider_file")) == [
            field.replace("_id", "_file")
        ]
    finally:
        service.close()


# --- Phase 2: per-worker-profile provider overrides -------------------------------------


def _profile_root(tmp_path: Path, monkeypatch, ids: tuple[str, ...]) -> Path:
    from base_harness import worker_profiles

    root = tmp_path / "capabilities"
    profiles = root / "profiles" / "workers"
    (root / "skills").mkdir(parents=True)
    profiles.mkdir(parents=True)
    for pid in ("general", *ids):
        (profiles / f"{pid}.json").write_text(
            json.dumps(
                {"schema_version": 1, "id": pid, "allowed_tools": None, "skill_paths": []}
            ),
            encoding="utf-8",
        )
    monkeypatch.setattr(worker_profiles, "ROOT", root)
    return root


def _job_body(**extra: Any) -> dict[str, Any]:
    return {
        "name": "wp-job",
        "objective": "Audit {base_url}/",
        "target": _SPLIT_TARGET,
        **extra,
    }


def _job_doc(tmp_path: Path, job_id: str = "wp-job") -> dict[str, Any]:
    return json.loads((tmp_path / "experiments" / f"{job_id}.json").read_text())


def test_p2_t17_profile_provider_ids_save_and_summary_roundtrip(tmp_path, monkeypatch) -> None:
    _profile_root(tmp_path, monkeypatch, ("bola_idor", "custom"))
    providers = tmp_path / "providers"
    _write_provider(providers, "prov-a", "UI_P2_KEY")
    _write_provider(providers, "prov-b", "UI_P2_KEY")
    outside = tmp_path / "outside.json"
    outside.write_text((providers / "prov-a.json").read_text(), encoding="utf-8")
    (providers / "link.json").symlink_to(outside)
    service = _split_service(tmp_path)
    try:
        # no overrides: key omitted, no snapshot needed
        summary = _save(service, "plain", _job_body())
        assert summary["worker_profile_provider_ids"] == {}
        assert summary["worker_profile_providers"] == {}
        assert "worker_profile_provider_files" not in _job_doc(tmp_path, "plain")
        service.update_job("plain", _job_body())
        assert "worker_profile_provider_files" not in _job_doc(tmp_path, "plain")

        summary = _save(
            service,
            "wp-job",
            _job_body(worker_profile_provider_ids={"custom": "prov-b", "bola_idor": "prov-a"}),
        )
        assert summary["worker_profile_provider_ids"] == {
            "custom": "prov-b",
            "bola_idor": "prov-a",
        }
        assert summary["worker_profile_providers"]["custom"] == {
            "source": "config",
            "file_name": "prov-b.json",
            "exists": True,
        }
        doc = _job_doc(tmp_path)
        assert list(doc["worker_profile_provider_files"]) == ["bola_idor", "custom"]
        assert doc["worker_profile_provider_files"]["custom"].endswith("prov-b.json")
        before = doc["worker_profile_provider_files"]

        # blank values are dropped
        summary = service.update_job(
            "wp-job",
            _job_body(worker_profile_provider_ids={"custom": "prov-b", "bola_idor": "  "}),
        )
        assert summary["worker_profile_provider_ids"] == {"custom": "prov-b"}
        assert list(_job_doc(tmp_path)["worker_profile_provider_files"]) == ["custom"]
        service.update_job("wp-job", _job_body(worker_profile_provider_ids={"custom": None}))
        assert "worker_profile_provider_files" not in _job_doc(tmp_path)
        assert before  # sanity

        bad_cases = (
            {"custom": "../x"},
            {"custom": "link"},
            {"custom": "missing"},
            {"nope": "prov-a"},
            {"reporting_audit": "prov-a"},
            {"bad id!": "prov-a"},
            {f"p{i}": "prov-a" for i in range(33)},
        )
        for bad in bad_cases:
            with pytest.raises(ui_jobs.UiJobApiError) as info:
                service.update_job("wp-job", _job_body(worker_profile_provider_ids=bad))
            assert info.value.status == 400, bad
            assert info.value.code in {"invalid_job_config", "invalid_identifier"}
        with pytest.raises(ui_jobs.UiJobApiError) as info:
            service.update_job("wp-job", _job_body(worker_profile_provider_ids=["custom"]))
        assert info.value.status == 400
        assert "worker_profile_provider_files" not in _job_doc(tmp_path)
    finally:
        service.close()


def test_p2_t18_start_job_profile_provider_errors_and_backfill(tmp_path, monkeypatch) -> None:
    _profile_root(tmp_path, monkeypatch, ("custom",))
    monkeypatch.setenv("UI_P2_MAIN_KEY", "main-secret")
    monkeypatch.delenv("UI_P2_PROFILE_MISSING", raising=False)
    providers = tmp_path / "providers"
    _write_provider(providers, "main-p", "UI_P2_MAIN_KEY")
    _write_provider(providers, "prof-p", "UI_P2_PROFILE_MISSING")
    service = _split_service(tmp_path)
    try:
        _save(
            service,
            "wp-job",
            _job_body(
                provider_id="main-p", worker_profile_provider_ids={"custom": "prof-p"}
            ),
        )
        with pytest.raises(ui_jobs.UiJobApiError) as info:
            service.start_job("alice", "wp-job", "req-p2-t18-0001")
        assert info.value.status == 400
        assert info.value.code == "provider_config_error"
        message = info.value.message
        assert "worker profile 'custom'" in message
        for hidden in (str(tmp_path), "UI_P2_PROFILE_MISSING", "LLM_", "prof-p", ".json"):
            assert hidden not in message
    finally:
        service.close()

    monkeypatch.setenv("UI_P2_PROFILE_MISSING", "profile-secret")
    service = _split_service(tmp_path)
    try:
        status, body = service.start_job("alice", "wp-job", "req-p2-t18-0002")
        assert status == 201
        manager = service._managers.get(body["run_id"])
        if manager is not None:
            manager.cancel_run(body["run_id"], reason="test")
        record = json.loads(
            (tmp_path / "runs" / body["run_id"] / "experiment.effective.json").read_text()
        )
        selection = record["worker_profile_provider_selections"]["custom"]
        assert selection["source"] == "config"
        assert selection["file"].endswith("prof-p.json")
        assert selection.get("model") == "m"
        assert "profile-secret" not in json.dumps(record)
    finally:
        service.close()


def test_profile_runtime_keys_follow_selected_provider_without_persistence(
    tmp_path, monkeypatch
) -> None:
    _profile_root(tmp_path, monkeypatch, ("custom", "second"))
    providers = tmp_path / "providers"
    for provider_id, key_env in (
        ("main-p", "UI_RUNTIME_MAIN"),
        ("prof-a", "UI_RUNTIME_A"),
        ("prof-b", "UI_RUNTIME_B"),
    ):
        _write_provider(providers, provider_id, key_env)
        monkeypatch.delenv(key_env, raising=False)
    captured: list[ui_jobs.HarnessConfig] = []
    real_harness = ui_jobs.Harness

    def capture_harness(config, *, model=None, **kwargs):  # noqa: ANN001
        captured.append(config)
        return real_harness(config, model=_ScriptedModel(), **kwargs)

    monkeypatch.setattr(ui_jobs, "Harness", capture_harness)
    service = _split_service(tmp_path)
    secrets = {"main-p": "runtime-main-secret", "prof-a": "runtime-a-secret",
               "prof-b": "runtime-b-secret"}
    try:
        for provider_id, secret in secrets.items():
            assert service.set_provider_key(provider_id, {"api_key": secret})[
                "runtime_key_configured"
            ] is True
        _save(
            service,
            "wp-job",
            _job_body(
                provider_id="main-p",
                worker_profile_provider_ids={"custom": "prof-a", "second": "prof-b"},
            ),
        )
        status, started = service.start_job("alice", "wp-job", "req-profile-key-0001")
        assert status == 201
        assert len(captured) == 1
        config = captured[0]
        assert config.model.api_key == secrets["main-p"]
        assert config.worker_model_for("custom").api_key == secrets["prof-a"]
        assert config.worker_model_for("second").api_key == secrets["prof-b"]
        for secret in secrets.values():
            assert secret not in json.dumps(started)
            assert secret not in json.dumps(_job_doc(tmp_path))
        manager = service._managers.get(started["run_id"])
        if manager is not None:
            manager.cancel_run(started["run_id"], reason="test")
    finally:
        service.close()
    for path in tmp_path.rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            for secret in secrets.values():
                assert secret.encode() not in data, str(path)


def test_p2_t21_profile_ids_are_not_masked_and_roundtrip(tmp_path, monkeypatch) -> None:
    ids = ("session_fixation", "auth_bypass", "jwt_token")
    _profile_root(tmp_path, monkeypatch, ids)
    _write_provider(tmp_path / "providers", "prov-a", "UI_P2_KEY")
    service = _split_service(tmp_path)
    try:
        with UiJobServer(service, port=0) as srv:
            status, created = _http_json(
                f"{srv.url}/jobs",
                method="POST",
                body={
                    "job_id": "wp-job",
                    **_job_body(worker_profile_provider_ids={pid: "prov-a" for pid in ids}),
                },
            )
            assert status == 201
            assert created["worker_profile_provider_ids"] == {pid: "prov-a" for pid in ids}
            assert "[masked]" not in json.dumps(created["worker_profile_provider_ids"])
            for pid in ids:
                assert isinstance(created["worker_profile_providers"][pid], dict)
            before = _job_doc(tmp_path)["worker_profile_provider_files"]
            keys = (
                "name", "objective", "target", "budgets", "loop", "timeouts", "provider_id",
                "planner_provider_id", "worker_provider_id", "output_subdir", "auto_criteria",
                "worker_profile_provider_ids",
            )
            status, _ = _http_json(
                f"{srv.url}/jobs/wp-job", method="PUT", body={k: created[k] for k in keys}
            )
            assert status == 200
            assert _job_doc(tmp_path)["worker_profile_provider_files"] == before
    finally:
        service.close()


def test_p2_t29_deleted_profile_keeps_job_listed_and_cleanable(tmp_path, monkeypatch) -> None:
    from base_harness import worker_profiles

    root = _profile_root(tmp_path, monkeypatch, ("custom",))
    _write_provider(tmp_path / "providers", "prov-a", "UI_P2_KEY")
    service = _split_service(tmp_path)
    try:
        _save(service, "wp-job", _job_body(worker_profile_provider_ids={"custom": "prov-a"}))
        (root / "profiles" / "workers" / "custom.json").unlink()

        def boom() -> None:
            raise AssertionError("list_jobs must not load the snapshot")

        monkeypatch.setattr(worker_profiles, "load_snapshot", boom)
        listed = service.list_jobs()
        assert [j["job_id"] for j in listed["jobs"]] == ["wp-job"]
        monkeypatch.undo()
        monkeypatch.setattr(worker_profiles, "ROOT", root)

        with pytest.raises(ui_jobs.UiJobApiError) as info:
            service.start_job("alice", "wp-job", "req-p2-t29-0001")
        assert info.value.status == 400
        assert info.value.code == "invalid_job_config"
        assert "custom" in info.value.message
        runs = tmp_path / "runs"
        assert not runs.exists() or not [d for d in runs.iterdir() if d.is_dir()]

        summary = service.update_job(
            "wp-job", _job_body(worker_profile_provider_ids={"custom": ""})
        )
        assert summary["worker_profile_provider_ids"] == {}
        assert "worker_profile_provider_files" not in _job_doc(tmp_path)
    finally:
        service.close()


def test_p2_t30_snapshot_only_loaded_when_overrides_present(tmp_path, monkeypatch) -> None:
    root = _profile_root(tmp_path, monkeypatch, ("custom",))
    _write_provider(tmp_path / "providers", "prov-a", "UI_P2_KEY")
    (root / "profiles" / "workers" / "general.json").write_text("{not json", encoding="utf-8")
    service = _split_service(tmp_path)
    try:
        summary = _save(service, "wp-job", _job_body())
        assert summary["worker_profile_provider_ids"] == {}
        with pytest.raises(ui_jobs.UiJobApiError) as info:
            service.update_job(
                "wp-job", _job_body(worker_profile_provider_ids={"custom": "prov-a"})
            )
        assert info.value.status == 422
        assert info.value.code == "invalid_worker_profiles"
        assert "worker_profile_provider_files" not in _job_doc(tmp_path)
    finally:
        service.close()


def test_ui_file_download_auto_criteria_records_file_download_label(tmp_path: Path) -> None:
    """NB-7: the UI start path labels an auto file-download criterion like run_plan does."""
    exp_dir = tmp_path / "experiments"
    exp_dir.mkdir()
    (exp_dir / "fd-auto-job.json").write_text(json.dumps({
        "schema_version": "experiment-1", "name": "fd-auto-job", "auto_criteria": True,
        "objective": "Inspect {base_url} with the declared capability.",
        "target": {"base_url": "http://127.0.0.1:18080/", "allowed_hosts": ["127.0.0.1:18080"]},
        "file_download": {
            "target_path": "/etc/passwd", "max_depth": 2, "expected_markers": ["root:"],
        },
    }), encoding="utf-8")
    out_dir = tmp_path / "runs"
    svc = UiJobService(
        experiments_dir=exp_dir,
        providers_dir=tmp_path / "providers",
        out_dir=out_dir,
        model_factory=lambda _cfg: _ScriptedModel(),
    )
    try:
        with UiJobServer(svc, port=0) as srv:
            st_start, started = _http_json(
                f"{srv.url}/jobs/fd-auto-job/start",
                method="POST",
                body={"start_request_id": "req-fdauto-0001"},
            )
            assert st_start == 201
            run_id = started["run_id"]
            svc.wait_run(run_id, timeout_s=5.0)
        effective = json.loads((out_dir / run_id / "experiment.effective.json").read_text())
        assert effective["criteria_approval"] == "auto_proposed:file-download-verification-v1"
        assert [rule["producer"] for rule in effective["criteria"]["rules"]] == [
            "file_download_verifier"
        ]
        report = json.loads(RunDB(out_dir / run_id / RUN_DB_NAME).report(run_id, "json"))
        metadata = report["objective"]["metadata"]
        assert metadata["criteria_approval"] == "auto_proposed:file-download-verification-v1"
        assert metadata["file_download"] == "configured"
    finally:
        svc.close()


def test_ui_excludes_download_guidance_when_download_scan_is_unselected(tmp_path: Path) -> None:
    exp_dir = tmp_path / "experiments"
    exp_dir.mkdir()
    (exp_dir / "xss-only-job.json").write_text(
        json.dumps({
            "schema_version": "experiment-1",
            "name": "xss-only-job",
            "auto_criteria": True,
            "worker_profiles": ["xss_proof"],
            "objective": "Inspect {base_url} for XSS.",
            "target": _SPLIT_TARGET,
            "file_download": {"target_path": "/etc/passwd", "max_depth": 2},
        }),
        encoding="utf-8",
    )
    out_dir = tmp_path / "runs"
    service = UiJobService(
        experiments_dir=exp_dir,
        providers_dir=tmp_path / "providers",
        out_dir=out_dir,
        model_factory=lambda _cfg: _ScriptedModel(),
    )
    try:
        status, started = service.start_job("alice", "xss-only-job", "req-xss-only-0001")
        assert status == 201
        run_id = started["run_id"]
        service.wait_run(run_id, timeout_s=5.0)
        effective = json.loads((out_dir / run_id / "experiment.effective.json").read_text())
        assert effective["criteria_approval"] == "auto_proposed:evidence-inventory-v1"
        report = json.loads(RunDB(out_dir / run_id / RUN_DB_NAME).report(run_id, "json"))
        metadata = report["objective"]["metadata"]
        assert "file_download" not in metadata
        assert metadata["scan_profiles"] == "xss_proof"
    finally:
        service.close()


def test_ui_xss_browser_scope_mode_is_validated_and_kept_only_when_origin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    browser = {
        "enabled": True,
        "repeat_safe_get_confirmed": True,
        "target_urls": ["http://127.0.0.1:18080/"],
        "static_paths": [],
        "repeat_safe_query_paths": [],
        "external_static_origins": [],
    }
    monkeypatch.setenv("HARNESS_UI_XSS_BROWSER_ENABLED", "0")
    service = _split_service(tmp_path, model_factory=lambda _cfg: _ScriptedModel())
    try:
        origin = {**browser, "scope_mode": "origin"}
        summary = _save(service, "xss-origin-job", _job_body(
            scan_profiles=["xss_proof"], xss_browser=origin,
        ))
        assert summary["xss_browser"] == origin
        assert service.get_job("xss-origin-job")["xss_browser"] == origin
        # The default is not echoed back, so jobs saved before this field read the same.
        exact = _save(service, "xss-exact-job", _job_body(
            scan_profiles=["xss_proof"], xss_browser={**browser, "scope_mode": "exact"},
        ))
        assert exact["xss_browser"] == browser
        for value in ("Origin", "host", "", None, True):
            with pytest.raises(ui_jobs.UiJobApiError):
                _save(service, "xss-bad-mode-job", _job_body(
                    scan_profiles=["xss_proof"], xss_browser={**browser, "scope_mode": value},
                ))
        assert service.get_job("xss-origin-job")["xss_browser"] == origin
    finally:
        service.close()


def test_ui_xss_browser_requires_server_flag_and_explicit_job_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    browser = {
        "enabled": True,
        "repeat_safe_get_confirmed": True,
        "target_urls": ["http://127.0.0.1:18080/"],
        "static_paths": ["/etc/app.js"],
        "repeat_safe_query_paths": [
            {"path": "/etc/search", "parameter_names": ["keyword"]},
        ],
        "external_static_origins": [
            "https://fonts.googleapis.com", "https://fonts.gstatic.com",
        ],
    }
    monkeypatch.setenv("HARNESS_UI_XSS_BROWSER_ENABLED", "0")
    service = _split_service(tmp_path, model_factory=lambda _cfg: _ScriptedModel())
    try:
        summary = _save(service, "xss-browser-job", _job_body(
            scan_profiles=["xss_proof"], xss_browser=browser,
            objective="Audit {base_url}/ password=topsecret",
        ))
        assert summary["xss_browser"] == browser
        assert "topsecret" not in summary["objective"]
        assert service.get_job("xss-browser-job")["xss_browser"] == browser
        assert service.update_job("xss-browser-job", _job_body(
            scan_profiles=["xss_proof"], xss_browser=summary["xss_browser"],
        ))["xss_browser"] == browser
        with pytest.raises(ui_jobs.UiJobApiError) as denied:
            service.start_job("alice", "xss-browser-job", "req-xss-browser-off-001")
        assert denied.value.code == "xss_browser_unavailable"
        assert not list((tmp_path / "runs").glob("xss-browser-job-*/run.sqlite3"))
    finally:
        service.close()

    def observer(_request):  # pragma: no cover - the planner never calls it
        raise AssertionError("browser observation must not run in this fixture")

    monkeypatch.setenv("HARNESS_UI_XSS_BROWSER_ENABLED", "1")
    monkeypatch.setattr(ui_jobs, "playwright_browser_observer", observer)
    captured: dict[str, Any] = {}
    real_harness = ui_jobs.Harness
    real_create_manager = real_harness.create_manager

    def capture_harness(config, *, model=None, **kwargs):  # noqa: ANN001
        captured["observer"] = kwargs.get("xss_browser_observer")
        return real_harness(config, model=model, **kwargs)

    def capture_manager(self, *args, **kwargs):  # noqa: ANN001
        manager = real_create_manager(self, *args, **kwargs)
        real_start = manager.start_run

        def capture_start(spec, *start_args, **start_kwargs):  # noqa: ANN001
            captured["spec"] = spec
            return real_start(spec, *start_args, **start_kwargs)

        manager.start_run = capture_start
        return manager

    monkeypatch.setattr(ui_jobs, "Harness", capture_harness)
    monkeypatch.setattr(real_harness, "create_manager", capture_manager)
    service = _split_service(tmp_path, model_factory=lambda _cfg: _ScriptedModel())
    try:
        status, started = service.start_job("alice", "xss-browser-job", "req-xss-browser-on-001")
        assert status == 201
        assert captured["observer"] is observer
        spec = captured["spec"]
        assert spec.scope.target_urls == tuple(browser["target_urls"])
        assert spec.metadata["xss_browser"] == "enabled"
        assert spec.metadata["xss_repeat_safe_get"] == "confirmed"
        assert json.loads(spec.metadata["xss_static_paths"]) == browser["static_paths"]
        assert json.loads(spec.metadata["xss_repeat_safe_query_paths"]) == (
            browser["repeat_safe_query_paths"]
        )
        assert json.loads(spec.metadata["xss_external_static_origins"]) == (
            browser["external_static_origins"]
        )
        service.wait_run(started["run_id"], timeout_s=5.0)
    finally:
        service.close()


# --- Iter27: a client that disconnects mid-response -------------------------------------------


class _RecordingWfile:
    """Socket writer stand-in: records every write and fails from the `fail_at`-th one on."""

    def __init__(self, error: BaseException | None = None, fail_at: int = 1) -> None:
        self.error = error
        self.fail_at = fail_at
        self.writes: list[bytes] = []

    def write(self, data: bytes) -> int:
        self.writes.append(bytes(data))
        if self.error is not None and len(self.writes) >= self.fail_at:
            raise self.error
        return len(data)

    def flush(self) -> None:
        return None


def _detached_handler(service: Any, wfile: _RecordingWfile, path: str) -> Any:
    """A request handler past request parsing, bound to `wfile` instead of a socket."""
    handler = object.__new__(ui_jobs._UiJobHandler)
    handler.server = SimpleNamespace(
        server_port=8765, token_principals=None, service=service, closing=threading.Event()
    )
    handler.client_address = ("127.0.0.1", 0)
    handler.command = "GET"
    handler.path = path
    handler.request_version = "HTTP/1.1"
    handler.requestline = f"GET {path} HTTP/1.1"
    handler.headers = email.message_from_string(
        "Host: 127.0.0.1:8765\n\n", _class=http.client.HTTPMessage
    )
    handler.close_connection = False
    handler.wfile = wfile
    return handler


_PUBLISHED_PATH = "/runs/run-1/report/revisions/1/published/json"
_PUBLISHED_BODY = b'{"report": "' + b"x" * 4096 + b'"}'


def _published_service(calls: list[tuple]) -> Any:
    def get_published_report(owner, run, revision, fmt):  # noqa: ANN001
        calls.append((owner, run, revision, fmt))
        return _PUBLISHED_BODY, "application/json; charset=utf-8", "run-1-r1.json"

    return SimpleNamespace(get_published_report=get_published_report)


@pytest.mark.parametrize("error_type", [BrokenPipeError, ConnectionResetError])
@pytest.mark.parametrize("fail_at", [1, 2], ids=["headers", "body"])
def test_attachment_client_disconnect_ends_without_error_json(monkeypatch, error_type, fail_at):
    # Before the fix the write error reached do_GET's `except Exception`, which wrote a 500
    # error JSON to the same dead socket and raised a second, unhandled BrokenPipeError.
    error_replies: list[tuple] = []
    original = ui_jobs._UiJobHandler._send_error_json

    def spy(self, status, code, message):  # noqa: ANN001
        error_replies.append((int(status), code))
        return original(self, status, code, message)

    monkeypatch.setattr(ui_jobs._UiJobHandler, "_send_error_json", spy)
    calls: list[tuple] = []
    wfile = _RecordingWfile(error_type("client went away"), fail_at)
    handler = _detached_handler(_published_service(calls), wfile, _PUBLISHED_PATH)

    handler.do_GET()  # must not raise

    assert calls == [("local", "run-1", 1, "json")]
    assert error_replies == []
    # Nothing is written after the failed write, and the connection is not reused.
    assert len(wfile.writes) == fail_at
    assert handler.close_connection is True


def test_attachment_and_json_reach_a_connected_client():
    # Allowed pair of the disconnect cases: a handler that swallowed every write would fail here.
    wfile = _RecordingWfile()
    handler = _detached_handler(_published_service([]), wfile, _PUBLISHED_PATH)
    handler.do_GET()
    head, _, body = b"".join(wfile.writes).partition(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.0 200 ") or head.startswith(b"HTTP/1.1 200 ")
    assert f"Content-Length: {len(_PUBLISHED_BODY)}".encode() in head
    assert b'attachment; filename="run-1-r1.json"' in head
    assert body == _PUBLISHED_BODY

    wfile = _RecordingWfile()
    handler = _detached_handler(SimpleNamespace(list_jobs=lambda: {"jobs": []}), wfile, "/jobs")
    handler.do_GET()
    assert json.loads(b"".join(wfile.writes).partition(b"\r\n\r\n")[2]) == {"jobs": []}


@pytest.mark.parametrize("error_type", [BrokenPipeError, ConnectionResetError])
def test_json_client_disconnect_ends_without_second_write(error_type):
    wfile = _RecordingWfile(error_type("client went away"), fail_at=2)
    handler = _detached_handler(SimpleNamespace(list_jobs=lambda: {"jobs": []}), wfile, "/jobs")
    handler.do_GET()  # must not raise
    assert len(wfile.writes) == 2
    assert handler.close_connection is True


def test_connection_error_raised_by_the_service_is_still_an_internal_error():
    # Only a failed write to the client is a disconnect. The same exception type raised while
    # producing the response (a backend connection, say) must still be reported as a 500.
    def get_published_report(owner, run, revision, fmt):  # noqa: ANN001
        raise ConnectionResetError("backend reset")

    wfile = _RecordingWfile()
    handler = _detached_handler(
        SimpleNamespace(get_published_report=get_published_report), wfile, _PUBLISHED_PATH
    )
    handler.do_GET()
    head, _, body = b"".join(wfile.writes).partition(b"\r\n\r\n")
    assert b" 500 " in head.split(b"\r\n", 1)[0]
    assert json.loads(body)["error"]["code"] == "internal_error"
