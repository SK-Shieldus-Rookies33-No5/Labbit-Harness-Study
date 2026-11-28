"""Acceptance tests for Labbit Loop UI over existing CLI job definitions."""

from __future__ import annotations

import json
import sqlite3
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from base_harness.model.scripted import ScriptedClient
from base_harness.redaction import sanitize_output
from base_harness.report.exporter import EXPORT_SCHEMA_VERSION
from base_harness.run_db import NAME as RUN_DB_NAME
from base_harness.run_db import RunDB, publication
from base_harness.run_plan import load_experiment, run_experiment
from base_harness.settlement import VERSION as V2_RULESET
from base_harness.types import FinishReason, Message, ModelResponse, RunLifecycleStatus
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
        "evidence_snapshots": [],
        "worker_artifacts": {},
    }
    meta = {
        "run_id": run_id,
        "revision": revision,
        "created_at": "2026-11-28T00:00:00Z",
        "note": f"note-{revision}",
        "vulnerabilities_count": 0,
        "evidence_snapshots_count": 0,
        "added_snapshot_ids": [],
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


def test_case4_settlement_revisions_isolation_corrupt_and_sqlite_restore(tmp_path: Path) -> None:
    exp_dir = tmp_path / "experiments"
    out_dir = tmp_path / "runs"
    _write_cli_job(exp_dir, name="pub-job")

    service = UiJobService(
        experiments_dir=exp_dir,
        out_dir=out_dir,
        model_factory=lambda _cfg: _ScriptedModel(),
    )
    try:
        with UiJobServer(service, port=0) as srv:
            _, b1 = _http_json(
                f"{srv.url}/jobs/pub-job/start",
                method="POST",
                body={"start_request_id": "req-pub-run-0001"},
            )
            _, b2 = _http_json(
                f"{srv.url}/jobs/pub-job/start",
                method="POST",
                body={"start_request_id": "req-pub-run-0002"},
            )
            run_a = b1["run_id"]
            run_b = b2["run_id"]
            service.wait_run(run_a, timeout_s=5.0)
            service.wait_run(run_b, timeout_s=5.0)

            db_a = out_dir / run_a / RUN_DB_NAME
            db_b = out_dir / run_b / RUN_DB_NAME

            # Unpublished state -> published: false, revisions: [] (simulate pre-publication DB)
            with sqlite3.connect(str(db_a)) as conn:
                conn.execute("UPDATE archive SET head=NULL WHERE singleton=1")
                conn.execute("DELETE FROM public_reports")
                conn.commit()
            st_rev0, rev0_list = _http_json(f"{srv.url}/runs/{run_a}/report/revisions")
            assert st_rev0 == 200
            assert rev0_list["published"] is False
            assert rev0_list["revisions"] == []

            # Publish rev 0 (incomplete) and rev 1 (achieved) on run_a,
            # and rev 0 (achieved) on run_b.
            exp_a0_json, exp_a0_md = _publish_v2_revision(
                db_a, run_id=run_a, revision=0, outcome="incomplete", markdown_body="Run A Rev 0"
            )
            exp_a1_json, exp_a1_md = _publish_v2_revision(
                db_a, run_id=run_a, revision=1, outcome="achieved", markdown_body="Run A Rev 1"
            )
            exp_b0_json, exp_b0_md = _publish_v2_revision(
                db_b, run_id=run_b, revision=0, outcome="achieved", markdown_body="Run B Rev 0"
            )

            # Verify exact byte-for-byte isolation per (run_id, revision)
            st_a0j, got_a0j = _http_bytes(
                f"{srv.url}/runs/{run_a}/report/revisions/0/published/json"
            )
            st_a0m, got_a0m = _http_bytes(
                f"{srv.url}/runs/{run_a}/report/revisions/0/published/markdown"
            )
            st_a1j, got_a1j = _http_bytes(
                f"{srv.url}/runs/{run_a}/report/revisions/1/published/json"
            )
            st_a1m, got_a1m = _http_bytes(
                f"{srv.url}/runs/{run_a}/report/revisions/1/published/markdown"
            )
            st_b0j, got_b0j = _http_bytes(
                f"{srv.url}/runs/{run_b}/report/revisions/0/published/json"
            )
            st_b0m, got_b0m = _http_bytes(
                f"{srv.url}/runs/{run_b}/report/revisions/0/published/markdown"
            )
            assert (st_a0j, st_a0m, st_a1j, st_a1m, st_b0j, st_b0m) == (
                200,
                200,
                200,
                200,
                200,
                200,
            )
            assert got_a0j == exp_a0_json
            assert got_a0m == exp_a0_md
            assert got_a1j == exp_a1_json
            assert got_a1m == exp_a1_md
            assert got_b0j == exp_b0_json
            assert got_b0m == exp_b0_md

            # Corrupt settlement in rev 0 of run_b -> must return read error,
            # never fall back.
            with sqlite3.connect(str(db_b)) as conn:
                conn.execute("DELETE FROM decisions")
                conn.commit()
            st_corrupt, corrupt_body = _http_json(
                f"{srv.url}/runs/{run_b}/report/revisions/0/published/json"
            )
            assert st_corrupt in (422, 500)
            assert corrupt_body["error"]["code"] in ("revision_unreadable", "internal_error")

            # Astra #5: failed run without settlement stays failed,
            # while completed run without settlement is incomplete.
            with sqlite3.connect(str(db_b)) as conn:
                conn.execute("DELETE FROM runs")
                conn.execute("UPDATE archive SET ended_at='2026-11-28T00:00:00Z' WHERE singleton=1")
                conn.commit()
            # Simulate reopened service (no in-memory RunManager)
            service_reopened = UiJobService(
                experiments_dir=exp_dir, out_dir=out_dir, state_dir=out_dir
            )
            try:
                snap_failed = service_reopened.get_run("local", run_b)
                assert snap_failed["status"] == "failed"

                with sqlite3.connect(str(db_b)) as conn:
                    payload = json.dumps(
                        {"status": "completed", "stop_reason": "planner_completed"}
                    )
                    conn.execute(
                        "UPDATE public_events SET body=? WHERE event='engine_run_finished'",
                        (payload,),
                    )
                    conn.commit()
                snap_b = service_reopened.get_run("local", run_b)
                assert snap_b["status"] == "completed"
                assert snap_b["objective_outcome"] == "incomplete"
                assert snap_b["settlement_missing"] is True

                # N7: Corrupt/missing DB in list_runs remains visible as read_error
                db_b.unlink()
                listed = service_reopened.list_runs("local")
                row_b = next(r for r in listed["runs"] if r["run_id"] == run_b)
                assert row_b["status"] == "read_error"
                assert row_b["read_error"] is True
            finally:
                service_reopened.close()

            # Create a self-contained SQLite backup of run_a's closed DB in an isolated folder,
            # and verify via the public UiJobService.get_published_report read path.
            service.close()
            restored_dir = tmp_path / "restored"
            restored_run_dir = restored_dir / run_a
            restored_run_dir.mkdir(parents=True)
            restored_db = restored_run_dir / RUN_DB_NAME
            RunDB(db_a).backup(restored_db)
            restored_svc = UiJobService(
                experiments_dir=exp_dir, out_dir=restored_dir, state_dir=restored_dir
            )
            try:
                restored_svc._store.record_audit(
                    "local", "pub-job", "req-restore", "replayed", run_id=run_a
                )
                restored_svc._store.reserve_start("local", "req-restore", "pub-job", run_a)
                restored_svc._store.mark_started(
                    "local", "req-restore", "pub-job", run_a, restored_run_dir, "Inspect"
                )
                got_json, _, _ = restored_svc.get_published_report("local", run_a, 1, "json")
                got_md, _, _ = restored_svc.get_published_report("local", run_a, 1, "markdown")
                assert got_json == exp_a1_json
                assert got_md == exp_a1_md
            finally:
                restored_svc.close()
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
                    "required_work": {"intent-1": ["http_request"]},
                },
            )
            assert st_j1 == 201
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
                                    "tools": [],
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
                    json.dumps({"action": "complete", "summary": "done", "intents": []}),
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

