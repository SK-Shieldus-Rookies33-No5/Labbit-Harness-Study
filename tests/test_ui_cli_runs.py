"""CLI runs in the jobs UI: `run-jobs-server --cli-runs-dir` (Iteration 8, slice 8A).

Contract owner: `UiJobService` (`src/base_harness/ui_jobs.py`). When an operator opts in with
`cli_runs_dir`, runs the CLI wrote under `<dir>/<run_id>` or `<dir>/experiments/<exp>/<run_id>`
become read-only runs of the `local` principal. What a user would observe if it broke:

* CLI runs missing from the run list, or their detail/events/revisions failing to open;
* another owner (bearer-token principal) seeing or opening the local operator's CLI runs;
* a symlink planted in the CLI folder exposing an archive from outside it;
* a CLI folder shadowing a UI-registered run with the same id;
* stop/pause buttons acting on a run no in-process manager owns, or refusing it with a code
  the client cannot tell apart from "this UI run already ended" (`cli_run_read_only`);
* a planted or oversized permission-review sidecar stalling or exhausting the server.

Expected values come from the archive the real CLI wrote (`run_experiment` into a real
`run.sqlite3`), read directly with SQLite before any service opens it.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

from base_harness import ui_jobs
from base_harness.run_db import NAME as RUN_DB_NAME
from base_harness.run_plan import load_experiment, run_experiment
from base_harness.ui_jobs import UiJobApiError, UiJobServer, UiJobService
from tests.test_ui_existing_jobs import (
    _http_json,
    _ScriptedModel,
    _snapshot_archive,
    _snapshot_event,
    _write_cli_job,
)

_EXP = "my-exp"
_SECRET = "cli-PlainSecret-QQ77"


@pytest.fixture(scope="module")
def _cli_source(tmp_path_factory) -> dict[str, Any]:
    """One real CLI run, written once; each test gets a private copy of the closed archive."""
    base = tmp_path_factory.mktemp("cli-source")
    job = _write_cli_job(
        base / "experiments",
        name=_EXP,
        objective="Log in with {{ENV:CLI_UI_PROBE_PW}} on {base_url}.",
    )
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("CLI_UI_PROBE_PW", _SECRET)
        result = run_experiment(
            load_experiment(job),
            model=_ScriptedModel(),
            out_dir=base / "runs" / "experiments" / _EXP,
        )
    run_dir = Path(result.run_dir)
    assert run_dir == base / "runs" / "experiments" / _EXP / result.run_id
    # Expected values are read from a separate copy: a read-only connection can leave WAL
    # sidecars, and the archive under test must stay exactly as the CLI closed it.
    assert sorted(p.name for p in run_dir.glob(f"{RUN_DB_NAME}*")) == [RUN_DB_NAME]
    expected_db = base / "expected" / RUN_DB_NAME
    expected_db.parent.mkdir()
    shutil.copy2(run_dir / RUN_DB_NAME, expected_db)
    with closing(sqlite3.connect(f"{expected_db.as_uri()}?mode=ro", uri=True)) as db:
        event_seqs = [row[0] for row in db.execute("SELECT seq FROM public_events ORDER BY seq")]
        revisions = [row[0] for row in db.execute(
            "SELECT revision FROM public_reports ORDER BY revision DESC"
        )]
        report_json = db.execute("SELECT json FROM public_reports WHERE revision=0").fetchone()[0]
    assert event_seqs and revisions == [0]
    assert sorted(p.name for p in run_dir.glob(f"{RUN_DB_NAME}*")) == [RUN_DB_NAME]
    effective = json.loads((run_dir / ui_jobs.EFFECTIVE_CONFIG_NAME).read_text(encoding="utf-8"))
    assert _SECRET not in effective["objective"]
    return {
        "objective": effective["objective"],
        "root": base / "runs",
        "run_id": result.run_id,
        "status": result.status.value if hasattr(result.status, "value") else str(result.status),
        "event_seqs": event_seqs,
        "revisions": revisions,
        "report_json": bytes(report_json),
    }


@pytest.fixture
def cli_run(_cli_source, tmp_path) -> dict[str, Any]:
    root = tmp_path / "runs"
    shutil.copytree(_cli_source["root"], root, symlinks=True)
    run_dir = root / "experiments" / _EXP / _cli_source["run_id"]
    return {**_cli_source, "root": root, "run_dir": run_dir, "tmp": tmp_path}


def _service(tmp: Path, *, cli_runs_dir: Path | None, out_dir: Path | None = None) -> UiJobService:
    out = out_dir if out_dir is not None else tmp / "ui-out"
    return UiJobService(
        experiments_dir=tmp / "experiments",
        out_dir=out,
        state_dir=out,
        cli_runs_dir=cli_runs_dir,
    )


def _error(fn, *args, **kwargs) -> tuple[int, str]:
    with pytest.raises(UiJobApiError) as info:
        fn(*args, **kwargs)
    return info.value.status, info.value.code


def _ids(listing: dict[str, Any]) -> list[str]:
    return [run["run_id"] for run in listing["runs"]]


def test_local_owner_reads_a_real_cli_run_through_every_read_path(cli_run) -> None:
    run_id = cli_run["run_id"]
    service = _service(cli_run["tmp"], cli_runs_dir=cli_run["root"])
    try:
        listing = service.list_runs("local")
        assert _ids(listing) == [run_id] and listing["total"] == 1
        listed = listing["runs"][0]
        assert listed["source"] == "cli"
        assert listed["job_id"] == f"cli-{_EXP}"
        assert listed["status"] == cli_run["status"]
        assert listed["is_terminal"] is True
        assert listed["last_event_seq"] == cli_run["event_seqs"][-1]
        assert listed["objective"] == cli_run["objective"]
        assert _SECRET not in json.dumps(listing)

        assert service.get_run("local", run_id) == listed
        detail = service.get_run_detail("local", run_id)
        assert detail == {**listed, "attachments": []}

        events = service.get_events("local", run_id, after_seq=0, limit=500)
        assert [ev["seq"] for ev in events["events"]] == cli_run["event_seqs"]
        assert events["has_more"] is False

        revisions = service.list_report_revisions("local", run_id)
        assert revisions["published"] is True
        assert [rev["revision"] for rev in revisions["revisions"]] == cli_run["revisions"]
        content, mime, _ = service.get_published_report("local", run_id, 0, "json")
        assert content == cli_run["report_json"]
        assert mime.startswith("application/json")

        assert service.get_state("local", run_id)["run_id"] == run_id
        assert service.asset_observations("local", run_id)["run_id"] == run_id
        # A CLI run has no UI start row, so there is no attachment to analyze.
        assert _error(service.analyze_document, "local", run_id, "doc", {"pages": [1]}) == (
            409,
            "cli_run_read_only",
        )

        with UiJobServer(service, port=0) as srv:
            status, body = _http_json(f"{srv.url}/runs")
            assert status == 200 and _ids(body) == [run_id]
            status, body = _http_json(f"{srv.url}/runs/{run_id}")
            assert status == 200 and body["source"] == "cli"
            status, body = _http_json(f"{srv.url}/runs/{run_id}/events")
            assert status == 200 and [ev["seq"] for ev in body["events"]] == cli_run["event_seqs"]
            status, body = _http_json(f"{srv.url}/runs/{run_id}/report/revisions")
            assert status == 200 and body["published"] is True
            status, body = _http_json(f"{srv.url}/runs/{run_id}/asset-observations")
            assert status == 200
    finally:
        service.close()


def test_other_owners_never_see_or_open_cli_runs(cli_run) -> None:
    run_id = cli_run["run_id"]
    service = _service(cli_run["tmp"], cli_runs_dir=cli_run["root"])
    try:
        assert service.list_runs("alice") == {"runs": [], "total": 0}
        for read in (
            service.get_run,
            service.get_run_detail,
            service.get_state,
            service.list_report_revisions,
            service.asset_observations,
        ):
            assert _error(read, "alice", run_id) == (404, "run_not_found")
        assert _error(service.get_events, "alice", run_id) == (404, "run_not_found")
        # Paired allow case: the same service still serves the local principal.
        assert _ids(service.list_runs("local")) == [run_id]

        tokens = {"tok-a": "alice", "tok-l": "local"}
        with UiJobServer(service, port=0, token_principals=tokens) as srv:
            status, body = _http_json(f"{srv.url}/runs", token="tok-a")
            assert status == 200 and body["runs"] == []
            status, body = _http_json(f"{srv.url}/runs/{run_id}", token="tok-a")
            assert (status, body["error"]["code"]) == (404, "run_not_found")
            status, _ = _http_json(f"{srv.url}/runs/{run_id}/events", token="tok-a")
            assert status == 404
            status, body = _http_json(f"{srv.url}/runs", token="tok-l")
            assert status == 200 and _ids(body) == [run_id]
        # The 404 does not leak existence through the audit log either.
        assert not [row for row in service.audit_rows() if row.get("run_id") == run_id]
    finally:
        service.close()


def test_default_service_does_not_expose_cli_runs(cli_run) -> None:
    service = _service(cli_run["tmp"], cli_runs_dir=None)
    try:
        assert service.list_runs("local") == {"runs": [], "total": 0}
        assert _error(service.get_run, "local", cli_run["run_id"]) == (404, "run_not_found")
    finally:
        service.close()


def test_cli_runs_dir_flag_is_opt_in(monkeypatch, tmp_path) -> None:
    seen: list[dict[str, Any]] = []

    class _Service:
        def __init__(self, **kwargs: Any) -> None:
            seen.append(kwargs)

        def close(self) -> None:
            pass

    class _Server:
        url = "http://127.0.0.1:0"

        def __init__(self, *_a: Any, **_k: Any) -> None:
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_exc: Any) -> None:
            pass

    class _Stopped:
        def set(self) -> None:
            pass

        def wait(self) -> bool:
            return True

    monkeypatch.setattr(ui_jobs, "UiJobService", _Service)
    monkeypatch.setattr(ui_jobs, "UiJobServer", _Server)
    monkeypatch.setattr(ui_jobs.signal, "signal", lambda *_a: None)
    monkeypatch.setattr(ui_jobs.threading, "Event", _Stopped)
    assert ui_jobs.main([]) == 0
    assert ui_jobs.main(["--cli-runs-dir", str(tmp_path / "runs")]) == 0
    assert seen[0]["cli_runs_dir"] is None
    assert seen[1]["cli_runs_dir"] == tmp_path / "runs"


def _outside_archive(cli_run) -> Path:
    """A valid copy of the CLI run placed outside the CLI folder."""
    outside = cli_run["tmp"] / "outside" / cli_run["run_id"]
    shutil.copytree(cli_run["run_dir"], outside)
    return outside


@pytest.mark.parametrize("plant", ["run_dir", "depth1_run_dir", "run_db", "experiment_dir"])
def test_symlinks_out_of_the_cli_folder_are_rejected(cli_run, plant) -> None:
    root = cli_run["root"]
    outside = _outside_archive(cli_run)
    escaped = "escaped-run"
    if plant == "run_dir":
        (root / "experiments" / _EXP / escaped).symlink_to(outside, target_is_directory=True)
    elif plant == "depth1_run_dir":
        (root / escaped).symlink_to(outside, target_is_directory=True)
    elif plant == "run_db":
        real_dir = root / "experiments" / _EXP / escaped
        real_dir.mkdir()
        (real_dir / RUN_DB_NAME).symlink_to(outside / RUN_DB_NAME)
    else:
        linked_exp = cli_run["tmp"] / "outside-exp"
        (linked_exp / escaped).mkdir(parents=True)
        shutil.copy2(outside / RUN_DB_NAME, linked_exp / escaped / RUN_DB_NAME)
        (root / "experiments" / "linked-exp").symlink_to(linked_exp, target_is_directory=True)
    service = _service(cli_run["tmp"], cli_runs_dir=root)
    try:
        # Paired allow case: the genuine run beside the planted link is still served.
        assert _ids(service.list_runs("local")) == [cli_run["run_id"]]
        assert _error(service.get_run, "local", escaped) == (404, "run_not_found")
        assert _error(service.asset_observations, "local", escaped) == (404, "run_not_found")
    finally:
        service.close()


def test_invalid_names_and_ui_out_dir_slots_are_not_cli_runs(cli_run) -> None:
    root = cli_run["root"]
    shutil.copytree(cli_run["run_dir"], root / "experiments" / _EXP / "bad name")
    # The UI out dir doubling as the CLI folder: an unregistered slot there is not a CLI run.
    _snapshot_archive(root, "pending-ui-slot")
    service = _service(cli_run["tmp"], cli_runs_dir=root, out_dir=root)
    try:
        assert _ids(service.list_runs("local")) == [cli_run["run_id"]]
        assert _error(service.get_run, "local", "pending-ui-slot") == (404, "run_not_found")
    finally:
        service.close()


@pytest.mark.parametrize("registered_owner", ["local", "alice"])
def test_ui_registered_run_takes_precedence(cli_run, registered_owner) -> None:
    run_id = cli_run["run_id"]
    service = _service(cli_run["tmp"], cli_runs_dir=cli_run["root"])
    try:
        ui_archive = _snapshot_archive(cli_run["tmp"] / "ui-out", run_id)
        request = f"request-{run_id}"
        service._store.reserve_start(registered_owner, request, "pub-job", run_id)
        service._store.mark_started(
            registered_owner, request, "pub-job", run_id, ui_archive.path.parent, "Inspect"
        )
        if registered_owner == "local":
            listing = service.list_runs("local")
            assert _ids(listing) == [run_id]
            assert listing["runs"][0]["job_id"] == "pub-job"
            assert "source" not in listing["runs"][0]
            snap = service.get_run("local", run_id)
            assert snap["job_id"] == "pub-job" and "source" not in snap
            assert snap["status"] == "running"
        else:
            assert service.list_runs("local") == {"runs": [], "total": 0}
            assert _error(service.get_run, "local", run_id) == (403, "forbidden")
            assert _ids(service.list_runs("alice")) == [run_id]
    finally:
        service.close()


def test_ui_and_cli_runs_are_listed_newest_first(cli_run) -> None:
    service = _service(cli_run["tmp"], cli_runs_dir=cli_run["root"])
    try:
        archive = _snapshot_archive(cli_run["tmp"] / "ui-out", "ui-run")
        service._store.reserve_start("local", "request-ui-run", "pub-job", "ui-run")
        service._store.mark_started(
            "local", "request-ui-run", "pub-job", "ui-run", archive.path.parent, "Inspect"
        )
        listing = service.list_runs("local")
        assert _ids(listing) == ["ui-run", cli_run["run_id"]]
        assert [run.get("source") for run in listing["runs"]] == [None, "cli"]
    finally:
        service.close()


@pytest.mark.parametrize("action", ["cancel", "pause", "resume"])
def test_cli_runs_are_not_controllable(cli_run, action) -> None:
    # A running (unfinished) CLI archive at depth 1, plus the finished one at depth 3.
    _snapshot_archive(cli_run["root"], "cli-live-run")
    service = _service(cli_run["tmp"], cli_runs_dir=cli_run["root"])
    try:
        live = service.get_run("local", "cli-live-run")
        assert live["status"] == "running" and live["job_id"] == "cli" and live["source"] == "cli"
        call = {
            "cancel": service.cancel_run,
            "pause": service.pause_run,
            "resume": service.resume_run,
        }[action]
        runs = ("cli-live-run", cli_run["run_id"])
        assert service.get_run("local", cli_run["run_id"])["is_terminal"] is True
        before = {run_id: service.get_run("local", run_id) for run_id in runs}
        for run_id in runs:
            assert _error(call, "local", run_id) == (409, "cli_run_read_only")
        # Other owners and unknown ids keep the plain 404, not the CLI refusal.
        assert _error(call, "alice", "cli-live-run") == (404, "run_not_found")
        assert _error(call, "local", "no-such-run") == (404, "run_not_found")
        # Paired UI-registered runs keep their established code: one ended, one still running
        # in the archive but owned by no manager of this process.
        ended = _snapshot_archive(cli_run["tmp"] / "ui-out", "ui-ended")
        _snapshot_event(ended, "completed")
        live = _snapshot_archive(cli_run["tmp"] / "ui-out", "ui-orphan")
        for run_id, archive in (("ui-ended", ended), ("ui-orphan", live)):
            request = f"request-{run_id}"
            service._store.reserve_start("local", request, "pub-job", run_id)
            service._store.mark_started(
                "local", request, "pub-job", run_id, archive.path.parent, "Inspect"
            )
        assert service.get_run("local", "ui-ended")["is_terminal"] is True
        assert service.get_run("local", "ui-orphan")["status"] == "running"
        for run_id in ("ui-ended", "ui-orphan"):
            assert _error(call, "local", run_id) == (409, "run_not_active")
        with UiJobServer(service, port=0) as srv:
            expected = {
                **dict.fromkeys(runs, (409, "cli_run_read_only")),
                "no-such-run": (404, "run_not_found"),
                "ui-ended": (409, "run_not_active"),
                "ui-orphan": (409, "run_not_active"),
            }
            for run_id, want in expected.items():
                url = f"{srv.url}/runs/{run_id}/{action}"
                status, body = _http_json(url, method="POST", body={})
                assert (status, body["error"]["code"]) == want, run_id
        # The refusal changed nothing: both CLI runs read back exactly as before.
        assert {run_id: service.get_run("local", run_id) for run_id in runs} == before
    finally:
        service.close()


# --- Review follow-up (Astra R1): auxiliary file reads, scan bounds, duplicates, refusals ---


def _effective(cli_run) -> Path:
    return cli_run["run_dir"] / ui_jobs.EFFECTIVE_CONFIG_NAME


def _listed_objective(service: UiJobService, run_id: str) -> str:
    (run,) = [run for run in service.list_runs("local")["runs"] if run["run_id"] == run_id]
    assert service.get_run("local", run_id)["objective"] == run["objective"]
    return run["objective"]


def test_effective_config_symlink_out_of_the_run_is_ignored(cli_run) -> None:
    leak = "OUTSIDE-FILE-SECRET-91"
    outside = cli_run["tmp"] / "outside.json"
    outside.write_text(json.dumps({"objective": leak}), encoding="utf-8")
    _effective(cli_run).unlink()
    _effective(cli_run).symlink_to(outside)
    service = _service(cli_run["tmp"], cli_runs_dir=cli_run["root"])
    try:
        assert _listed_objective(service, cli_run["run_id"]) == f"cli-{_EXP}"
        assert leak not in json.dumps(service.list_runs("local"))
        assert leak not in json.dumps(service.get_run_detail("local", cli_run["run_id"]))
    finally:
        service.close()


@pytest.mark.parametrize("kind", ["oversized", "at_limit", "fifo", "not_json", "not_object"])
def test_effective_config_is_read_bounded(cli_run, kind) -> None:
    limit = 256 * 1024
    path = _effective(cli_run)
    path.unlink()
    marker = "BOUNDED-OBJECTIVE"
    if kind in ("oversized", "at_limit"):
        head = json.dumps({"objective": marker, "pad": ""})[:-2]
        size = limit + 1 if kind == "oversized" else limit
        path.write_text(head + "x" * (size - len(head) - 2) + '"}', encoding="utf-8")
        assert path.stat().st_size == size
    elif kind == "fifo":
        os.mkfifo(path)  # an open() that followed blocking semantics would hang here
    elif kind == "not_json":
        path.write_bytes(b"\xff not json")
    else:
        path.write_text(json.dumps([marker]), encoding="utf-8")
    service = _service(cli_run["tmp"], cli_runs_dir=cli_run["root"])
    try:
        expected = marker if kind == "at_limit" else f"cli-{_EXP}"
        seen: dict[str, str] = {}
        reader = threading.Thread(
            target=lambda: seen.update(objective=_listed_objective(service, cli_run["run_id"])),
            daemon=True,
        )
        reader.start()
        reader.join(timeout=20)
        if reader.is_alive():  # a blocking open: release it with a writer, then fail
            with path.open("wb"):
                pass
            reader.join(timeout=5)
            pytest.fail("reading experiment.effective.json blocked")
        assert seen["objective"] == expected
    finally:
        service.close()


@pytest.mark.parametrize("link", ["root", "experiments"])
def test_symlinked_cli_root_or_experiments_folder_is_refused(cli_run, link) -> None:
    if link == "root":
        cli_dir = cli_run["tmp"] / "linked-runs"
        cli_dir.symlink_to(cli_run["root"], target_is_directory=True)
    else:
        cli_dir = cli_run["tmp"] / "other-runs"
        cli_dir.mkdir()
        (cli_dir / "experiments").symlink_to(
            cli_run["root"] / "experiments", target_is_directory=True
        )
    service = _service(cli_run["tmp"], cli_runs_dir=cli_dir)
    allowed = _service(cli_run["tmp"] / "allowed", cli_runs_dir=cli_run["root"])
    try:
        assert service.list_runs("local") == {"runs": [], "total": 0}
        assert _error(service.get_run, "local", cli_run["run_id"]) == (404, "run_not_found")
        # Paired allow case: the real folder still serves the same run.
        assert _ids(allowed.list_runs("local")) == [cli_run["run_id"]]
    finally:
        service.close()
        allowed.close()


def _fake_run(parent: Path, name: str) -> None:
    (parent / name).mkdir(parents=True)
    (parent / name / RUN_DB_NAME).write_bytes(b"")


def test_scan_shares_one_entry_budget(tmp_path, monkeypatch) -> None:
    root = tmp_path / "runs"
    experiments = root / "experiments"
    for exp in ("exp-a", "exp-b", "exp-c"):
        for run in ("r1", "r2"):
            _fake_run(experiments / exp, f"{exp}-{run}")
    # Budget 7: root (1) + experiments (3) + exp-a (2) + exp-b (2 -> only 1 left).
    monkeypatch.setattr(ui_jobs, "_CLI_SCAN_ENTRY_LIMIT", 7)
    service = _service(tmp_path, cli_runs_dir=root)
    try:
        listed = _ids(service.list_runs("local"))
        # exp-b is read with one entry left, so exactly one of its runs (scandir order) is seen;
        # with per-directory caps all six would be found.
        assert len(listed) == 3
        assert {"exp-a-r1", "exp-a-r2"} <= set(listed)
        assert len({"exp-b-r1", "exp-b-r2"} & set(listed)) == 1
        everything = {f"{exp}-{run}" for exp in ("exp-a", "exp-b", "exp-c") for run in ("r1", "r2")}
        # A run is reachable by id exactly when it is listed.
        for run_id in everything:
            if run_id in listed:  # reachable; the placeholder archive itself is unreadable
                assert _error(service.get_run, "local", run_id) == (422, "run_unreadable")
            else:
                assert _error(service.get_run, "local", run_id) == (404, "run_not_found")
    finally:
        service.close()


@pytest.mark.parametrize(
    ("cap", "expected"),
    [
        (2, ["top-1", "top-2"]),  # reached among <root>/<run_id>: experiments are not read
        (4, ["a-run-1", "top-1", "top-2", "top-3"]),  # reached inside experiments/
    ],
)
def test_scan_stops_at_the_run_cap_in_canonical_order(tmp_path, monkeypatch, cap, expected):
    root = tmp_path / "runs"
    _fake_run(root, "top-3")
    _fake_run(root, "top-2")
    _fake_run(root, "top-1")
    _fake_run(root / "experiments" / "exp-b", "b-run")
    _fake_run(root / "experiments" / "exp-a", "a-run-2")
    _fake_run(root / "experiments" / "exp-a", "a-run-1")
    monkeypatch.setattr(ui_jobs, "_CLI_RUN_LIMIT", cap)
    service = _service(tmp_path, cli_runs_dir=root)
    try:
        assert sorted(_ids(service.list_runs("local"))) == expected
        assert _error(service.get_run, "local", "b-run") == (404, "run_not_found")
    finally:
        service.close()


@pytest.mark.parametrize("winner", ["aaa-exp", "depth1"])
def test_duplicate_run_id_resolves_to_one_archive(cli_run, winner) -> None:
    run_id = cli_run["run_id"]
    experiments = cli_run["root"] / "experiments"
    if winner == "depth1":
        first = cli_run["root"] / run_id
        expected_job = "cli"
    else:
        first = experiments / "aaa-exp" / run_id
        expected_job = "cli-aaa-exp"
    shutil.copytree(cli_run["run_dir"], first)
    # The latest copy sorts last; "newest wins" would pick it, canonical order does not.
    later = experiments / "zzz-exp" / run_id
    shutil.copytree(cli_run["run_dir"], later)
    future = time.time() + 3600
    os.utime(later / RUN_DB_NAME, (future, future))
    service = _service(cli_run["tmp"], cli_runs_dir=cli_run["root"])
    try:
        listing = service.list_runs("local")
        assert _ids(listing) == [run_id]
        assert listing["runs"][0]["job_id"] == expected_job
        for read in (service.get_run, service.get_run_detail):
            assert read("local", run_id)["job_id"] == expected_job
        assert service._find_cli_run(run_id)["run_dir"] == str(first.resolve())
        assert service.asset_observations("local", run_id)["run_id"] == run_id
    finally:
        service.close()


class _TrackedXssStore:
    opened: list[Path] = []

    def __init__(self, path: Path) -> None:
        type(self).opened.append(path)

    def list_probes(self, **_kw: Any) -> list[dict[str, Any]]:
        return []

    def list_fires(self, **_kw: Any) -> list[dict[str, Any]]:
        return []

    def get_fire(self, _fire_id: str) -> None:
        return None


def test_xss_endpoints_refuse_cli_runs_without_opening_the_store(cli_run, monkeypatch) -> None:
    from base_harness import xss_fire

    _TrackedXssStore.opened = []
    monkeypatch.setattr(xss_fire, "XssFireStore", _TrackedXssStore)
    monkeypatch.setattr(xss_fire, "default_db_path", lambda: cli_run["tmp"] / "xss.sqlite3")
    run_id = cli_run["run_id"]
    service = _service(cli_run["tmp"], cli_runs_dir=cli_run["root"])
    try:
        calls = [
            (service.list_xss_probes, ()),
            (service.list_xss_fires, ()),
            (service.get_xss_fire, ("fire-1",)),
            (service.get_xss_fire_artifact, ("fire-1", "screenshot")),
        ]
        for call, extra in calls:
            assert _error(call, "local", run_id, *extra) == (409, "cli_run_read_only")
        assert _TrackedXssStore.opened == []
        with UiJobServer(service, port=0) as srv:
            status, body = _http_json(f"{srv.url}/runs/{run_id}/xss/probes")
            assert (status, body["error"]["code"]) == (409, "cli_run_read_only")
        assert _TrackedXssStore.opened == []
        # Paired allow case: a UI-registered run still reaches the store.
        archive = _snapshot_archive(cli_run["tmp"] / "ui-out", "ui-run")
        service._store.reserve_start("local", "request-ui-run", "pub-job", "ui-run")
        service._store.mark_started(
            "local", "request-ui-run", "pub-job", "ui-run", archive.path.parent, "Inspect"
        )
        assert service.list_xss_probes("local", "ui-run")["probes"] == []
        assert len(_TrackedXssStore.opened) == 1
        # Other owners still get the plain 404, not the CLI refusal.
        assert _error(service.list_xss_probes, "alice", run_id) == (404, "run_not_found")
    finally:
        service.close()


@pytest.mark.parametrize("content", [b"", b"this is not a sqlite database" * 64])
def test_corrupt_cli_archive_is_a_read_error(tmp_path, content) -> None:
    root = tmp_path / "runs"
    (root / "broken-run").mkdir(parents=True)
    (root / "broken-run" / RUN_DB_NAME).write_bytes(content)
    service = _service(tmp_path, cli_runs_dir=root)
    try:
        listing = service.list_runs("local")
        assert _ids(listing) == ["broken-run"]
        (row,) = listing["runs"]
        assert row["status"] == "read_error" and row["read_error"] is True
        assert row["source"] == "cli" and row["job_id"] == "cli"
        for read in (service.get_run, service.get_run_detail, service.list_report_revisions):
            assert _error(read, "local", "broken-run") == (422, "run_unreadable")
        assert _error(service.get_events, "local", "broken-run") == (422, "run_unreadable")
        assert _error(service.get_state, "local", "broken-run") == (422, "state_unreadable")
        assert _error(service.get_published_report, "local", "broken-run", 0, "json") == (
            422,
            "run_unreadable",
        )
        # Control is refused as read-only before the archive is read at all.
        for control in (service.cancel_run, service.pause_run, service.resume_run):
            assert _error(control, "local", "broken-run") == (409, "cli_run_read_only")
        with UiJobServer(service, port=0) as srv:
            for suffix in ("", "/events", "/permissions", "/report/revisions"):
                status, body = _http_json(f"{srv.url}/runs/broken-run{suffix}")
                assert (status, body["error"]["code"]) == (422, "run_unreadable"), suffix
        assert (root / "broken-run" / RUN_DB_NAME).read_bytes() == content
    finally:
        service.close()


def _review_line(run_id: str, **fields: Any) -> str:
    return json.dumps({"run_id": run_id, **fields}) + "\n"


def test_cli_permission_review_is_listed(cli_run) -> None:
    run_id = cli_run["run_id"]
    review = cli_run["run_dir"] / ".permission-review.jsonl"
    review.write_text(
        _review_line(
            run_id,
            status="approved",
            round=1,
            denial_seq=7,
            request_index=0,
            reason_code="scope_narrowed",
            intent_ids=["intent-a"],
            original={"tool": "http_request"},
            candidate={"tool": "http_request", "narrowed": True},
            comparison={"narrower": True},
        )
        + "\n"
        + _review_line("some-other-run", status="denied")
        + _review_line(run_id, status="denied", round=2),
        encoding="utf-8",
    )
    expected = [
        {
            "status": "approved",
            "approved": True,
            "round": 1,
            "denial_seq": 7,
            "request_index": 0,
            "reason_code": "scope_narrowed",
            "intent_ids": ["intent-a"],
            "original": {"tool": "http_request"},
            "candidate": {"tool": "http_request", "narrowed": True},
            "comparison": {"narrower": True},
        },
        {
            "status": "denied",
            "approved": False,
            "round": 2,
            "denial_seq": None,
            "request_index": None,
            "reason_code": None,
            "intent_ids": [],
            "original": None,
            "candidate": None,
            "comparison": None,
        },
    ]
    service = _service(cli_run["tmp"], cli_runs_dir=cli_run["root"])
    try:
        assert service.get_permissions("local", run_id)["records"] == expected
        with UiJobServer(service, port=0) as srv:
            status, body = _http_json(f"{srv.url}/runs/{run_id}/permissions")
        assert status == 200
        assert body["run_id"] == run_id and body["records"] == expected
    finally:
        service.close()


def test_cli_run_without_permission_review_has_no_records(cli_run) -> None:
    assert not (cli_run["run_dir"] / ".permission-review.jsonl").exists()
    service = _service(cli_run["tmp"], cli_runs_dir=cli_run["root"])
    try:
        assert service.get_permissions("local", cli_run["run_id"])["records"] == []
    finally:
        service.close()


@pytest.mark.parametrize(
    "kind", ["oversized", "bad_utf8", "corrupt_json", "not_object", "symlink", "fifo", "directory"]
)
def test_unsafe_cli_permission_review_is_run_unreadable(cli_run, kind) -> None:
    run_id = cli_run["run_id"]
    review = cli_run["run_dir"] / ".permission-review.jsonl"
    valid = _review_line(run_id, status="approved")
    if kind == "oversized":
        # Valid JSONL that is only refused for its size: the cap, not the parser, rejects it.
        line = _review_line(run_id, status="approved", note="x" * 4000)
        review.write_text(line * (ui_jobs._PERMISSION_REVIEW_MAX_BYTES // len(line) + 1))
        assert review.stat().st_size > ui_jobs._PERMISSION_REVIEW_MAX_BYTES
    elif kind == "bad_utf8":
        review.write_bytes(valid.encode() + b'{"run_id": "\xff\xfe"}\n')
    elif kind == "corrupt_json":
        review.write_text(valid + '{"run_id": "' + run_id + '", "status": \n')
    elif kind == "not_object":
        review.write_text(valid + "[1, 2]\n")
    elif kind == "symlink":
        target = cli_run["tmp"] / "outside-review.jsonl"
        target.write_text(valid)
        review.symlink_to(target)
    elif kind == "fifo":
        os.mkfifo(review)
    else:
        review.mkdir()
    service = _service(cli_run["tmp"], cli_runs_dir=cli_run["root"])
    try:
        assert _error(service.get_permissions, "local", run_id) == (422, "run_unreadable")
        with UiJobServer(service, port=0) as srv:
            status, body = _http_json(f"{srv.url}/runs/{run_id}/permissions")
        assert (status, body["error"]["code"]) == (422, "run_unreadable")
        # The refusal is a read only: the sidecar is left as the CLI wrote it.
        assert review.is_symlink() if kind == "symlink" else review.exists()
    finally:
        service.close()


# --- Iteration 10, slice 10A: UI-registered runs read the sidecar through the same bounds ---


def _ui_registered_run(service: UiJobService, tmp: Path, run_id: str = "ui-run") -> Path:
    archive = _snapshot_archive(tmp / "ui-out", run_id)
    request = f"request-{run_id}"
    service._store.reserve_start("local", request, "pub-job", run_id)
    service._store.mark_started(
        "local", request, "pub-job", run_id, archive.path.parent, "Inspect"
    )
    return archive.path.parent


@pytest.mark.parametrize("kind", ["oversized", "symlink", "fifo", "directory"])
def test_unsafe_ui_permission_review_is_run_unreadable(tmp_path, kind) -> None:
    service = _service(tmp_path, cli_runs_dir=None)
    try:
        review = _ui_registered_run(service, tmp_path) / ".permission-review.jsonl"
        valid = _review_line("ui-run", status="approved")
        if kind == "oversized":
            line = _review_line("ui-run", status="approved", note="x" * 4000)
            review.write_text(line * (ui_jobs._PERMISSION_REVIEW_MAX_BYTES // len(line) + 1))
            assert review.stat().st_size > ui_jobs._PERMISSION_REVIEW_MAX_BYTES
        elif kind == "symlink":
            target = tmp_path / "outside-review.jsonl"
            target.write_text(valid)
            review.symlink_to(target)
        elif kind == "fifo":
            os.mkfifo(review)
        else:
            review.mkdir()
        assert _error(service.get_permissions, "local", "ui-run") == (422, "run_unreadable")
        with UiJobServer(service, port=0) as srv:
            status, body = _http_json(f"{srv.url}/runs/ui-run/permissions")
        assert (status, body["error"]["code"]) == (422, "run_unreadable")
        assert review.is_symlink() if kind == "symlink" else review.exists()
        # Paired allow case: the same run lists its records once the sidecar is a plain file.
        if kind == "directory":
            review.rmdir()
        else:
            review.unlink()
        review.write_text(valid)
        (record,) = service.get_permissions("local", "ui-run")["records"]
        assert (record["status"], record["approved"]) == ("approved", True)
    finally:
        service.close()


def test_ui_permission_review_at_the_cap_is_read_and_bad_lines_are_skipped(tmp_path) -> None:
    service = _service(tmp_path, cli_runs_dir=None)
    try:
        review = _ui_registered_run(service, tmp_path) / ".permission-review.jsonl"
        # No sidecar yet: a UI run simply has no review records.
        assert service.get_permissions("local", "ui-run")["records"] == []
        # The live engine appends to this file, so lines that are torn, undecodable or not an
        # object are skipped (unlike a closed CLI archive, where they make the run unreadable).
        body = (
            _review_line("ui-run", status="approved", round=1).encode()
            + b'{"run_id": "ui-run", "status": \n'
            + b'{"run_id": "ui-run", "status": "\xff\xfe"}\n'
            + b"[1, 2]\n"
            + b"\n"
            + _review_line("other-run", status="denied").encode()
            + _review_line("ui-run", status="denied", round=2).encode()
        )
        tail = b'{"run_id": "ui-run", "status": "sub'
        padding = ui_jobs._PERMISSION_REVIEW_MAX_BYTES - len(body) - len(tail)
        review.write_bytes(body + b" " * (padding - 1) + b"\n" + tail)
        assert review.stat().st_size == ui_jobs._PERMISSION_REVIEW_MAX_BYTES
        records = service.get_permissions("local", "ui-run")["records"]
        assert [(r["status"], r["approved"], r["round"]) for r in records] == [
            ("approved", True, 1),
            ("denied", False, 2),
        ]
        with UiJobServer(service, port=0) as srv:
            status, payload = _http_json(f"{srv.url}/runs/ui-run/permissions")
        assert status == 200 and payload["records"] == records
    finally:
        service.close()
