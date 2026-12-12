"""ENH-06 R4 on the jobs server: UI runs are bound, and `/recovery` and `/recover` work.

Contracts (RFC revision 5): a UI-started run binds the digest of its non-secret
`experiment.effective.json` (3.6), so it writes round commits to
`private/run_checkpoint.sqlite3` under `.run.lock` like a CLI run. `GET /runs/{id}/recovery`
rebuilds the spec from that record and the keys of this process and leaves every file of the
run directory byte-identical (G6, AT-24). `POST /runs/{id}/recover` answers 202 and continues
the run from its last round commit (5.3); a refusal is a 409 with the first failing code of 5.4
and writes nothing. `server/api.py` serves the same two routes for a `RunManager` whose caller
supplies the rebuilt spec. The crash is real: the child process is SIGKILLed while round 2 is in
flight. Scripted model only; nothing leaves the loopback interface.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
from contextlib import closing
from pathlib import Path

import pytest

from base_harness import private_files
from base_harness.run_checkpoint import STORE_NAME
from base_harness.ui_jobs import UiJobApiError, UiJobServer
from tests import enh06_ui_scenario as ui

pytestmark = pytest.mark.skipif(
    not private_files.platform_supported(), reason="needs Linux /proc/self/fd and flock"
)

REPO = Path(__file__).resolve().parents[1]
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _tree(root: Path) -> dict[str, tuple[int, str]]:
    """Every file under a run directory, `private/` and sidecars included: mode and digest."""
    return {
        str(p.relative_to(root)): (p.lstat().st_mode, hashlib.sha256(p.read_bytes()).hexdigest())
        for p in sorted(root.rglob("*")) if p.is_file() and not p.is_symlink()
    }


def _events(run_dir: Path) -> list[str]:
    with closing(sqlite3.connect(f"file:{run_dir / 'run.sqlite3'}?mode=ro", uri=True)) as db:
        return [name for (name,) in db.execute("SELECT event FROM public_events ORDER BY seq")]


def _append_event(run_dir: Path, run_id: str, name: str, *, round_index: int) -> None:
    with closing(sqlite3.connect(run_dir / "run.sqlite3")) as db, db:
        (seq,) = db.execute("SELECT max(seq) FROM public_events").fetchone()
        body = {
            "seq": seq + 1, "ts": "2026-12-12T00:00:00+00:00", "run_id": run_id, "event": name,
            "round_index": round_index, "intent_id": "", "worker_run_id": "", "data": {},
        }
        db.execute(
            "INSERT INTO public_events VALUES(?,?,?,?)", (seq + 1, "", name, json.dumps(body))
        )


def _crash(root: Path, script: Path, *args: str) -> subprocess.Popen:
    proc = subprocess.Popen(
        [sys.executable, str(script), str(root), *args], cwd=REPO,
        env={**os.environ, "PYTHONPATH": str(REPO)},
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 90
        while not (root / "marker").exists():
            assert proc.poll() is None, "child ended before the crash point"
            assert time.monotonic() < deadline, "child never reached the crash point"
            time.sleep(0.05)
        time.sleep(0.2)  # let the in-flight worker events land
    finally:
        proc.kill()
        proc.wait(30)
    assert proc.returncode == -9
    return proc


@pytest.fixture
def crashed_ui(tmp_path: Path) -> tuple[Path, str, Path]:
    """A UI-started run killed in round 2. Paths stay where the run wrote them: the record
    names the output directory, so a moved tree would (rightly) no longer match it."""
    _crash(tmp_path, Path(ui.__file__))
    run_id = (tmp_path / "run_id").read_text()
    assert not run_id.startswith("error"), run_id
    run_dir = tmp_path / "ui-out" / run_id
    assert (run_dir / "private" / STORE_NAME).exists()
    assert (run_dir / ".run.lock").exists()
    return tmp_path, run_id, run_dir


# Jobs whose start generates criteria before it writes the effective record (P1, sol62).
GENERATED_CRITERIA = {
    "auto_criteria": {"auto_criteria": True},
    "coverage_checks": {"coverage_checks": {"bola": {"methods": ["GET"]}}},
}


@pytest.fixture(params=sorted(GENERATED_CRITERIA))
def crashed_generated(request, tmp_path: Path) -> tuple[Path, str, Path, str]:
    """`crashed_ui` for a job whose criteria the start generated."""
    case = request.param
    _crash(tmp_path, Path(ui.__file__), json.dumps(GENERATED_CRITERIA[case]))
    run_id = (tmp_path / "run_id").read_text()
    assert not run_id.startswith("error"), run_id
    run_dir = tmp_path / "ui-out" / run_id
    assert (run_dir / "private" / STORE_NAME).exists()
    record = json.loads((run_dir / "experiment.effective.json").read_text(encoding="utf-8"))
    # The record holds the generated rules next to the declaration that generated them.
    assert record["criteria"]["rules"]
    assert set(GENERATED_CRITERIA[case]) <= set(record)
    return tmp_path, run_id, run_dir, case


def _http(url: str, method: str = "GET", headers: dict[str, str] | None = None):
    data = b"{}" if method == "POST" else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Accept": "application/json",
        **({"Content-Type": "application/json"} if data is not None else {}),
        **(headers or {}),
    })
    try:
        with _OPENER.open(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


# --------------------------------------------------------------------------- binding
def test_ui_run_binds_its_effective_record_without_secrets(crashed_ui) -> None:
    """3.6: the store is bound to the digest of the record bytes; the one-time key is in
    neither the record nor the store's metadata."""
    _root, run_id, run_dir = crashed_ui
    record = (run_dir / "experiment.effective.json").read_bytes()
    assert ui.UI_SECRET.encode() not in record
    assert json.loads(record)["run_id"] == run_id
    store = run_dir / "private" / STORE_NAME
    with closing(sqlite3.connect(f"file:{store}?mode=ro", uri=True)) as db:
        (bound,) = db.execute("SELECT effective_sha256 FROM checkpoint_meta").fetchone()
    assert bound == hashlib.sha256(record).hexdigest()
    for path in run_dir.rglob("*"):
        if path.is_file():
            assert ui.UI_SECRET.encode() not in path.read_bytes(), path


# --------------------------------------------------------------------------- admission
def test_preflight_writes_nothing_and_recover_continues_from_last_commit(crashed_ui) -> None:
    root, run_id, run_dir = crashed_ui
    model = ui.Model()
    service = ui.service(root, model)
    try:
        with UiJobServer(service, port=0) as server:
            before = _tree(run_dir)
            status, check = _http(f"{server.url}/runs/{run_id}/recovery")
            assert status == 200
            assert check["state"] == "available" and check["recoverable"] is True
            assert (check["checkpoint_round"], check["resume_round"]) == (1, 3)
            assert check["interrupted_intents"] == 1
            assert _tree(run_dir) == before  # G6, AT-24

            status, snap = _http(f"{server.url}/runs/{run_id}/recover", "POST")
            assert status == 202, snap
            assert snap["run_id"] == run_id and snap["is_terminal"] is False

            # A second attempt while the recovered run is live (AT-07).
            status, again = _http(f"{server.url}/runs/{run_id}/recover", "POST")
            assert (status, again["error"]["code"]) == (409, "run_active")

            result = service.wait_run(run_id, 60)
            assert result is not None and result.status.value == "completed"
            # Round 1 was committed; round 2 was in flight. The new process plans round 3.
            assert model.planner_rounds == [3]
            events = _events(run_dir)
            assert events.count("run_recovered") == 1
            assert events.index("run_recovered") < len(events) - events[::-1].index(
                "engine_run_finished"
            ) - 1
            assert not (run_dir / "private" / STORE_NAME).exists()

            after = _tree(run_dir)
            status, check = _http(f"{server.url}/runs/{run_id}/recovery")
            assert (status, check["state"], check["code"]) == (200, "unavailable", "run_settled")
            status, refused = _http(f"{server.url}/runs/{run_id}/recover", "POST")
            assert (status, refused["error"]["code"]) == (409, "run_settled")
            assert _tree(run_dir) == after
    finally:
        service.close()


def _hold(run_dir: Path, _run_id: str) -> int:
    import fcntl

    fd = os.open(run_dir / ".run.lock", os.O_RDWR)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return fd


def _tamper_record(run_dir: Path, _run_id: str) -> None:
    path = run_dir / "experiment.effective.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["objective"] = "Something else on {base_url}."
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _symlink_record(run_dir: Path, _run_id: str) -> None:
    path = run_dir / "experiment.effective.json"
    target = run_dir.parent / "elsewhere.json"
    target.write_bytes(path.read_bytes())
    path.unlink()
    path.symlink_to(target)


REFUSALS = {
    # 5.4 row 3: another process holds the writer lock.
    "run_active": _hold,
    # Row 4: the archive settled.
    "run_settled": lambda d, r: _append_event(d, r, "engine_run_finished", round_index=2),
    # Row 6: one recovery per run.
    "recovery_limit_reached": lambda d, r: _append_event(d, r, "run_recovered", round_index=0),
    # Row 9.
    "checkpoint_missing": lambda d, _r: (d / "private" / STORE_NAME).unlink(),
    # Row 15: the record is not the one the store was bound to.
    "checkpoint_spec_mismatch": _tamper_record,
    "checkpoint_spec_mismatch/symlink": _symlink_record,
    "checkpoint_spec_mismatch/missing": lambda d, _r: (d / "experiment.effective.json").unlink(),
}


@pytest.mark.parametrize("case", sorted(REFUSALS))
def test_refusals_answer_the_same_code_and_write_nothing(crashed_ui, case: str) -> None:
    """AT-24: the GET answers the code the POST refuses with; neither changes a file."""
    root, run_id, run_dir = crashed_ui
    held = REFUSALS[case](run_dir, run_id)
    code = case.split("/")[0]
    model = ui.Model()
    service = ui.service(root, model)
    try:
        before = _tree(run_dir)
        check = service.recovery_status(ui.OWNER, run_id)
        assert (check["state"], check["recoverable"], check["code"]) == (
            "unavailable", False, code
        )
        with pytest.raises(UiJobApiError) as refused:
            service.recover_run(ui.OWNER, run_id)
        assert (refused.value.status, refused.value.code) == (409, code)
        assert _tree(run_dir) == before
        assert model.planner_rounds == []
    finally:
        service.close()
        if isinstance(held, int):
            os.close(held)


def test_unknown_run_and_other_owner_are_refused_first(crashed_ui) -> None:
    root, run_id, run_dir = crashed_ui
    service = ui.service(root, ui.Model())
    try:
        before = _tree(run_dir)
        # Row 1: an unknown run is 404; another owner's run is 403 (audited by the service).
        for owner, rid, expected in (
            ("local", "never-ran", (404, "run_not_found")),
            ("mallory", run_id, (403, "forbidden")),
        ):
            for call in (service.recovery_status, service.recover_run):
                with pytest.raises(UiJobApiError) as info:
                    call(owner, rid)
                assert (info.value.status, info.value.code) == expected
        with UiJobServer(service, port=0) as server:
            assert _http(f"{server.url}/runs/never-ran/recovery")[0] == 404
            assert _http(f"{server.url}/runs/never-ran/recover", "POST")[0] == 404
        assert _tree(run_dir) == before
    finally:
        service.close()


def test_resume_keeps_its_pause_meaning_for_an_interrupted_run(crashed_ui) -> None:
    """AT-07: `/resume` does not recover; it still refuses a run this service does not run."""
    root, run_id, run_dir = crashed_ui
    service = ui.service(root, ui.Model())
    try:
        before = _tree(run_dir)
        with pytest.raises(UiJobApiError) as info:
            service.resume_run(ui.OWNER, run_id)
        assert (info.value.status, info.value.code) == (409, "run_not_active")
        assert _tree(run_dir) == before
        assert service.recovery_status(ui.OWNER, run_id)["state"] == "available"
    finally:
        service.close()


def test_cli_run_is_refused_over_http(tmp_path: Path) -> None:
    """Row 1: the jobs server never recovers a CLI run, before any file is opened."""
    from base_harness import run_plan
    from tests.test_ui_cli_runs import _service
    from tests.test_ui_existing_jobs import _write_cli_job

    model = ui.Model()
    cfg = run_plan.load_experiment(_write_cli_job(tmp_path / "experiments", name="enh06-cli"))
    result = run_plan.run_experiment(
        cfg, model=model.client(), out_dir=tmp_path / "runs", capture_model_exchanges=False,
    )
    run_dir = Path(result.run_dir)
    before = _tree(run_dir)
    service = _service(tmp_path, cli_runs_dir=tmp_path / "runs")
    try:
        with UiJobServer(service, port=0) as server:
            status, check = _http(f"{server.url}/runs/{result.run_id}/recovery")
            assert (status, check["state"], check["code"]) == (
                200, "unavailable", "cli_run_read_only"
            )
            status, refused = _http(f"{server.url}/runs/{result.run_id}/recover", "POST")
            assert (status, refused["error"]["code"]) == (409, "cli_run_read_only")
    finally:
        service.close()
    assert _tree(run_dir) == before


# --------------------------------------------------------------------------- server/api.py
@pytest.fixture
def crashed_manager_run(tmp_path: Path) -> Path:
    from tests import enh06_scenario as scenario

    _crash(tmp_path, Path(scenario.__file__))
    return tmp_path


def test_local_run_server_recovery_routes(crashed_manager_run: Path) -> None:
    from base_harness.server.api import LocalRunServer, ServerConfig
    from tests import enh06_scenario as scenario

    root = crashed_manager_run
    run_dir = root / scenario.RUN_ID

    def loader(run_id: str):
        if run_id != scenario.RUN_ID:
            raise LookupError(run_id)
        return scenario.spec(), scenario.BINDING

    model = scenario.Model()
    harness = scenario.build_harness(root, model=model)
    manager = harness.create_manager()
    try:
        with LocalRunServer(
            manager, ServerConfig(host="127.0.0.1", port=0), recovery_loader=loader
        ) as server:
            base = f"{server.url}/runs"
            before = _tree(run_dir)
            status, check = _http(f"{base}/{scenario.RUN_ID}/recovery")
            assert (status, check["state"], check["resume_round"]) == (200, "available", 3)
            assert _tree(run_dir) == before
            assert _http(f"{base}/never-ran/recovery")[0] == 404
            # The same cross-site guard as /pause, /resume and /cancel.
            status, body = _http(
                f"{base}/{scenario.RUN_ID}/recover", "POST",
                headers={"Sec-Fetch-Site": "cross-site"},
            )
            assert (status, body["error"]["code"]) == (403, "cross_origin_forbidden")
            assert _tree(run_dir) == before

            status, snap = _http(f"{base}/{scenario.RUN_ID}/recover", "POST")
            assert status == 202, snap
            status, again = _http(f"{base}/{scenario.RUN_ID}/recover", "POST")
            assert (status, again["error"]["code"]) == (409, "run_active")
            deadline = time.monotonic() + 60
            while manager.get_result(scenario.RUN_ID) is None:
                assert time.monotonic() < deadline
                time.sleep(0.05)
            assert model.planner_rounds == [3]
    finally:
        manager.shutdown(wait=True)
        harness.close()


def test_local_run_server_without_loader_has_nothing_to_recover(tmp_path: Path) -> None:
    """A library server serves hand-built specs, which have no store: unknown runs are 404."""
    from base_harness.server.api import LocalRunServer, ServerConfig
    from tests import enh06_scenario as scenario

    harness = scenario.build_harness(tmp_path)
    manager = harness.create_manager()
    try:
        with LocalRunServer(manager, ServerConfig(host="127.0.0.1", port=0)) as server:
            assert _http(f"{server.url}/runs/never-ran/recovery")[0] == 404
            assert _http(f"{server.url}/runs/never-ran/recover", "POST")[0] == 404
    finally:
        manager.shutdown(wait=True)
        harness.close()


# --------------------------------------------------------------------------- generated criteria
def test_generated_criteria_run_recovers_and_completes(crashed_generated) -> None:
    """P1 (sol62): a valid checkpoint of a job with `auto_criteria` or `coverage_checks` is
    available and recovers; the rebuild regenerates the criteria the start generated."""
    root, run_id, run_dir, _case = crashed_generated
    model = ui.Model()
    service = ui.service(root, model)
    try:
        with UiJobServer(service, port=0) as server:
            before = _tree(run_dir)
            status, check = _http(f"{server.url}/runs/{run_id}/recovery")
            assert status == 200, check
            assert (check["state"], check["recoverable"]) == ("available", True), check
            assert (check["checkpoint_round"], check["resume_round"]) == (1, 3)
            assert _tree(run_dir) == before

            status, snap = _http(f"{server.url}/runs/{run_id}/recover", "POST")
            assert status == 202, snap
            result = service.wait_run(run_id, 60)
            assert result is not None and result.status.value == "completed"
            # Resumed at round 3; the coverage gate may hold the run open for one more round.
            assert model.planner_rounds[0] == 3 and min(model.planner_rounds) == 3
            assert _events(run_dir).count("run_recovered") == 1
            assert not (run_dir / "private" / STORE_NAME).exists()
    finally:
        service.close()


def _tamper_criteria(path: Path) -> None:
    """Change one serialized rule; the record is otherwise a valid UI record."""
    data = json.loads(path.read_text(encoding="utf-8"))
    rules = data["criteria"]["rules"]
    rules[0]["required"] = not rules[0]["required"]
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _drop_criteria(path: Path) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    del data["criteria"]
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


@pytest.mark.parametrize("tamper", [_tamper_criteria, _drop_criteria], ids=["changed", "dropped"])
def test_tampered_generated_criteria_are_still_refused(crashed_generated, tamper) -> None:
    """The rebuild drops generated rules only to regenerate them: a changed or removed
    `criteria` in the record still refuses, and nothing in the run directory changes."""
    root, run_id, run_dir, _case = crashed_generated
    tamper(run_dir / "experiment.effective.json")
    model = ui.Model()
    service = ui.service(root, model)
    try:
        before = _tree(run_dir)
        check = service.recovery_status(ui.OWNER, run_id)
        assert (check["state"], check["recoverable"]) == ("unavailable", False)
        assert check["code"] in {"checkpoint_spec_mismatch", "checkpoint_criteria_mismatch"}
        with pytest.raises(UiJobApiError) as refused:
            service.recover_run(ui.OWNER, run_id)
        assert (refused.value.status, refused.value.code) == (409, check["code"])
        assert _tree(run_dir) == before
        assert model.planner_rounds == []
    finally:
        service.close()
