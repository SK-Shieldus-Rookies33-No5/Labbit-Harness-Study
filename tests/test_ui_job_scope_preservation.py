"""UI job editor: coverage scope preservation and concurrent-edit safety (spec 9.1-9.2, 12.6).

Every case reads the STORED file: a sheet-payload unit test alone cannot prove a round trip.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from base_harness import ui_jobs
from base_harness.run_plan import load_experiment
from base_harness.settlement import canonical, coverage_scope_attempt
from base_harness.ui_jobs import UiJobApiError, UiJobServer, UiJobService
from tests.test_ui_existing_jobs import _http_json, _ScriptedModel

TARGET = {"base_url": "http://127.0.0.1:18080/", "allowed_hosts": ["127.0.0.1:18080"]}
BOLA = {"bola": {"methods": ["GET"]}}
SQLI_A = {
    "sqli": {
        "locations": ["query"],
        "verifiers": ["sqli_verify"],
        "targets": [
            {"method": "GET", "path": "/api/catalog/branches/items", "parameters": ["category"]}
        ],
    }
}
SQLI_B = {
    "sqli": {
        "locations": ["query"],
        "verifiers": ["sqli_verify"],
        "targets": [{"method": "GET", "path": "/api/orders/search", "parameters": ["q"]}],
    }
}
SQLI_HOME = {
    "sqli": {
        "locations": ["query"],
        "verifiers": ["sqli_verify"],
        "targets": [{"method": "GET", "path": "/home/x/sample", "parameters": ["id"]}],
    }
}
BASE = {"name": "scope-job", "objective": "Audit {base_url}/", "target": TARGET}


def _body(**extra: Any) -> dict[str, Any]:
    return {**copy.deepcopy(BASE), **extra}


@contextmanager
def _server(tmp_path: Path) -> Iterator[tuple[UiJobService, UiJobServer]]:
    svc = UiJobService(
        experiments_dir=tmp_path / "experiments",
        providers_dir=tmp_path / "providers",
        out_dir=tmp_path / "runs",
        model_factory=lambda _cfg: _ScriptedModel(),
    )
    try:
        with UiJobServer(svc, port=0) as srv:
            yield svc, srv
    finally:
        svc.close()


def _path(tmp_path: Path, job: str) -> Path:
    return tmp_path / "experiments" / f"{job}.json"


def _create(srv: UiJobServer, job: str, **extra: Any) -> dict[str, Any]:
    status, out = _http_json(
        f"{srv.url}/jobs", method="POST", body={"job_id": job, **_body(**extra)}
    )
    assert status == 201, out
    return out


def _put(srv: UiJobServer, job: str, **extra: Any) -> tuple[int, dict[str, Any]]:
    return _http_json(f"{srv.url}/jobs/{job}", method="PUT", body=_body(**extra))


def _stored(tmp_path: Path, job: str) -> dict[str, Any]:
    return json.loads(_path(tmp_path, job).read_text(encoding="utf-8"))


def _scope(tmp_path: Path, job: str) -> tuple[str | None, str | None]:
    """Canonical scope text and the receipt attempt hash the engine would pin."""
    checks = load_experiment(_path(tmp_path, job)).coverage_checks
    if checks is None:
        return None, None
    text = canonical(checks)
    return text, coverage_scope_attempt(text)


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_xss_browser_update_preserves_omitted_scope_and_requires_explicit_clear(
    tmp_path: Path,
) -> None:
    target = {
        "base_url": "https://bank.example/",
        "allowed_hosts": ["bank.example"],
    }
    browser = {
        "enabled": True,
        "repeat_safe_get_confirmed": True,
        "target_urls": ["https://bank.example/"],
    }
    with _server(tmp_path) as (_svc, srv):
        _create(
            srv, "xss", target=target,
            worker_profiles=["xss_proof"], xss_browser=browser,
        )
        status, result = _put(
            srv, "xss", target=target, objective="Updated {base_url}/",
        )
        assert status == 200, result
        assert _stored(tmp_path, "xss")["xss_browser"] == browser

        before = _path(tmp_path, "xss").read_bytes()
        status, result = _put(
            srv, "xss", target=target, worker_profiles=["general"],
        )
        assert status == 400, result
        assert _path(tmp_path, "xss").read_bytes() == before

        status, result = _put(
            srv, "xss", target=target,
            worker_profiles=["general"], xss_browser=None,
        )
        assert status == 200, result
        assert "xss_browser" not in _stored(tmp_path, "xss")


# --------------------------------------------------------------------------- U1..U8


def test_u1_unrelated_edit_without_coverage_key_keeps_declaration(tmp_path: Path) -> None:
    with _server(tmp_path) as (_svc, srv):
        _create(srv, "j", coverage_checks=SQLI_A)
        before = (_stored(tmp_path, "j")["coverage_checks"], _scope(tmp_path, "j"))
        status, out = _put(srv, "j", objective="Changed {base_url}/")
        assert status == 200, out
        assert _stored(tmp_path, "j")["objective"] == "Changed {base_url}/"
        assert (_stored(tmp_path, "j")["coverage_checks"], _scope(tmp_path, "j")) == before


def test_u2_enable_bola_keeps_sqli_and_hash_is_of_the_whole_scope(tmp_path: Path) -> None:
    with _server(tmp_path) as (_svc, srv):
        _create(srv, "j", coverage_checks=SQLI_A)
        _create(srv, "both", coverage_checks={**SQLI_A, **BOLA})
        status, out = _put(srv, "j", coverage_checks=BOLA)
        assert status == 200, out
        assert _stored(tmp_path, "j")["coverage_checks"] == {**SQLI_A, **BOLA}
        assert _scope(tmp_path, "j") == _scope(tmp_path, "both")


def test_u3_disable_bola_leaves_sqli_with_the_sqli_only_hash(tmp_path: Path) -> None:
    with _server(tmp_path) as (_svc, srv):
        _create(srv, "only", coverage_checks=SQLI_A)
        _create(srv, "mixed", coverage_checks={**SQLI_A, **BOLA})
        status, out = _put(srv, "mixed", coverage_checks={"bola": None})
        assert status == 200, out
        assert _stored(tmp_path, "mixed")["coverage_checks"] == SQLI_A
        assert _scope(tmp_path, "mixed") == _scope(tmp_path, "only")


def test_u4_unrelated_edit_keeps_mixed_declaration(tmp_path: Path) -> None:
    with _server(tmp_path) as (_svc, srv):
        _create(srv, "j", coverage_checks={**SQLI_A, **BOLA})
        before = (_stored(tmp_path, "j")["coverage_checks"], _scope(tmp_path, "j"))
        status, out = _put(srv, "j", objective="Other {base_url}/")
        assert status == 200, out
        assert (_stored(tmp_path, "j")["coverage_checks"], _scope(tmp_path, "j")) == before


def test_u5_masked_summary_path_does_not_change_stored_path(tmp_path: Path) -> None:
    with _server(tmp_path) as (_svc, srv):
        _create(srv, "j", coverage_checks=SQLI_HOME)
        status, got = _http_json(f"{srv.url}/jobs/j")
        assert status == 200
        assert "[path]" in json.dumps(got["coverage_checks"])  # the summary is masked
        before = _stored(tmp_path, "j")["coverage_checks"]
        status, out = _put(srv, "j", objective="Unrelated {base_url}/")
        assert status == 200, out
        stored = _stored(tmp_path, "j")["coverage_checks"]
        assert stored == before
        assert stored["sqli"]["targets"][0]["path"] == "/home/x/sample"


def test_u6_echoing_the_masked_summary_back_is_rejected(tmp_path: Path) -> None:
    with _server(tmp_path) as (_svc, srv):
        _create(srv, "j", coverage_checks=SQLI_HOME)
        _status, got = _http_json(f"{srv.url}/jobs/j")
        raw = _path(tmp_path, "j").read_bytes()
        status, out = _put(srv, "j", coverage_checks=got["coverage_checks"])
        assert status == 400 and out["error"]["code"] == "invalid_job_config", out
        assert _path(tmp_path, "j").read_bytes() == raw


@pytest.mark.parametrize("marker", ("[path]", "[PATH]", "[Masked]", "[redacted]", "x[ReDaCtEd]y"))
def test_masked_marker_is_rejected_anywhere_in_merged_checks(marker: str) -> None:
    for payload in (
        {"coverage_checks": {"future": {"a": [marker]}}},
        {"coverage_checks": {"future": {marker: 1}}},
    ):
        with pytest.raises(UiJobApiError) as err:
            ui_jobs._merge_coverage_checks(payload, {}, create_only=False)
        assert (err.value.status, err.value.code) == (400, "invalid_job_config")
    with pytest.raises(UiJobApiError):
        ui_jobs._merge_coverage_checks(
            {"coverage_checks": {"future": {"a": marker}}}, None, create_only=True
        )
    # A masked marker already in the stored value is rejected too (nothing re-saves it).
    with pytest.raises(UiJobApiError):
        ui_jobs._merge_coverage_checks(
            {}, {"coverage_checks": {"future": {"a": marker}}}, create_only=False
        )
    # Unmasked strings pass, and unmentioned checks keep the RAW stored value.
    present, value = ui_jobs._merge_coverage_checks(
        {"coverage_checks": {"new": {"k": "v"}}},
        {"coverage_checks": {"old": {"p": "/home/x"}}},
        create_only=False,
    )
    assert present and value == {"old": {"p": "/home/x"}, "new": {"k": "v"}}


def test_merge_semantics_absent_null_object_and_create(tmp_path: Path) -> None:
    raw = {"coverage_checks": {"a": {"x": 1}, "b": {"y": 2}}}
    merge = ui_jobs._merge_coverage_checks
    assert merge({}, raw, create_only=False) == (True, raw["coverage_checks"])
    assert merge({"coverage_checks": None}, raw, create_only=False) == (False, None)
    assert merge({"coverage_checks": {}}, raw, create_only=False) == (True, raw["coverage_checks"])
    assert merge({"coverage_checks": {"a": {"x": 9}}}, raw, create_only=False) == (
        True, {"a": {"x": 9}, "b": {"y": 2}},
    )
    assert merge({"coverage_checks": {"a": None}}, raw, create_only=False) == (
        True, {"b": {"y": 2}},
    )
    assert merge({"coverage_checks": {"a": None, "b": None}}, raw, create_only=False) == (
        False, {},
    )
    assert merge({}, {}, create_only=False) == (False, None)
    assert merge({"coverage_checks": {"a": 1}}, {"x": 1}, create_only=True) == (True, {"a": 1})
    assert merge({}, raw, create_only=True) == (False, None)
    with pytest.raises(UiJobApiError):
        merge({"coverage_checks": [1]}, raw, create_only=False)


def test_removing_the_last_check_drops_the_key(tmp_path: Path) -> None:
    with _server(tmp_path) as (_svc, srv):
        _create(srv, "j", coverage_checks=BOLA)
        status, out = _put(srv, "j", coverage_checks={"bola": None})
        assert status == 200, out
        assert "coverage_checks" not in _stored(tmp_path, "j")
        assert out["coverage_checks"] is None


def test_unreadable_stored_file_is_422_when_scope_must_be_merged(tmp_path: Path) -> None:
    with _server(tmp_path) as (_svc, srv):
        _create(srv, "j", coverage_checks=BOLA)
        _path(tmp_path, "j").write_text("{not json", encoding="utf-8")
        status, out = _put(srv, "j", objective="x {base_url}/")
        assert status == 422 and out["error"]["code"] == "invalid_job_config"
        assert _path(tmp_path, "j").read_text() == "{not json"
        status, out = _put(srv, "j", coverage_checks=None)  # explicit delete may repair it
        assert status == 200, out


def test_u7_preserved_declaration_still_conflicts_with_other_settings(tmp_path: Path) -> None:
    sqlmap = tmp_path / ".local-tools" / "sqlmap" / "sqlmap.py"
    sqlmap.parent.mkdir(parents=True)
    sqlmap.write_text("# stub\n", encoding="utf-8")
    scan = {
        "sqlmap_sqli_scan": {
            "approval_url": "http://127.0.0.1:18080/api/approve",
            "methods": ["GET"],
        }
    }
    cases = {
        "auto_criteria": {"auto_criteria": True},
        "sqlmap": {"private_tools": scan},
        "profiles": {"worker_profiles": ["general"]},
    }
    with _server(tmp_path) as (_svc, srv):
        for label, extra in cases.items():
            job = f"u7-{label}"
            _create(srv, job, coverage_checks=SQLI_A)
            raw = _path(tmp_path, job).read_bytes()
            status, out = _put(srv, job, **extra)  # coverage_checks key absent
            assert status == 400 and out["error"]["code"] == "invalid_job_config", (label, out)
            assert _path(tmp_path, job).read_bytes() == raw
            assert _stored(tmp_path, job)["coverage_checks"] == SQLI_A
        # The accepted counterpart: dropping the declaration explicitly makes them valid.
        status, out = _put(srv, "u7-auto_criteria", auto_criteria=True, coverage_checks=None)
        assert status == 200, out
        assert "coverage_checks" not in _stored(tmp_path, "u7-auto_criteria")
        status, out = _put(
            srv, "u7-profiles", worker_profiles=["general", "sqli_proof"]
        )
        assert status == 200, out
        assert _stored(tmp_path, "u7-profiles")["coverage_checks"] == SQLI_A


def test_u8_null_deletes_the_whole_declaration_only_when_explicit(tmp_path: Path) -> None:
    with _server(tmp_path) as (_svc, srv):
        _create(srv, "j", coverage_checks={**SQLI_A, **BOLA})
        status, out = _put(srv, "j", coverage_checks=None)
        assert status == 200, out
        assert "coverage_checks" not in _stored(tmp_path, "j")


def test_create_path_is_unchanged_payload_value_is_the_declaration(tmp_path: Path) -> None:
    with _server(tmp_path) as (_svc, srv):
        out = _create(srv, "j", coverage_checks={**SQLI_A, **BOLA})
        assert _stored(tmp_path, "j")["coverage_checks"] == {**SQLI_A, **BOLA}
        assert set(out["coverage_checks"]) == {"bola", "sqli"}
        status, bad = _http_json(
            f"{srv.url}/jobs",
            method="POST",
            body={"job_id": "bad", **_body(coverage_checks={"sqli": {"targets": ["[PATH]"]}})},
        )
        assert status == 400 and bad["error"]["code"] == "invalid_job_config"
        assert not _path(tmp_path, "bad").exists()


def test_edited_job_derives_the_same_criteria_and_approval_as_a_fresh_declaration(
    tmp_path: Path,
) -> None:
    from base_harness.run_plan import (
        COVERAGE_CHECKS_APPROVAL,
        apply_coverage_checks,
        auto_criteria_approval,
        coverage_metadata,
    )

    with _server(tmp_path) as (_svc, srv):
        _create(srv, "fresh", coverage_checks={**SQLI_A, **BOLA})
        _create(srv, "edited", coverage_checks=SQLI_A)
        _put(srv, "edited", objective="Edit {base_url}/", coverage_checks=BOLA)
        derived = []
        for job in ("fresh", "edited"):
            cfg = load_experiment(_path(tmp_path, job))
            applied = apply_coverage_checks(cfg)
            attempts = sorted(
                (rule.artifact, rule.producer, rule.attempts) for rule in applied.criteria.rules
            )
            derived.append(
                (attempts, coverage_metadata(cfg), auto_criteria_approval(cfg, False))
            )
        assert derived[0] == derived[1]
        assert derived[1][2] == COVERAGE_CHECKS_APPROVAL
        attempt = _scope(tmp_path, "edited")[1]
        assert {a for _n, _p, atts in derived[1][0] for a in atts} == {attempt}
        assert [name for name, _p, _a in derived[1][0]] == ["coverage_bola", "coverage_sqli"]


# ------------------------------------------------------------------ revision / locks


def test_get_revision_is_sha256_of_stored_bytes_and_update_response_matches(tmp_path: Path) -> None:
    with _server(tmp_path) as (_svc, srv):
        created = _create(srv, "j", coverage_checks=BOLA)
        _status, got = _http_json(f"{srv.url}/jobs/j")
        assert got["revision"] == _sha(_path(tmp_path, "j")) == created["revision"]
        status, out = _put(srv, "j", objective="v2 {base_url}/", expected_revision=got["revision"])
        assert status == 200, out
        assert out["revision"] == _sha(_path(tmp_path, "j")) != got["revision"]
        _status, again = _http_json(f"{srv.url}/jobs/j")
        assert again["revision"] == out["revision"]
        assert _http_json(f"{srv.url}/jobs")[1]["jobs"][0]["revision"] == out["revision"]


@pytest.mark.parametrize("bad", ("abc", 5, "G" * 64, ""))
def test_expected_revision_must_be_a_sha256_digest(tmp_path: Path, bad: Any) -> None:
    with _server(tmp_path) as (_svc, srv):
        _create(srv, "j")
        raw = _path(tmp_path, "j").read_bytes()
        status, out = _put(srv, "j", expected_revision=bad)
        assert status == 400 and out["error"]["code"] == "invalid_job_config"
        assert _path(tmp_path, "j").read_bytes() == raw
        status, out = _http_json(
            f"{srv.url}/jobs",
            method="POST",
            body={"job_id": "n", **_body(expected_revision="0" * 64)},
        )
        assert status == 400


def test_hand_edit_before_the_locked_check_is_a_conflict(tmp_path: Path) -> None:
    with _server(tmp_path) as (_svc, srv):
        _create(srv, "j", coverage_checks=BOLA)
        _status, got = _http_json(f"{srv.url}/jobs/j")
        doc = _stored(tmp_path, "j")
        doc["objective"] = "hand edited {base_url}/"
        _path(tmp_path, "j").write_text(json.dumps(doc), encoding="utf-8")
        raw = _path(tmp_path, "j").read_bytes()
        status, out = _put(srv, "j", expected_revision=got["revision"])
        assert status == 409 and out["error"]["code"] == "job_conflict", out
        assert _path(tmp_path, "j").read_bytes() == raw


def test_lock_file_is_private_and_never_listed(tmp_path: Path) -> None:
    with _server(tmp_path) as (_svc, srv):
        _create(srv, "j", coverage_checks=BOLA)
        lock = tmp_path / "experiments" / ".locks" / "j.lock"
        assert lock.is_file() and (lock.stat().st_mode & 0o777) == 0o600
        _status, listed = _http_json(f"{srv.url}/jobs")
        assert [item["job_id"] for item in listed["jobs"]] == ["j"]
        assert not list((tmp_path / "experiments").glob(".tmp-*"))


def _hold_lock(tmp_path: Path, job: str) -> int:
    import fcntl

    lock_dir = tmp_path / "experiments" / ".locks"
    lock_dir.mkdir(parents=True, exist_ok=True)
    fd = os.open(lock_dir / f"{job}.lock", os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def test_u13_lock_held_past_the_wait_bound_is_409_job_busy(tmp_path: Path) -> None:
    assert ui_jobs._JOB_LOCK_WAIT_S == 5.0
    with _server(tmp_path) as (svc, srv):
        _create(srv, "j", coverage_checks=BOLA)
        raw = _path(tmp_path, "j").read_bytes()
        fd = _hold_lock(tmp_path, "j")
        try:
            started = time.monotonic()
            with pytest.raises(UiJobApiError) as err:
                svc.update_job("j", _body(coverage_checks={"bola": None}))
            waited = time.monotonic() - started
            assert (err.value.status, err.value.code) == (409, "job_busy")
            assert 4.5 <= waited < 8
            assert _path(tmp_path, "j").read_bytes() == raw
        finally:
            os.close(fd)
        status, out = _put(srv, "j", coverage_checks={"bola": None})
        assert status == 200, out


def test_u13_http_job_busy_for_update_and_create_leaves_files_alone(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(ui_jobs, "_JOB_LOCK_WAIT_S", 0.3)
    with _server(tmp_path) as (_svc, srv):
        _create(srv, "j", coverage_checks=BOLA)
        raw = _path(tmp_path, "j").read_bytes()
        fd = _hold_lock(tmp_path, "j")
        fd_new = _hold_lock(tmp_path, "fresh")
        try:
            status, out = _put(srv, "j", coverage_checks={"bola": None})
            assert status == 409 and out["error"]["code"] == "job_busy", out
            assert _path(tmp_path, "j").read_bytes() == raw
            status, out = _http_json(
                f"{srv.url}/jobs", method="POST", body={"job_id": "fresh", **_body()}
            )
            assert status == 409 and out["error"]["code"] == "job_busy", out
            assert not _path(tmp_path, "fresh").exists()
        finally:
            os.close(fd)
            os.close(fd_new)


# --------------------------------------------------------- overlapping writers (U10-U12)


class _Overlap:
    """Make two requests meet just before load_experiment, as in a real overlap.

    Under the job lock the second writer cannot arrive, so the first one gives up waiting after
    a short bound; without the lock both arrive and both validate stale merges.
    """

    def __init__(self, monkeypatch) -> None:  # noqa: ANN001
        self.armed = False
        self.barrier = threading.Barrier(2)
        self.met = 0
        original = ui_jobs.load_experiment

        def gated(path):  # noqa: ANN001
            if self.armed:
                try:
                    self.barrier.wait(timeout=0.1)
                    self.met += 1
                except threading.BrokenBarrierError:
                    pass
            return original(path)

        monkeypatch.setattr(ui_jobs, "load_experiment", gated)

    def arm(self) -> None:
        self.barrier = threading.Barrier(2)
        self.armed = True

    def disarm(self) -> None:
        self.armed = False


def _race(first, second) -> tuple[Any, Any]:
    start = threading.Barrier(2)
    results: list[Any] = [None, None]

    def run(index: int, call) -> None:  # noqa: ANN001
        start.wait()
        results[index] = call()

    threads = [threading.Thread(target=run, args=(i, c)) for i, c in enumerate((first, second))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
        assert not thread.is_alive()
    return results[0], results[1]


def test_u10_overlapping_edits_of_distinct_checks_keep_both(tmp_path: Path, monkeypatch) -> None:
    overlap = _Overlap(monkeypatch)
    with _server(tmp_path) as (_svc, srv):
        _create(srv, "expected", coverage_checks={**BOLA, **SQLI_B})
        want = (_stored(tmp_path, "expected")["coverage_checks"], _scope(tmp_path, "expected"))
        for i in range(100):
            job = f"race{i}"
            overlap.disarm()
            _create(srv, job, coverage_checks=SQLI_A)
            overlap.arm()
            a, b = _race(
                lambda job=job: _put(srv, job, coverage_checks=BOLA),
                lambda job=job: _put(srv, job, coverage_checks=SQLI_B),
            )
            assert a[0] == 200 and b[0] == 200, (i, a, b)
            got = (_stored(tmp_path, job)["coverage_checks"], _scope(tmp_path, job))
            assert got == want, i
            assert _scope(tmp_path, job)[0] == _scope(tmp_path, "expected")[0]


def test_u11_same_revision_two_writers_exactly_one_wins(tmp_path: Path, monkeypatch) -> None:
    overlap = _Overlap(monkeypatch)
    with _server(tmp_path) as (_svc, srv):
        for i in range(25):
            job = f"rev{i}"
            overlap.disarm()
            _create(srv, job, coverage_checks=SQLI_A)
            revision = _http_json(f"{srv.url}/jobs/{job}")[1]["revision"]
            overlap.arm()
            a, b = _race(
                lambda job=job, rv=revision: _put(
                    srv, job, coverage_checks=BOLA, expected_revision=rv
                ),
                lambda job=job, rv=revision: _put(
                    srv, job, coverage_checks=SQLI_B, expected_revision=rv
                ),
            )
            codes = sorted((a[0], b[0]))
            assert codes == [200, 409], (i, a, b)
            winner, loser, change = (a, b, "bola") if a[0] == 200 else (b, a, "sqli_b")
            assert loser[1]["error"]["code"] == "job_conflict"
            stored = _stored(tmp_path, job)["coverage_checks"]
            if change == "bola":
                assert stored == {**SQLI_A, **BOLA}
            else:
                assert stored == SQLI_B
            assert winner[1]["revision"] == _sha(_path(tmp_path, job))


def test_u12_unrelated_edit_overlapping_bola_removal_does_not_revive_it(
    tmp_path: Path, monkeypatch
) -> None:
    overlap = _Overlap(monkeypatch)
    with _server(tmp_path) as (_svc, srv):
        for i in range(25):
            job = f"ctl{i}"
            overlap.disarm()
            _create(srv, job, coverage_checks={**SQLI_A, **BOLA})
            overlap.arm()
            a, b = _race(
                lambda job=job: _put(srv, job, objective="Budget edit {base_url}/"),
                lambda job=job: _put(srv, job, coverage_checks={"bola": None}),
            )
            assert a[0] == 200 and b[0] == 200, (i, a, b)
            stored = _stored(tmp_path, job)
            assert stored["coverage_checks"] == SQLI_A
            # Non-coverage keys are still whole-document last-writer-wins (out of scope, 9.2-5).
            assert stored["objective"] in {"Budget edit {base_url}/", BASE["objective"]}
        overlap.disarm()
        _create(srv, "ctlrev", coverage_checks={**SQLI_A, **BOLA})
        revision = _http_json(f"{srv.url}/jobs/ctlrev")[1]["revision"]
        overlap.arm()
        a, b = _race(
            lambda: _put(srv, "ctlrev", objective="E {base_url}/", expected_revision=revision),
            lambda: _put(srv, "ctlrev", coverage_checks={"bola": None}, expected_revision=revision),
        )
        assert sorted((a[0], b[0])) == [200, 409]


# --------------------------------------- GET snapshot consistency (Astra rev-3 P1)


def test_get_overlapping_a_write_pairs_content_and_token_from_one_snapshot(
    tmp_path: Path, monkeypatch
) -> None:
    with _server(tmp_path) as (svc, srv):
        _create(srv, "j")
        old_hash = _sha(_path(tmp_path, "j"))
        fired: list[int] = []
        original = ui_jobs._validate_experiment

        def writer_between_read_and_build(source, data):  # noqa: ANN001
            if not fired:
                fired.append(1)  # a write lands after the bytes were read, before the build
                svc.update_job("j", _body(coverage_checks=BOLA))
            return original(source, data)

        monkeypatch.setattr(ui_jobs, "_validate_experiment", writer_between_read_and_build)
        status, got = _http_json(f"{srv.url}/jobs/j")
        monkeypatch.undo()
        assert status == 200 and fired
        new_hash = _sha(_path(tmp_path, "j"))
        assert new_hash != old_hash
        # Content and token come from the same (old) snapshot: no BOLA shown, old token.
        assert got["coverage_checks"] is None
        assert got["revision"] == old_hash
        # Submitting the returned form with its token is refused, not silently applied.
        form = {k: got[k] for k in ("name", "objective", "target")}
        status, out = _http_json(
            f"{srv.url}/jobs/j",
            method="PUT",
            body={**form, "expected_revision": got["revision"]},
        )
        assert status == 409 and out["error"]["code"] == "job_conflict", out
        assert _stored(tmp_path, "j")["coverage_checks"] == BOLA
        # A fresh read is consistent and submits fine.
        status, fresh = _http_json(f"{srv.url}/jobs/j")
        assert fresh["revision"] == new_hash and set(fresh["coverage_checks"]) == {"bola"}
        status, out = _http_json(
            f"{srv.url}/jobs/j",
            method="PUT",
            body={**form, "expected_revision": fresh["revision"]},
        )
        assert status == 200, out
