import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

import pytest
from test_approval_publication_roundtrip import _build_public_copies
from test_run_db_cli import snapshot as file_snapshot

from base_harness.report import assessment_input_audit as audit
from base_harness.report import assessment_source_store as store
from base_harness.report.assessment_source import AssessmentSourceError, read_assessment_source

_KEY = "fixed-import"


@pytest.fixture(scope="module")
def copies(tmp_path_factory):
    return _build_public_copies(tmp_path_factory.mktemp("freeze-origin"))


def _hash(data):
    return hashlib.sha256(data).hexdigest()


def _slot(private, key=_KEY):
    return private / f"assessment-source-{_hash(key.encode())}"


def _inputs(tmp_path, origin, run, revision=1):
    source = tmp_path / "original.db"
    shutil.copyfile(origin, source)
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    args = {
        "key": _KEY, "run_id": run, "revision": revision,
        "expected_sha256": _hash(source.read_bytes()),
    }
    return source, private, args


@pytest.mark.parametrize("copy_index", [0, 1], ids=["closed", "backup"])
def test_freeze_exact_bytes_and_replay_without_the_original(tmp_path, copies, copy_index):
    paths, first, correction, _ = copies
    original, private, args = _inputs(tmp_path, paths[copy_index], first.run)
    original_bytes = original.read_bytes()
    before = file_snapshot(tmp_path)
    fixed = store.freeze_assessment_source(original, private, **args)
    assert fixed.path.read_bytes() == original_bytes
    assert fixed.source == read_assessment_source(
        fixed.path, **{key: value for key, value in args.items() if key != "key"},
    )
    assert (fixed.source.revision, fixed.source.decision_id, fixed.source.snapshot_sha256) == (
        1, correction.decision_id, _hash(original_bytes),
    )
    assert (fixed.source.status, fixed.source.unfinished, fixed.source.objective_outcome) == (
        "completed", (), "incomplete",
    )
    assert stat.S_IMODE(fixed.path.parent.stat().st_mode) == 0o700
    assert {stat.S_IMODE(path.stat().st_mode) for path in fixed.path.parent.iterdir()} == {0o400}
    assert file_snapshot(tmp_path) == before

    earlier = store.freeze_assessment_source(original, private, **(args | {
        "key": "first-registration", "revision": 0,
    }))
    assert earlier.source.decision_id == first.decision_id
    assert earlier.source.objective_outcome == "achieved"
    assert earlier.path.read_bytes() == original_bytes

    original.unlink()
    restored = tmp_path / "separate-restore"
    shutil.copytree(private, restored)
    shutil.rmtree(private)
    before_restore = file_snapshot(restored / fixed.path.parent.name)
    replayed = store.freeze_assessment_source(original, restored, **args)
    assert replayed.source == fixed.source
    assert replayed.path.read_bytes() == original_bytes
    assert file_snapshot(replayed.path.parent) == before_restore


@pytest.mark.parametrize("changes", [
    {"run_id": "wrong-run"}, {"revision": 99}, {"expected_sha256": "a" * 64},
])
def test_freeze_invalid_does_not_install_or_change_the_original(tmp_path, copies, changes):
    paths, first, _, _ = copies
    original, private, args = _inputs(tmp_path, paths[1], first.run)
    before = file_snapshot(tmp_path)
    with pytest.raises(AssessmentSourceError, match="^assessment_source_invalid$"):
        store.freeze_assessment_source(original, private, **(args | changes))
    assert list(private.iterdir()) == []
    assert file_snapshot(tmp_path) == before


def test_freeze_rejects_conflicting_binding_and_tampered_existing_copy(tmp_path, copies):
    paths, first, _, _ = copies
    original, private, args = _inputs(tmp_path, paths[1], first.run)
    stored = store.freeze_assessment_source(original, private, **args)
    before = file_snapshot(stored.path.parent)
    for change in (
        {"revision": 0}, {"expected_sha256": _hash(paths[0].read_bytes())}, {"run_id": "wrong"},
    ):
        with pytest.raises(AssessmentSourceError):
            store.freeze_assessment_source(original, private, **(args | change))
        assert file_snapshot(stored.path.parent) == before

    stored.path.chmod(0o600)
    stored.path.write_bytes(paths[0].read_bytes())
    stored.path.chmod(0o400)
    damaged = file_snapshot(stored.path.parent)
    with pytest.raises(AssessmentSourceError):
        store.freeze_assessment_source(original, private, **args)
    assert file_snapshot(stored.path.parent) == damaged


@pytest.mark.parametrize("obstacle", ["file", "empty-directory", "symlink", "hardlink"])
def test_freeze_preserves_preexisting_slots_and_targets(tmp_path, copies, obstacle):
    paths, first, _, _ = copies
    original, private, args = _inputs(tmp_path, paths[1], first.run)
    slot = _slot(private)
    if obstacle == "file":
        slot.write_bytes(b"other record")
    elif obstacle == "empty-directory":
        slot.mkdir()
    elif obstacle == "symlink":
        slot.symlink_to(original)
    else:
        slot.hardlink_to(original)
    before = file_snapshot(tmp_path)
    identity = slot.lstat()
    with pytest.raises(AssessmentSourceError):
        store.freeze_assessment_source(original, private, **args)
    assert os.path.samestat(slot.lstat(), identity)
    assert file_snapshot(tmp_path) == before


@pytest.mark.parametrize("obstacle", ["unsafe-mode", "private-alias", "source-alias", "journal"])
def test_freeze_rejects_unprotected_location_or_nonstandalone_source(tmp_path, copies, obstacle):
    paths, first, _, _ = copies
    original, private, args = _inputs(tmp_path, paths[1], first.run)
    opened = private
    if obstacle == "unsafe-mode":
        private.chmod(0o755)
    elif obstacle == "private-alias":
        opened = tmp_path / "alias"
        opened.symlink_to(private, target_is_directory=True)
    elif obstacle == "source-alias":
        entry = tmp_path / "alias.db"
        entry.symlink_to(original)
        original = entry
    else:
        original.with_name(original.name + "-journal").write_bytes(b"leave intact")
    before = file_snapshot(tmp_path)
    with pytest.raises(AssessmentSourceError):
        store.freeze_assessment_source(original, opened, **args)
    assert list(private.iterdir()) == []
    assert file_snapshot(tmp_path) == before


def test_replace_source_while_streaming_disqualifies_even_identical_bytes(
    tmp_path, copies, monkeypatch,
):
    paths, first, _, _ = copies
    original, private, args = _inputs(tmp_path, paths[1], first.run)
    source_inode = original.stat()
    original_fdopen = os.fdopen
    parked = original.with_suffix(".parked")

    class ReplaceAfterRead:
        def __init__(self, file):
            self.file = file

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.file.close()

        def fileno(self):
            return self.file.fileno()

        def read(self, count):
            data = self.file.read(count)
            if not parked.exists():
                original.rename(parked)
                shutil.copyfile(parked, original)
            return data

    def wrap(fd, mode):
        file = original_fdopen(fd, mode)
        if mode == "rb" and os.path.samestat(os.fstat(fd), source_inode):
            return ReplaceAfterRead(file)
        return file

    with monkeypatch.context() as patch:
        patch.setattr(store.os, "fdopen", wrap)
        with pytest.raises(AssessmentSourceError):
            store.freeze_assessment_source(original, private, **args)
    assert parked.read_bytes() == original.read_bytes() == paths[1].read_bytes()
    assert list(private.iterdir()) == []
    assert store.freeze_assessment_source(original, private, **args).path.read_bytes() == (
        parked.read_bytes()
    )


def test_parallel_freeze_same_key_has_one_verified_installation(tmp_path, copies):
    paths, first, _, _ = copies
    original, private, args = _inputs(tmp_path, paths[1], first.run)
    before = file_snapshot(tmp_path)
    with ThreadPoolExecutor(max_workers=4) as pool:
        pending = [pool.submit(store.freeze_assessment_source, original, private, **args)
                   for _ in range(4)]
        sources = [future.result(timeout=8) for future in pending]
    assert len(set(sources)) == 1
    assert list(private.iterdir()) == [_slot(private)]
    assert file_snapshot(tmp_path) == before


_HOLD_DIRECTORY = """
import fcntl, os, sys
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY)
fcntl.flock(fd, fcntl.LOCK_EX)
print("locked", flush=True)
sys.stdin.read()
"""

_TRY_FREEZE = """
import json, sys, time
from base_harness.report import assessment_source_store as store
origin, private, raw, wait, *gate = sys.argv[1:]
store._FREEZE_LOCK_WAIT_SECONDS = float(wait)
if gate:
    sys.stdin.readline()
print("calling", flush=True)
started = time.monotonic()
try:
    fixed = store.freeze_assessment_source(origin, private, **json.loads(raw))
except Exception as err:
    result = [str(err), type(err.__cause__).__name__]
else:
    result = [fixed.source.snapshot_sha256, fixed.source.decision_id]
print(json.dumps([result, time.monotonic() - started]))
"""


@contextmanager
def _directory_holder(private):
    with subprocess.Popen(
        [sys.executable, "-c", _HOLD_DIRECTORY, str(private)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    ) as holder:
        try:
            assert holder.stdout.readline().strip() == "locked"
            yield holder
        finally:
            holder.communicate(timeout=5)
    assert holder.returncode == 0


def _freeze_command(original, private, args, wait, *gate):
    return [
        sys.executable, "-c", _TRY_FREEZE, str(original), str(private), json.dumps(args), wait,
        *gate,
    ]


def _entry_state(directory):
    return {
        path.relative_to(directory): (
            path.stat().st_mode, path.stat().st_mtime_ns,
            path.read_bytes() if path.is_file() else None,
        )
        for path in directory.rglob("*")
    }


@pytest.mark.parametrize("installed", [False, True], ids=["empty", "stored-with-audit"])
def test_freeze_lock_timeout_preserves_storage_and_same_input_retries(tmp_path, copies, installed):
    paths, first, correction, _ = copies
    original, private, args = _inputs(tmp_path, paths[1], first.run)
    if installed:
        fixed = store.freeze_assessment_source(original, private, **args)
        binding = audit.AssessmentInputBinding(
            **args, operator_subject="fixture-operator", authority_ref="fixture-grant",
            scope_sha256=_hash(b"fixture scope"),
        )
        audit._record_assessment_input_audit(
            private, binding, phase="source_fixed", verify_operator_authority=lambda _: True,
        )
    before = _entry_state(tmp_path)
    original_before = file_snapshot(tmp_path)

    with _directory_holder(private):
        process = subprocess.run(
            _freeze_command(original, private, args, "0.2"),
            capture_output=True, timeout=2, text=True, check=True,
        )
        calling, response = process.stdout.splitlines()
        assert calling == "calling" and not process.stderr
        outcome, elapsed = json.loads(response)
        assert outcome == ["plan_unavailable", "BlockingIOError"]
        assert 0.1 <= elapsed < 1.5
        assert _entry_state(tmp_path) == before

    replayed = store.freeze_assessment_source(original, private, **args)
    assert replayed.source.decision_id == correction.decision_id
    assert replayed.path.read_bytes() == original.read_bytes()
    assert stat.S_IMODE(private.stat().st_mode) == 0o700
    assert stat.S_IMODE(replayed.path.parent.stat().st_mode) == 0o700
    assert {stat.S_IMODE(path.stat().st_mode) for path in replayed.path.parent.iterdir()} == {0o400}
    if installed:
        assert replayed == fixed
        assert _entry_state(tmp_path) == before
    else:
        assert list(private.iterdir()) == [_slot(private)]
        assert file_snapshot(tmp_path) == original_before


def test_freeze_short_directory_lock_allows_inflight_install(tmp_path, copies):
    paths, first, correction, _ = copies
    original, private, args = _inputs(tmp_path, paths[0], first.run)
    before = file_snapshot(tmp_path)
    with subprocess.Popen(
        _freeze_command(original, private, args, "2", "wait-for-stdin"),
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    ) as writer:
        # Hold the lock before letting the child enter freeze.
        with _directory_holder(private):
            writer.stdin.write("\n")
            writer.stdin.flush()
            assert writer.stdout.readline().strip() == "calling"
            with pytest.raises(subprocess.TimeoutExpired):
                writer.wait(timeout=0.1)
            assert list(private.iterdir()) == []
        stdout, stderr = writer.communicate(timeout=4)
    assert writer.returncode == 0 and not stderr
    outcome, _ = json.loads(stdout)
    assert outcome == [args["expected_sha256"], correction.decision_id]
    assert list(private.iterdir()) == [_slot(private)]
    assert (_slot(private) / "source.sqlite3").read_bytes() == original.read_bytes()
    assert file_snapshot(tmp_path) == before


def test_freeze_lock_budget_does_not_cap_copy_or_verification(tmp_path, copies, monkeypatch):
    paths, first, _, _ = copies
    original, private, args = _inputs(tmp_path, paths[1], first.run)
    monkeypatch.setattr(store, "_FREEZE_LOCK_WAIT_SECONDS", 0.02)
    copy = store._copy_source

    def slow_copy(*args):
        time.sleep(0.04)
        return copy(*args)

    monkeypatch.setattr(store, "_copy_source", slow_copy)
    fixed = store.freeze_assessment_source(original, private, **args)
    assert _hash(fixed.path.read_bytes()) == args["expected_sha256"]


_KILL = """
import json, os, sys
from base_harness.report import assessment_source_store as module
origin, directory, raw, phase = sys.argv[1:]
if phase == "copy":
    def copy(origin, folder, expected):
        fd = os.open(module._ARCHIVE, module._CREATE, 0o600, dir_fd=folder)
        os.write(fd, b"partial fixture")
        os._exit(71)
    module._copy_source = copy
else:
    rename = os.rename
    def move(*args, **kwargs):
        if phase == "after":
            rename(*args, **kwargs)
        os._exit(71)
    module.os.rename = move
module.freeze_assessment_source(origin, directory, **json.loads(raw))
"""


@pytest.mark.parametrize("phase", ["copy", "before", "after"])
def test_crash_and_replay_returns_only_a_complete_copy(tmp_path, copies, phase):
    paths, first, _, _ = copies
    original, private, args = _inputs(tmp_path, paths[1], first.run)
    before = file_snapshot(tmp_path)
    process = subprocess.run(
        [sys.executable, "-c", _KILL, str(original), str(private), json.dumps(args),
         phase], capture_output=True, timeout=10,
    )
    assert process.returncode == 71, process.stderr
    slot = _slot(private)
    if phase == "after":
        assert (slot / "source.sqlite3").read_bytes() == original.read_bytes()
    else:
        assert not slot.exists()
    result = store.freeze_assessment_source(original, private, **args)
    assert result.path.parent == slot and result.path.read_bytes() == original.read_bytes()
    assert file_snapshot(tmp_path) == before


def test_install_error_after_rename_preserves_replayable_copy(tmp_path, copies, monkeypatch):
    paths, first, _, _ = copies
    original, private, args = _inputs(tmp_path, paths[1], first.run)
    rename = os.rename

    def installed_then_interrupted(*args, **kwargs):
        rename(*args, **kwargs)
        raise OSError("simulated response loss")

    with monkeypatch.context() as patch:
        patch.setattr(store.os, "rename", installed_then_interrupted)
        with pytest.raises(AssessmentSourceError):
            store.freeze_assessment_source(original, private, **args)
    slot = _slot(private)
    before = file_snapshot(slot)
    assert store.freeze_assessment_source(original, private, **args).path.parent == slot
    assert file_snapshot(slot) == before


def test_freeze_does_not_follow_replaced_private_directory(tmp_path, copies, monkeypatch):
    paths, first, _, _ = copies
    original, private, args = _inputs(tmp_path, paths[1], first.run)
    before = file_snapshot(tmp_path)
    copy_source = store._copy_source
    parked = tmp_path / "parked-private"

    def replace_after_copy(*args):
        baseline = copy_source(*args)
        private.rename(parked)
        private.mkdir(mode=0o700)
        (private / "existing").write_bytes(b"foreign placeholder")
        return baseline

    monkeypatch.setattr(store, "_copy_source", replace_after_copy)
    with pytest.raises(AssessmentSourceError):
        store.freeze_assessment_source(original, private, **args)
    assert list(parked.iterdir()) == []
    assert [path.name for path in private.iterdir()] == ["existing"]
    assert (private / "existing").read_bytes() == b"foreign placeholder"
    assert file_snapshot(tmp_path) == before


def test_replay_rejects_link_to_private_sqlite_payload(tmp_path, copies):
    paths, first, _, _ = copies
    original, private, args = _inputs(tmp_path, paths[1], first.run)
    stored = store.freeze_assessment_source(original, private, **args)
    extra_link = private / "existing-alias"
    extra_link.hardlink_to(stored.path)
    before = file_snapshot(stored.path.parent)
    with pytest.raises(AssessmentSourceError):
        store.freeze_assessment_source(original, private, **args)
    assert file_snapshot(stored.path.parent) == before
    assert extra_link.read_bytes() == stored.path.read_bytes() == original.read_bytes()


def test_parallel_different_revisions_for_one_key_conflict_without_replacing(
    tmp_path, copies,
):
    paths, first, _, _ = copies
    original, private, args = _inputs(tmp_path, paths[1], first.run)
    with ThreadPoolExecutor(max_workers=2) as pool:
        pending = [
            pool.submit(store.freeze_assessment_source, original, private, **(args | {
                "revision": revision,
            }))
            for revision in (0, 1)
        ]
        accepted = []
        rejected = 0
        for future in pending:
            try:
                accepted.append(future.result(timeout=8))
            except AssessmentSourceError:
                rejected += 1
    assert rejected == 1 and len(accepted) == 1
    stored, = accepted
    assert list(private.iterdir()) == [_slot(private)]
    assert stored.path.read_bytes() == original.read_bytes()
    assert store.freeze_assessment_source(original, private, **(args | {
        "revision": stored.source.revision,
    })) == stored
