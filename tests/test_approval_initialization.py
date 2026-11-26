import errno
import hashlib
import multiprocessing
import os
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Barrier

import pytest

from base_harness import approval_initialization as initialization
from base_harness.approval_initialization import ApprovalInitializationStore
from base_harness.run_db import RunDB

_CRITERIA = b'{"goal":"public goal"}'
_HASH = hashlib.sha256(_CRITERIA).hexdigest()
_MISMATCH = "publication_projection_mismatch"


@pytest.fixture
def layout(tmp_path):
    private, public = tmp_path / "private", tmp_path / "public"
    private.mkdir(mode=0o700)
    public.mkdir()
    return private, public


def _acquire(layout, **overrides):
    private, public = layout
    arguments = {
        "run": "run-1",
        "operation_key": "operator-key",
        "public_path": public / "run.sqlite3",
        "private_criteria": {"goal": "private goal"},
        "policy_snapshot": {"roles": ["operator"]},
        "public_objective": {"goal": "public goal"},
    }
    return ApprovalInitializationStore(private, public).acquire(**(arguments | overrides))


def _query(private, sql):
    path = private / "approval-workflow.sqlite3"
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        return db.execute(sql).fetchall()


def _event(run, generation):
    payload = f'["approval-workflow-v1","public-db-operation","{run}","initialize",{generation}]'
    return hashlib.sha256(payload.encode()).hexdigest()


def _entries(directory):
    return {
        path.name: (
            path.lstat().st_ino,
            path.readlink() if path.is_symlink() else path.read_bytes(),
        )
        for path in directory.iterdir()
    }


def test_reservation_persists_fixed_inputs_and_file_identity_after_reopen(layout, tmp_path):
    private, public = layout
    path = public / "run.sqlite3"
    first = _acquire(layout)
    before = _entries(public)
    assert first.event_id == _event("run-1", 1)
    assert first.generation == 1
    assert first.state == "empty"
    assert list(before) == ["run.sqlite3"]
    assert before[path.name][1] == b""
    assert _acquire(layout) == first
    assert _entries(public) == before
    assert _query(private, "SELECT * FROM approval_audit") == []
    info = path.stat()
    # The closed private DB alone carries the frozen inputs and recorded identity.
    restored = tmp_path / "restored"
    private.rename(restored)
    assert _query(
        restored,
        "SELECT run,version,private_criteria,policy_snapshot,public_criteria,public_criteria_hash,"
        "public_path,state,initialization_event_id,owner_event_id,device,inode FROM approval_runs",
    ) == [(
        "run-1", "approval-workflow-v1", b'{"goal":"private goal"}', b'{"roles":["operator"]}',
        _CRITERIA, _HASH, str(path), "pre_registration", first.event_id, first.event_id,
        info.st_dev, info.st_ino,
    )]
    assert _query(
        restored,
        "SELECT run,kind,operation_key,generation,event_id,error_code,owner_event_id "
        "FROM approval_db_operations",
    ) == [("run-1", "initialize", "operator-key", 1, first.event_id, None, first.event_id)]
    assert _acquire((restored, public)) == first


@pytest.mark.parametrize(
    "change", ["private_criteria", "policy_snapshot", "public_objective", "path"],
)
def test_changed_input_or_path_leaves_the_pending_event_untouched(layout, change):
    private, public = layout
    first = _acquire(layout)
    before = _entries(public)
    request = (
        {"public_path": public / "another.sqlite3"} if change == "path" else {change: {"new": True}}
    )
    with pytest.raises(ValueError, match="inputs differ"):
        _acquire(layout, **request)
    with pytest.raises(ValueError, match="original operation key"):
        _acquire(layout, operation_key="new-key")
    with pytest.raises(ValueError, match="configured directory"):
        _acquire(layout, public_path=public.parent / "run.sqlite3")
    assert _entries(public) == before
    assert _query(private, "SELECT event_id,error_code FROM approval_db_operations") == [
        (first.event_id, None),
    ]


@pytest.mark.parametrize("case", ["zero", "sqlite", "symlink", "hardlink", "wal", "shm", "journal"])
def test_unowned_files_and_sidecars_are_preserved_and_denial_is_final(layout, case, monkeypatch):
    private, public = layout
    path = public / "run.sqlite3"
    target = public.parent / "keep.bin"
    target.write_bytes(b"foreign data")
    if case == "zero":
        path.touch()
    elif case == "sqlite":
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE preserved(body BLOB)")
            db.execute("INSERT INTO preserved VALUES (x'001122')")
            db.execute("PRAGMA user_version=55")
    elif case == "symlink":
        path.symlink_to(target)
    elif case == "hardlink":
        path.hardlink_to(target)
    else:
        Path(f"{path}-{case}").write_bytes(b"foreign sidecar")
    before = _entries(public)
    first = _acquire(layout)
    assert (first.state, first.error_code) == ("rejected", _MISMATCH)
    assert first.event_id == _event("run-1", 1)
    assert _entries(public) == before
    assert target.read_bytes() == b"foreign data"
    with monkeypatch.context() as patch:
        def forbidden(*args):
            pytest.fail("a finalized rejection inspected the public file again")

        patch.setattr(ApprovalInitializationStore, "_acquire_file", forbidden)
        assert _acquire(layout) == first
    retry = _acquire(layout, operation_key="new-key")
    assert (retry.event_id, retry.state) == (_event("run-1", 2), "rejected")
    assert _entries(public) == before
    assert _query(private, "SELECT event_id,code FROM approval_audit ORDER BY rowid") == [
        (first.event_id, _MISMATCH), (retry.event_id, _MISMATCH),
    ]
    assert _query(private, "SELECT state,owner_event_id FROM approval_runs") == [
        ("pre_registration", None),
    ]


def test_symlink_in_directory_chain_is_rejected_without_touching_target(layout):
    private, public = layout
    directory = public / "actual"
    directory.mkdir()
    redirect = public / "redirect"
    redirect.symlink_to(directory, target_is_directory=True)
    result = _acquire((private, redirect))
    assert result.error_code == _MISMATCH
    assert list(directory.iterdir()) == []
    assert redirect.readlink() == directory


@pytest.mark.parametrize("case", ["replacement", "missing", "lost_token", "unsafe_sidecar"])
def test_recorded_file_is_rechecked_on_pending_retry(layout, case):
    private, public = layout
    first = _acquire(layout)
    path = public / "run.sqlite3"
    if case == "replacement":
        path.rename(public / "displaced")
        path.touch()
    elif case == "missing":
        path.unlink()
    elif case == "lost_token":
        os.removexattr(path, initialization._OWNER_ATTRIBUTE)
    else:
        Path(f"{path}-wal").symlink_to(public / "missing.sqlite3")
    before = _entries(public)
    result = _acquire(layout)
    assert (result.event_id, result.error_code) == (first.event_id, _MISMATCH)
    assert _entries(public) == before
    assert _query(private, "SELECT owner_event_id FROM approval_runs") == [(first.event_id,)]


def test_new_generation_can_reuse_proven_file_with_original_owner_event(layout):
    private, public = layout
    first = _acquire(layout)
    path = public / "run.sqlite3"
    sidecar = Path(f"{path}-wal")
    sidecar.write_bytes(b"unexpected sidecar on a zero-byte file")
    assert _acquire(layout).error_code == _MISMATCH
    sidecar.unlink()
    before = _entries(public)
    second = _acquire(layout, operation_key="new-key")
    assert (second.state, second.event_id) == ("empty", _event("run-1", 2))
    assert _entries(public) == before
    assert _query(
        private, "SELECT event_id,owner_event_id FROM approval_db_operations ORDER BY generation",
    ) == [(first.event_id, first.event_id), (second.event_id, first.event_id)]


@pytest.mark.parametrize("case", ["empty_wal", "committed_wal", "version_only", "foreign_schema"])
def test_owned_nonempty_file_is_inspected_without_mutation(layout, case):
    private, public = layout
    path = public / "run.sqlite3"
    first = _acquire(layout)
    with closing(sqlite3.connect(path)) as db:
        if case in ("empty_wal", "committed_wal"):
            assert db.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
        if case == "committed_wal":
            db.execute("BEGIN IMMEDIATE")
            RunDB.prepare_public_schema(db)
            db.execute("INSERT INTO archive(singleton,run,version) VALUES (1,'run-1',1)")
            db.execute(
                "INSERT INTO runs(run,criteria,version,criteria_hash) VALUES (?,?,?,?)",
                ("run-1", _CRITERIA.decode(), "approval-workflow-v1", _HASH),
            )
            db.commit()
            assert Path(f"{path}-wal").stat().st_size > 0
        if case == "version_only":
            db.execute("PRAGMA user_version=7")
        if case == "foreign_schema":
            db.execute("CREATE VIEW other_schema AS SELECT 1")
        before = _entries(public)
        assert before[path.name][1]
        result = _acquire(layout)
        assert result.event_id == first.event_id
        assert _entries(public) == before
        expected = {
            "empty_wal": "empty", "committed_wal": "resume_validation_required",
            "version_only": "rejected", "foreign_schema": "rejected",
        }[case]
        assert result.state == expected
        assert _query(private, "SELECT code FROM approval_audit") == (
            [(_MISMATCH,)] if expected == "rejected" else []
        )


def test_event_registration_failure_accesses_no_public_path(layout, monkeypatch):
    private, public = layout
    calls = []

    def fail_register(*args):
        calls.append("register")
        raise sqlite3.OperationalError("injected registration failure")

    with monkeypatch.context() as patch:
        patch.setattr(ApprovalInitializationStore, "_register", fail_register)
        with pytest.raises(sqlite3.OperationalError, match="registration failure"):
            _acquire(layout)
    assert calls == ["register"]
    assert _entries(public) == {}
    assert _entries(private) == {}
    assert _acquire(layout).event_id == _event("run-1", 1)


@pytest.mark.parametrize("step", ["before_create", "after_create"])
def test_file_failure_preserves_pending_event_and_unowned_file(layout, step, monkeypatch):
    private, public = layout
    real_open = os.open
    real_setxattr = os.setxattr

    def fail_open(path, flags, *args, **kwargs):
        if step == "before_create" and path == "run.sqlite3" and flags & os.O_EXCL:
            raise OSError(errno.EIO, "injected creation failure")
        return real_open(path, flags, *args, **kwargs)

    def fail_xattr(*args):
        if step == "after_create":
            raise OSError(errno.EIO, "injected identity failure")
        return real_setxattr(*args)

    with monkeypatch.context() as patch:
        patch.setattr(os, "open", fail_open)
        patch.setattr(os, "setxattr", fail_xattr)
        with pytest.raises(OSError, match="injected"):
            _acquire(layout)
    event_id = _event("run-1", 1)
    assert _query(private, "SELECT event_id,error_code FROM approval_db_operations") == [
        (event_id, None),
    ]
    assert _query(private, "SELECT owner_event_id FROM approval_runs") == [(None,)]
    assert _query(private, "SELECT * FROM approval_audit") == []
    before = _entries(public)
    result = _acquire(layout)
    assert result.event_id == event_id
    if step == "after_create":
        assert result.error_code == _MISMATCH
        assert _entries(public) == before
    else:
        assert result.state == "empty"
        assert (public / "run.sqlite3").read_bytes() == b""


def test_audit_write_failure_rolls_back_denial_and_allows_same_event_retry(layout, monkeypatch):
    private, public = layout
    (public / "run.sqlite3").write_bytes(b"unowned")
    before = _entries(public)
    register = ApprovalInitializationStore._register
    database = private / "approval-workflow.sqlite3"

    def inject(self, *args):
        result = register(self, *args)
        with closing(sqlite3.connect(database)) as db, db:
            db.execute(
                "CREATE TRIGGER fail_outcome BEFORE UPDATE OF error_code ON approval_db_operations "
                "BEGIN SELECT RAISE(ABORT, 'outcome write failure'); END",
            )
        return result

    with monkeypatch.context() as patch:
        patch.setattr(ApprovalInitializationStore, "_register", inject)
        with pytest.raises(sqlite3.IntegrityError, match="outcome write failure"):
            _acquire(layout)
    assert _query(private, "SELECT * FROM approval_audit") == []
    assert _query(private, "SELECT error_code FROM approval_db_operations") == [(None,)]
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("DROP TRIGGER fail_outcome")
    assert _acquire(layout).event_id == _event("run-1", 1)
    assert _query(private, "SELECT code FROM approval_audit") == [(_MISMATCH,)]
    assert _entries(public) == before


def test_concurrent_operations_agree_on_owner_and_exclude_other_runs(layout):
    private, public = layout
    barrier = Barrier(3)

    def acquire(run):
        barrier.wait(timeout=5)
        return _acquire(layout, run=run)

    with ThreadPoolExecutor(max_workers=3) as executor:
        results = list(executor.map(acquire, ("run-1", "run-1", "run-2")))
    assert results[0] == results[1]
    assert sorted(result.state for result in results[1:]) == ["empty", "rejected"]
    assert list(_entries(public)) == ["run.sqlite3"]
    owner = "run-1" if results[0].state == "empty" else "run-2"
    assert _query(private, "SELECT run FROM approval_runs WHERE device IS NOT NULL") == [(owner,)]
    denied = "run-2" if owner == "run-1" else "run-1"
    assert _query(private, "SELECT run,code FROM approval_audit") == [(denied, _MISMATCH)]


def test_process_exit_before_owner_commit_cannot_adopt_leftover_file(layout, monkeypatch):
    private, public = layout
    ctx = multiprocessing.get_context("fork")
    acquire_file = ApprovalInitializationStore._acquire_file

    def exit_after_create(*args):
        acquire_file(*args)
        os._exit(81)

    with monkeypatch.context() as patch:
        patch.setattr(ApprovalInitializationStore, "_acquire_file", staticmethod(exit_after_create))
        process = ctx.Process(target=_acquire, args=(layout,))
        process.start()
        process.join(timeout=10)
        if process.is_alive():
            process.kill()
            process.join()
        assert process.exitcode == 81

    before = _entries(public)
    assert before["run.sqlite3"][1] == b""
    found = _acquire(layout)
    assert (found.event_id, found.error_code) == (_event("run-1", 1), _MISMATCH)
    assert _query(private, "SELECT owner_event_id FROM approval_runs") == [(None,)]
    assert _query(private, "SELECT event_id,code FROM approval_audit") == [
        (found.event_id, _MISMATCH),
    ]
    assert _entries(public) == before


def test_processes_reaching_exclusive_create_together_have_one_winner(layout, monkeypatch):
    private, public = layout
    other_private = public.parent / "another-private"
    other_private.mkdir(mode=0o700)
    ctx = multiprocessing.get_context("fork")
    barrier = ctx.Barrier(2)
    real_open = os.open

    def synchronized_open(path, flags, *args, **kwargs):
        if path == "run.sqlite3" and flags & os.O_EXCL:
            barrier.wait(timeout=5)
        return real_open(path, flags, *args, **kwargs)

    def contender(private_directory):
        _acquire((private_directory, public))

    with monkeypatch.context() as patch:
        patch.setattr(os, "open", synchronized_open)
        processes = [ctx.Process(target=contender, args=(folder,))
                     for folder in (private, other_private)]
        for process in processes:
            process.start()
        for process in processes:
            process.join(timeout=10)
            if process.is_alive():
                process.kill()
                process.join()
        assert [process.exitcode for process in processes] == [0, 0]
    owners, errors = [], []
    for folder in (private, other_private):
        owners.extend(_query(folder, "SELECT owner_event_id FROM approval_runs"))
        errors.extend(_query(folder, "SELECT code FROM approval_audit"))
    assert owners.count((_event("run-1", 1),)) == 1
    assert owners.count((None,)) == 1
    assert errors == [(_MISMATCH,)]
    assert list(_entries(public)) == ["run.sqlite3"]


@pytest.mark.parametrize("case", ["foreign_db", "orphan_sidecar", "symlink"])
def test_private_store_refuses_existing_unknown_files(layout, case):
    private, public = layout
    database = private / "approval-workflow.sqlite3"
    if case == "foreign_db":
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("CREATE TABLE foreign_data(value TEXT)")
        database.chmod(0o600)
    elif case == "orphan_sidecar":
        sidecar = Path(f"{database}-journal")
        sidecar.write_bytes(b"existing sidecar")
        sidecar.chmod(0o600)
    else:
        database.symlink_to(private / "missing")
    before = _entries(private)
    with pytest.raises(ValueError):
        _acquire(layout)
    assert _entries(private) == before
    assert _entries(public) == {}
