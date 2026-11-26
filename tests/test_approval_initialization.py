import errno
import hashlib
import json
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
from base_harness.errors import TrafficReadWait, TrafficStoreBusy
from base_harness.run_db import RunDB
from base_harness.traffic import TrafficStore
from base_harness.traffic.store import prepare_traffic_schema

_PUBLIC_OBJECTIVE = {"goal": "public goal", "required_work": {}}
_WORK_OBJECTIVE = {"goal": "public goal", "required_work": {"item-1": {"description": "check"}}}
_CRITERIA = b'{"goal":"public goal","required_work":{}}'
_HASH = hashlib.sha256(_CRITERIA).hexdigest()
_MISMATCH = "publication_projection_mismatch"


def _fixture_decision_id(parts):
    raw = json.dumps(parts, separators=(",", ":"), sort_keys=True).encode()
    return hashlib.sha256(raw).hexdigest()


_FIRST_DECISION = _fixture_decision_id([
    "approval-workflow-v1", "initial", "run-1", _HASH, 1,
    "completed", "planner_completed", None,
])
_CORRECTION_REQUEST = "01" * 16
_CORRECTED_DECISION = _fixture_decision_id([
    "approval-workflow-v1", "correction", "run-1", _FIRST_DECISION, _CORRECTION_REQUEST,
])


@pytest.fixture
def layout(tmp_path):
    private, public = tmp_path / "private", tmp_path / "public"
    private.mkdir(mode=0o700)
    public.mkdir()
    return private, public


def _arguments(layout, overrides):
    _, public = layout
    return {
        "run": "run-1",
        "operation_key": "operator-key",
        "public_path": public / "run.sqlite3",
        "private_criteria": {"goal": "private goal"},
        "policy_snapshot": {"roles": ["operator"]},
        "public_objective": _PUBLIC_OBJECTIVE,
    } | overrides


def _acquire(layout, **overrides):
    private, public = layout
    return ApprovalInitializationStore(private, public).acquire(**_arguments(layout, overrides))


def _initialize(layout, **overrides):
    private, public = layout
    return ApprovalInitializationStore(private, public)._initialize_public(
        **_arguments(layout, overrides),
    )


def _complete_registration(layout, **overrides):
    private, public = layout
    return ApprovalInitializationStore(private, public).complete_registration(
        **_arguments(layout, overrides),
    )


def _query(private, sql):
    path = private / "approval-workflow.sqlite3"
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        return db.execute(sql).fetchall()


def _event(run, generation, kind="initialize"):
    payload = f'["approval-workflow-v1","public-db-operation","{run}","{kind}",{generation}]'
    return hashlib.sha256(payload.encode()).hexdigest()


def _entries(directory):
    return {
        path.name: (
            path.lstat().st_ino,
            path.readlink() if path.is_symlink() else path.read_bytes(),
        )
        for path in directory.iterdir()
    }


def _assert_reservation(private, *, owner=None):
    event_id = _event("run-1", 1)
    assert _query(
        private, "SELECT operation_key,generation,event_id,error_code,owner_event_id "
        "FROM approval_db_operations",
    ) == [("operator-key", 1, event_id, None, owner)]
    assert _query(private, "SELECT owner_event_id FROM approval_runs") == [(owner,)]
    assert _query(private, "SELECT * FROM approval_audit") == []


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
    assert _acquire((private, redirect)) == result
    assert _query(private, "SELECT event_id,code FROM approval_audit") == [
        (_event("run-1", 1), _MISMATCH),
    ]


@pytest.mark.parametrize("failure", [errno.ENOENT, errno.ENOTDIR])
@pytest.mark.parametrize("owned", [False, True])
def test_unavailable_public_directory_retries_with_the_same_event(layout, failure, owned):
    private, public = layout
    path = public / "run.sqlite3"
    if owned:
        assert _acquire(layout).state == "empty"
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("VACUUM")
    before = _entries(public)
    parked = public.with_name("parked")
    public.rename(parked)
    if failure == errno.ENOTDIR:
        public.write_bytes(b"foreign path component")

    with pytest.raises(OSError) as error:
        _acquire(layout)
    assert error.value.errno == failure
    event_id = _event("run-1", 1)
    _assert_reservation(private, owner=event_id if owned else None)
    assert _entries(parked) == before
    if failure == errno.ENOTDIR:
        assert public.read_bytes() == b"foreign path component"
        public.rename(public.with_name("parked-file"))
    else:
        assert not public.exists()
    parked.rename(public)
    result = _acquire(layout)
    assert (result.event_id, result.generation, result.state) == (event_id, 1, "empty")
    if owned:
        assert _entries(public) == before
    else:
        assert path.read_bytes() == b""
    _assert_reservation(private, owner=event_id)


@pytest.mark.parametrize("failure", [errno.EOPNOTSUPP, errno.EIO])
def test_failed_owner_attribute_write_leaves_no_public_entry_and_allows_retry(
    layout, failure, monkeypatch,
):
    private, public = layout
    path = public / "run.sqlite3"
    (public / "unrelated.bin").write_bytes(b"untouched")
    before = _entries(public)

    def fail(*args):
        raise OSError(failure, "injected owner attribute write error")

    with monkeypatch.context() as patch:
        patch.setattr(os, "setxattr", fail)
        with pytest.raises(OSError) as error:
            _acquire(layout)
    assert error.value.errno == failure
    _assert_reservation(private)
    assert _entries(public) == before
    with pytest.raises(ValueError, match="original operation key"):
        _acquire(layout, operation_key="new-key")
    result = _acquire(layout)
    assert (result.event_id, result.generation, result.state) == (_event("run-1", 1), 1, "empty")
    assert path.read_bytes() == b""
    assert len(os.getxattr(path, initialization._OWNER_ATTRIBUTE)) == 16
    assert _acquire(layout) == result
    _assert_reservation(private, owner=result.event_id)


@pytest.mark.parametrize("failure", [errno.EOPNOTSUPP, errno.EIO])
def test_failed_owner_attribute_read_preserves_owned_sqlite_and_allows_retry(
    layout, failure, monkeypatch,
):
    private, public = layout
    path = public / "run.sqlite3"
    first = _acquire(layout)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("VACUUM")
    before = _entries(public)
    token = os.getxattr(path, initialization._OWNER_ATTRIBUTE)

    def fail(*args):
        raise OSError(failure, "injected owner attribute read error")

    with monkeypatch.context() as patch:
        patch.setattr(os, "getxattr", fail)
        with pytest.raises(OSError) as error:
            _acquire(layout)
    assert error.value.errno == failure
    _assert_reservation(private, owner=first.event_id)
    assert _entries(public) == before
    assert _acquire(layout) == first
    assert _entries(public) == before
    assert os.getxattr(path, initialization._OWNER_ATTRIBUTE) == token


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
            prepare_traffic_schema(db)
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


@pytest.mark.parametrize("step", ["anonymous_open", "public_link"])
def test_creation_io_failure_preserves_pending_event_for_retry(layout, step, monkeypatch):
    private, public = layout
    real_open, real_link = os.open, os.link

    def open_file(path, flags, *args, **kwargs):
        if flags & os.O_TMPFILE == os.O_TMPFILE:
            raise OSError(errno.EIO, "injected anonymous open failure")
        return real_open(path, flags, *args, **kwargs)

    def link_file(source, destination, *args, **kwargs):
        if destination == "run.sqlite3":
            raise OSError(errno.EIO, "injected public link failure")
        return real_link(source, destination, *args, **kwargs)

    before = _entries(public)
    with monkeypatch.context() as patch:
        if step == "anonymous_open":
            patch.setattr(os, "open", open_file)
        else:
            patch.setattr(os, "link", link_file)
        with pytest.raises(OSError, match="injected"):
            _acquire(layout)
    _assert_reservation(private)
    assert _entries(public) == before
    result = _acquire(layout)
    assert (result.event_id, result.state) == (_event("run-1", 1), "empty")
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


@pytest.mark.parametrize("phase", ["before_public_link", "before_owner_commit"])
def test_process_exit_preserves_publication_boundary(layout, phase, monkeypatch):
    private, public = layout
    ctx = multiprocessing.get_context("fork")
    acquire_file = ApprovalInitializationStore._acquire_file
    real_link = os.link

    def exit_before_public_link(source, destination, *args, **kwargs):
        if destination == "run.sqlite3":
            os._exit(81)
        return real_link(source, destination, *args, **kwargs)

    def exit_after_create(*args):
        acquire_file(*args)
        os._exit(81)

    with monkeypatch.context() as patch:
        if phase == "before_public_link":
            patch.setattr(os, "link", exit_before_public_link)
        else:
            patch.setattr(
                ApprovalInitializationStore, "_acquire_file", staticmethod(exit_after_create),
            )
        process = ctx.Process(target=_acquire, args=(layout,))
        process.start()
        process.join(timeout=10)
        if process.is_alive():
            process.kill()
            process.join()
        assert process.exitcode == 81

    _assert_reservation(private)
    before = _entries(public)
    if phase == "before_public_link":
        assert before == {}
        found = _acquire(layout)
        assert (found.event_id, found.state) == (_event("run-1", 1), "empty")
        _assert_reservation(private, owner=found.event_id)
        assert (public / "run.sqlite3").read_bytes() == b""
        return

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
    real_link = os.link

    def synchronized_link(source, destination, *args, **kwargs):
        if destination == "run.sqlite3":
            barrier.wait(timeout=5)
        return real_link(source, destination, *args, **kwargs)

    def contender(private_directory):
        _acquire((private_directory, public))

    with monkeypatch.context() as patch:
        patch.setattr(os, "link", synchronized_link)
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


def test_symlink_appearing_at_publication_is_preserved(layout, monkeypatch):
    private, public = layout
    path = public / "run.sqlite3"
    target = public.parent / "untouched.sqlite3"
    target.write_bytes(b"foreign file")
    real_link = os.link

    def competing_link(source, destination, *args, **kwargs):
        if destination == path.name:
            path.symlink_to(target)
        return real_link(source, destination, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(os, "link", competing_link)
        result = _acquire(layout)
    assert (result.event_id, result.error_code) == (_event("run-1", 1), _MISMATCH)
    assert _acquire(layout) == result
    assert list(_entries(public)) == [path.name]
    assert path.readlink() == target
    assert target.read_bytes() == b"foreign file"
    assert _query(private, "SELECT owner_event_id FROM approval_runs") == [(None,)]
    assert _query(private, "SELECT event_id,code FROM approval_audit") == [
        (result.event_id, _MISMATCH),
    ]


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


def test_owned_public_baseline_commits_together_and_reopens_detached(layout, monkeypatch, tmp_path):
    private, public = layout
    path = public / "run.sqlite3"
    reservation = _acquire(layout)
    inode = path.stat().st_ino
    token = os.getxattr(path, initialization._OWNER_ATTRIBUTE)
    real_connect = sqlite3.connect
    statements = []

    class ObservedConnection(sqlite3.Connection):
        def __exit__(self, *exc):
            with closing(real_connect(path.as_uri() + "?mode=ro", uri=True)) as reader:
                assert reader.execute("SELECT name FROM main.sqlite_schema").fetchall() == []
                assert reader.execute("PRAGMA main.user_version").fetchone() == (0,)
            return super().__exit__(*exc)

    def connect(database, *args, **kwargs):
        if database != path.as_uri() + "?mode=rw":
            return real_connect(database, *args, **kwargs)
        db = real_connect(database, *args, **kwargs, factory=ObservedConnection)
        db.set_trace_callback(statements.append)
        return db

    monkeypatch.setattr(sqlite3, "connect", connect)
    result = _initialize(layout)
    assert (result.event_id, result.generation, result.state, result.error_code) == (
        reservation.event_id, 1, "resume_validation_required", None,
    )
    assert statements.count("BEGIN IMMEDIATE") == statements.count("COMMIT") == 1
    begin = statements.index("BEGIN IMMEDIATE")
    assert statements.index("PRAGMA main.journal_mode") < statements.index(
        "PRAGMA main.journal_mode=WAL",
    ) < begin
    assert begin < next(i for i, sql in enumerate(statements) if "CREATE TABLE" in sql)
    assert path.stat().st_ino == inode
    assert os.getxattr(path, initialization._OWNER_ATTRIBUTE) == token
    _assert_reservation(private, owner=reservation.event_id)
    assert _query(private, "SELECT state FROM approval_runs") == [("pre_registration",)]
    before = _entries(public)
    assert _initialize(layout) == result
    assert _entries(public) == before
    assert statements.count("BEGIN IMMEDIATE") == 1
    moved = path.rename(tmp_path / "detached.sqlite3")
    public.rmdir()
    private.rename(tmp_path / "moved-private")
    archive = RunDB(moved)
    assert archive.run_id() == "run-1"
    with archive.connect() as db:
        assert db.execute("SELECT run,version,head FROM archive").fetchall() == [("run-1", 1, None)]
        assert db.execute(
            "SELECT run, version, CAST(criteria AS BLOB), criteria_hash, cutoff, current FROM runs",
        ).fetchall() == [("run-1", "approval-workflow-v1", _CRITERIA, _HASH, None, None)]
        assert db.execute("PRAGMA main.user_version").fetchone() == (1,)
        assert db.execute("SELECT key,value FROM traffic_meta").fetchall() == [
            ("schema_version", "base-harness-traffic-sqlite-1"),
        ]
        for table in (
            "receipts", "decisions", "alerts", "public_reports", "public_events",
            "capture_script_elements", "traffic_entries",
        ):
            assert db.execute(f"SELECT * FROM {table}").fetchall() == []
    with TrafficStore(moved, read_only=True) as traffic:
        assert traffic.search(run_id="run-1") == ()
    with pytest.raises(KeyError, match="not published"):
        archive.report("run-1", "json")
    assert moved.read_bytes() == before[path.name][1]


@pytest.mark.parametrize(
    "case", ["private_criteria", "policy_snapshot", "public_objective", "path"],
)
def test_public_initialization_rechecks_frozen_inputs(layout, case, monkeypatch):
    private, public = layout
    first = _acquire(layout)
    before = _entries(public)
    changes = (
        {"public_path": public / "different.sqlite3"} if case == "path" else {case: {"other": 1}}
    )

    def forbidden(*args):
        pytest.fail("changed fixed input reached the public file")

    with monkeypatch.context() as patch:
        patch.setattr(initialization, "_owned_public_file", forbidden)
        with pytest.raises(ValueError, match="inputs differ"):
            _initialize(layout, **changes)
        with pytest.raises(ValueError, match="recorded reservation"):
            _initialize(layout, operation_key="other-key")
    assert _entries(public) == before
    _assert_reservation(private, owner=first.event_id)
    assert _initialize(layout).state == "resume_validation_required"


@pytest.mark.parametrize(
    "case", ["no_operation_owner", "replacement", "token", "sidecar", "foreign_schema", "nonwal"],
)
def test_public_initialization_denial_preserves_files(layout, case, monkeypatch):
    private, public = layout
    path = public / "run.sqlite3"
    first = _acquire(layout)
    if case == "no_operation_owner":
        with closing(sqlite3.connect(private / "approval-workflow.sqlite3")) as db, db:
            db.execute("UPDATE approval_db_operations SET owner_event_id=NULL")
    elif case == "replacement":
        path.rename(public / "original.sqlite3")
        path.write_bytes(b"unowned bytes")
    elif case == "token":
        os.setxattr(path, initialization._OWNER_ATTRIBUTE, b"different token")
    elif case == "sidecar":
        Path(f"{path}-wal").write_bytes(b"unowned sidecar")
    elif case == "foreign_schema":
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE unrelated(body BLOB)")
    else:
        assert _initialize(layout).state == "resume_validation_required"
        with closing(sqlite3.connect(path)) as db, db:
            assert db.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",)
    before = _entries(public)
    real_connect = sqlite3.connect

    def connect(database, *args, **kwargs):
        assert database != path.as_uri() + "?mode=rw"
        return real_connect(database, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", connect)
    if case == "no_operation_owner":
        with pytest.raises(ValueError, match="pending owned reservation"):
            _initialize(layout)
        assert _query(private, "SELECT * FROM approval_audit") == []
    else:
        result = _initialize(layout)
        assert (result.event_id, result.state, result.error_code) == (
            first.event_id, "rejected", _MISMATCH,
        )
        assert _initialize(layout) == result
        assert _query(private, "SELECT event_id,code FROM approval_audit") == [
            (first.event_id, _MISMATCH),
        ]
    assert _entries(public) == before


def test_public_initializer_rechecks_path_after_open_before_wal(layout, monkeypatch):
    private, public = layout
    path = public / "run.sqlite3"
    owner = _acquire(layout).event_id
    moved = public / "original.sqlite3"
    real_connect = sqlite3.connect

    def connect(database, *args, **kwargs):
        if database == path.as_uri() + "?mode=rw":
            path.rename(moved)
            path.write_bytes(b"replacement file")
        return real_connect(database, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", connect)
    result = _initialize(layout)
    assert (result.event_id, result.error_code) == (owner, _MISMATCH)
    assert moved.read_bytes() == b""
    assert path.read_bytes() == b"replacement file"
    assert set(_entries(public)) == {path.name, moved.name}
    assert _query(private, "SELECT event_id,code FROM approval_audit") == [(owner, _MISMATCH)]


@pytest.mark.parametrize("failure", ["wal_refused", "ddl", "commit"])
def test_public_initialization_storage_failure_then_retry(layout, failure, monkeypatch):
    private, public = layout
    path = public / "run.sqlite3"
    event_id = _acquire(layout).event_id
    real_connect = sqlite3.connect
    statements = []

    class FaultConnection(sqlite3.Connection):
        def execute(self, sql, parameters=()):
            statements.append(sql)
            if failure == "wal_refused" and sql == "PRAGMA main.journal_mode=WAL":
                return super().execute("PRAGMA main.journal_mode", parameters)
            return super().execute(sql, parameters)

    def authorizer(action, arg1, arg2, schema, _trigger):
        if failure == "ddl" and (action, arg1, arg2, schema) == (
            sqlite3.SQLITE_PRAGMA, "user_version", "1", "main",
        ):
            return sqlite3.SQLITE_DENY
        if failure == "commit" and (action, arg1) == (sqlite3.SQLITE_TRANSACTION, "COMMIT"):
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    def connect(database, *args, **kwargs):
        if database != path.as_uri() + "?mode=rw":
            return real_connect(database, *args, **kwargs)
        db = real_connect(database, *args, **kwargs, factory=FaultConnection)
        db.set_authorizer(authorizer)
        return db

    with monkeypatch.context() as patch:
        patch.setattr(sqlite3, "connect", connect)
        with pytest.raises(sqlite3.DatabaseError, match="requires WAL|not authorized"):
            _initialize(layout)
    assert ("BEGIN IMMEDIATE" in statements) == (failure != "wal_refused")
    if failure == "wal_refused":
        assert path.read_bytes() == b""
    else:
        assert path.read_bytes()[18:20] == b"\x02\x02"
        with closing(real_connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
            assert db.execute("SELECT name FROM main.sqlite_schema").fetchall() == []
            assert db.execute("PRAGMA main.user_version").fetchone() == (0,)
    _assert_reservation(private, owner=event_id)
    result = _initialize(layout)
    assert (result.event_id, result.state) == (event_id, "resume_validation_required")


def test_public_initializer_needs_immediate_lock_and_can_retry(layout, monkeypatch):
    private, public = layout
    path = public / "run.sqlite3"
    owner = _acquire(layout).event_id
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA main.journal_mode=WAL").fetchone() == ("wal",)
    ctx = multiprocessing.get_context("fork")
    locked, release = ctx.Event(), ctx.Event()
    real_connect = sqlite3.connect

    def hold_lock():
        with closing(real_connect(path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            locked.set()
            assert release.wait(timeout=10)

    def connect(database, *args, **kwargs):
        if database == path.as_uri() + "?mode=rw":
            kwargs["timeout"] = 0
        return real_connect(database, *args, **kwargs)

    child = ctx.Process(target=hold_lock)
    child.start()
    try:
        assert locked.wait(timeout=10)
        before = _entries(public)
        with monkeypatch.context() as patch:
            patch.setattr(sqlite3, "connect", connect)
            with pytest.raises(sqlite3.OperationalError) as error:
                _initialize(layout)
        assert error.value.sqlite_errorcode == sqlite3.SQLITE_BUSY
        assert _entries(public) == before
        _assert_reservation(private, owner=owner)
    finally:
        release.set()
        child.join(timeout=10)
        if child.is_alive():
            child.kill()
            child.join()
    assert child.exitcode == 0
    assert _initialize(layout).state == "resume_validation_required"


@pytest.mark.parametrize("phase", ["wal_confirmed", "before_commit", "after_commit"])
def test_public_initializer_retries_same_event_after_process_exit(layout, phase, monkeypatch):
    private, public = layout
    path = public / "run.sqlite3"
    event_id = _acquire(layout).event_id
    real_connect = sqlite3.connect

    class ExitConnection(sqlite3.Connection):
        def execute(self, sql, parameters=()):
            cursor = super().execute(sql, parameters)
            if phase == "wal_confirmed" and sql == "PRAGMA main.synchronous=FULL":
                os._exit(81)
            return cursor

        def __exit__(self, *exc):
            if phase == "before_commit":
                os._exit(81)
            super().__exit__(*exc)
            os._exit(81)

    def connect(database, *args, **kwargs):
        if database == path.as_uri() + "?mode=rw":
            return real_connect(database, *args, **kwargs, factory=ExitConnection)
        return real_connect(database, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(sqlite3, "connect", connect)
        child = multiprocessing.get_context("fork").Process(target=_initialize, args=(layout,))
        child.start()
        child.join(timeout=10)
        if child.is_alive():
            child.kill()
            child.join()
        assert child.exitcode == 81

    _assert_reservation(private, owner=event_id)
    before = _entries(public)
    assert path.read_bytes()[18:20] == b"\x02\x02"
    if phase == "after_commit":
        assert before[f"{path.name}-wal"][1]

        def no_write_open(database, *args, **kwargs):
            assert database != path.as_uri() + "?mode=rw"
            return real_connect(database, *args, **kwargs)

        monkeypatch.setattr(sqlite3, "connect", no_write_open)
    else:
        assert _acquire(layout).state == "empty"
        assert _complete_registration(layout).state == "empty"
        assert _entries(public) == before
    result = _initialize(layout)
    assert (result.event_id, result.state) == (event_id, "resume_validation_required")
    if phase == "after_commit":
        assert _entries(public) == before
    _assert_reservation(private, owner=event_id)
    before_registration = _entries(public)
    registered = _complete_registration(layout)
    assert (registered.event_id, registered.state) == (event_id, "registered")
    assert _entries(public) == before_registration


def _exit_at_wal_progress(db, step):
    calls = 0

    def exit_during_pragma():
        nonlocal calls
        calls += 1
        if calls == step:
            os._exit(81)
        return 0

    db.set_progress_handler(exit_during_pragma, 1)


def _run_until_process_exit(target):
    child = multiprocessing.get_context("fork").Process(target=target)
    child.start()
    child.join(timeout=10)
    if child.is_alive():
        child.kill()
        child.join()
    assert child.exitcode == 81


@pytest.mark.parametrize("step", [3, 6])
@pytest.mark.parametrize("generation", [1, 2])
def test_wal_pragma_process_exit_allows_same_key_retry(layout, step, generation, monkeypatch):
    private, public = layout
    path = public / "run.sqlite3"
    owner = _acquire(layout).event_id
    key = "operator-key"
    if generation == 2:
        sidecar = Path(f"{path}-wal")
        sidecar.write_bytes(b"foreign sidecar")
        assert _acquire(layout).error_code == _MISMATCH
        assert sidecar.read_bytes() == b"foreign sidecar"
        sidecar.rename(public.parent / "foreign-wal")
        key = "second-key"
        assert _acquire(layout, operation_key=key).event_id == _event("run-1", generation)
    expected_audit = [] if generation == 1 else [(owner, _MISMATCH)]
    event = _event("run-1", generation)
    info = path.stat()
    token = os.getxattr(path, initialization._OWNER_ATTRIBUTE)
    real_connect = sqlite3.connect

    class ExitConnection(sqlite3.Connection):
        def execute(self, sql, parameters=()):
            if sql == "PRAGMA main.journal_mode=WAL":
                _exit_at_wal_progress(self, step)
            return super().execute(sql, parameters)

    def connect(database, *args, **kwargs):
        if database == path.as_uri() + "?mode=rw":
            return real_connect(database, *args, **kwargs, factory=ExitConnection)
        return real_connect(database, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(sqlite3, "connect", connect)
        _run_until_process_exit(lambda: _initialize(layout, operation_key=key))

    before = _entries(public)
    result = _acquire(layout, operation_key=key)
    sizes = {name: len(data) for name, (_, data) in before.items()}
    assert result.state == "empty", (result, sizes)
    assert result.event_id == event
    assert _entries(public) == before
    assert set(before) == {path.name}
    assert len(before[path.name][1]) == (0 if step == 3 else 4096)
    result = _initialize(layout, operation_key=key)
    assert (result.event_id, result.generation, result.state) == (
        event, generation, "resume_validation_required",
    )
    assert (path.stat().st_dev, path.stat().st_ino) == (info.st_dev, info.st_ino)
    assert os.getxattr(path, initialization._OWNER_ATTRIBUTE) == token
    assert _query(private, "SELECT event_id,code FROM approval_audit") == expected_audit
    assert _query(
        private, "SELECT error_code,owner_event_id FROM approval_db_operations "
        f"WHERE generation={generation}",
    ) == [(None, owner)]
    assert _query(private, "SELECT state FROM approval_runs") == [("pre_registration",)]
    with RunDB(path).connect() as db:
        assert db.execute("SELECT run,head FROM archive").fetchall() == [("run-1", None)]
        assert db.execute(
            "SELECT CAST(criteria AS BLOB),criteria_hash,cutoff,current FROM runs",
        ).fetchall() == [(_CRITERIA, _HASH, None, None)]


@pytest.mark.parametrize("size", [0, 4096])
def test_owned_rollback_residue_is_busy_and_preserved(layout, size):
    private, public = layout
    path = public / "run.sqlite3"
    journal = Path(f"{path}-journal")
    owner = _acquire(layout).event_id

    def leave_rollback_journal():
        with closing(sqlite3.connect(path)) as db:
            if size == 0:
                db.execute("PRAGMA main.journal_mode").fetchone()
                _exit_at_wal_progress(db, 3)
                db.execute("PRAGMA main.journal_mode=WAL").fetchone()
            else:
                db.execute("VACUUM")
                db.execute("BEGIN IMMEDIATE")
                db.execute("PRAGMA main.user_version=7")
                os._exit(81)

    _run_until_process_exit(leave_rollback_journal)
    before = _entries(public)
    assert len(before[path.name][1]) == size
    assert len(before[journal.name][1]) == (512 if size == 0 else 4616)
    for operation in (_acquire, _initialize):
        with pytest.raises(TrafficStoreBusy) as error:
            operation(layout)
        assert error.value.reason == TrafficReadWait.ROLLBACK_JOURNAL_PRESENT
        assert _entries(public) == before
        _assert_reservation(private, owner=owner)
    # The test knows who produced the residue and acts as the store owner.
    # The initializer itself leaves it in place because it has no proof of this.
    moved = journal.rename(public.parent / journal.name)
    assert _acquire(layout).event_id == owner
    assert _initialize(layout).state == "resume_validation_required"
    assert moved.read_bytes() == before[journal.name][1]


@pytest.mark.parametrize("kind", ["replacement", "symlink", "hardlink"])
def test_owned_file_does_not_authorize_replaced_or_linked_journal(layout, kind):
    private, public = layout
    path = public / "run.sqlite3"
    owner = _acquire(layout).event_id
    source = public.parent / "foreign-journal"
    source.write_bytes(b"foreign journal payload")
    journal = Path(f"{path}-journal")
    if kind == "replacement":
        journal.write_bytes(b"previous journal")
        journal.rename(public.parent / "previous-journal")
        journal.write_bytes(source.read_bytes())
    elif kind == "symlink":
        journal.symlink_to(source)
    else:
        journal.hardlink_to(source)
    before = _entries(public)
    if kind == "replacement":
        with pytest.raises(TrafficStoreBusy) as error:
            _initialize(layout)
        assert error.value.reason == TrafficReadWait.ROLLBACK_JOURNAL_PRESENT
        _assert_reservation(private, owner=owner)
    else:
        assert _initialize(layout).error_code == _MISMATCH
        assert _query(private, "SELECT event_id,code FROM approval_audit") == [(owner, _MISMATCH)]
    assert _entries(public) == before
    assert source.read_bytes() == b"foreign journal payload"


def test_wal_transition_rechecks_sidecars_after_memory_mode(layout, monkeypatch):
    private, public = layout
    path = public / "run.sqlite3"
    journal = Path(f"{path}-journal")
    owner = _acquire(layout).event_id
    real_connect = sqlite3.connect

    class JournalArrival(sqlite3.Connection):
        def execute(self, sql, parameters=()):
            assert sql != "PRAGMA main.journal_mode=WAL"
            result = super().execute(sql, parameters)
            if sql == "PRAGMA main.journal_mode=MEMORY":
                journal.write_bytes(b"foreign journal")
            return result

    def connect(database, *args, **kwargs):
        if database == path.as_uri() + "?mode=rw":
            return real_connect(database, *args, **kwargs, factory=JournalArrival)
        return real_connect(database, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(sqlite3, "connect", connect)
        with pytest.raises(TrafficStoreBusy) as error:
            _initialize(layout)
    assert error.value.reason == TrafficReadWait.SNAPSHOT_UNAVAILABLE
    assert path.read_bytes() == b""
    assert journal.read_bytes() == b"foreign journal"
    _assert_reservation(private, owner=owner)


@pytest.mark.parametrize("operation", [_acquire, _initialize])
@pytest.mark.parametrize(("changes", "expected"), [
    (("DROP TABLE runs",), _MISMATCH),
    (("DELETE FROM archive",), _MISMATCH),
    (("DELETE FROM runs",), _MISMATCH),
    (("UPDATE runs SET criteria='{}'",), _MISMATCH),
    (("UPDATE runs SET criteria_hash='wrong'",), _MISMATCH),
    (("UPDATE runs SET version='csv-summary-v2'",), _MISMATCH),
    (("UPDATE runs SET current='missing',cutoff=1",), _MISMATCH),
    (("UPDATE archive SET head=0",), "publication_metadata_invalid"),
    (("UPDATE archive SET head=0",
      "INSERT INTO public_reports VALUES (0,'{}',x'7b7d',x'23')"), _MISMATCH),
    (("UPDATE archive SET ended_at='unexpected end'",), _MISMATCH),
    (("ALTER TABLE receipts DROP COLUMN data",), _MISMATCH),
    (("DROP TABLE capture_script_elements",), _MISMATCH),
    (("PRAGMA user_version=7",), _MISMATCH),
    (("DELETE FROM traffic_meta",), _MISMATCH),
    (("CREATE TABLE unexpected(value TEXT)",), _MISMATCH),
    (("INSERT INTO capture_script_elements VALUES (1,'[]')",), _MISMATCH),
    (("INSERT INTO traffic_entries(run_id,transaction_id,created_at,record_json) "
      "VALUES ('other-run','tx','fixed','{}')",), _MISMATCH),
    (("INSERT INTO decisions VALUES ('orphan','run-1','','{}')",), _MISMATCH),
    (("INSERT INTO receipts(seq,run) VALUES (1,'run-1')",), _MISMATCH),
    (("INSERT INTO alerts VALUES ('run-1',NULL,'unexpected')",), _MISMATCH),
    (("INSERT INTO public_events VALUES (1,'','engine_run_finished','{}')",), _MISMATCH),
    (("INSERT INTO public_revalidation VALUES ('check','{}')",), _MISMATCH),
    (("INSERT INTO decisions VALUES ('orphan','run-1','','{}')",
      "INSERT INTO public_reports VALUES (0,'{}',x'7b7d',x'23')"), "publication_metadata_invalid"),
])
def test_resume_validates_owned_commit(layout, monkeypatch, operation, changes, expected):
    private, public = layout
    path = public / "run.sqlite3"
    owner = _acquire(layout).event_id
    assert _initialize(layout).state == "resume_validation_required"
    with closing(sqlite3.connect(path)) as writer, writer:
        writer.execute("BEGIN IMMEDIATE")
        for sql in changes:
            writer.execute(sql)
    before = _entries(public)
    frozen = _query(private, "SELECT * FROM approval_runs")
    real_connect = sqlite3.connect

    def no_public_write(database, *args, **kwargs):
        assert database != path.as_uri() + "?mode=rw"
        return real_connect(database, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", no_public_write)
    result = operation(layout)
    assert (result.event_id, result.state, result.error_code) == (owner, "rejected", expected)
    assert _entries(public) == before
    assert _query(private, "SELECT * FROM approval_runs") == frozen
    assert _query(private, "SELECT error_code FROM approval_db_operations") == [(expected,)]
    after = _entries(private)
    assert _acquire(layout) == _initialize(layout) == result
    assert _entries(private) == after
    assert _entries(public) == before
    assert _query(private, "SELECT event_id,code FROM approval_audit") == [(owner, expected)]


@pytest.mark.parametrize("operation", [_acquire, _initialize])
def test_resume_retry_after_same_inode_wal_changes(layout, monkeypatch, operation):
    private, public = layout
    path = public / "run.sqlite3"
    owner = _acquire(layout).event_id
    assert _initialize(layout).state == "resume_validation_required"
    private_before = _entries(private)
    copy_snapshot = initialization.copy_wal_snapshot
    observed = []
    with closing(sqlite3.connect(path)) as writer:
        writer.execute("PRAGMA wal_autocheckpoint=0")
        with writer:
            writer.execute("UPDATE runs SET criteria='{}'")
        before = _entries(public)

        def repair_after_copy(*args):
            uri = copy_snapshot(*args)
            with writer:
                writer.execute("UPDATE runs SET criteria=?", (_CRITERIA.decode(),))
            observed.append(_entries(public))
            return uri

        with monkeypatch.context() as patch:
            patch.setattr(initialization, "copy_wal_snapshot", repair_after_copy)
            with pytest.raises(TrafficStoreBusy, match="WAL changed"):
                operation(layout)
        wal = path.name + "-wal"
        assert observed[0][wal][0] == before[wal][0]
        assert observed[0][wal][1] != before[wal][1]
        assert _entries(public) == observed[0]
        assert _entries(private) == private_before
        result = operation(layout)
        assert (result.event_id, result.state) == (owner, "resume_validation_required")
        assert _entries(public) == observed[0]
        assert _entries(private) == private_before


@pytest.mark.parametrize("operation", [_acquire, _initialize])
def test_resume_rejects_original_non_wal_header_without_writing(layout, operation):
    private, public = layout
    path = public / "run.sqlite3"
    owner = _acquire(layout).event_id
    assert _initialize(layout).state == "resume_validation_required"
    with closing(sqlite3.connect(path)) as writer:
        assert writer.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",)
    before = _entries(public)
    result = operation(layout)
    assert (result.event_id, result.state, result.error_code) == (owner, "rejected", _MISMATCH)
    assert _entries(public) == before
    assert _query(private, "SELECT event_id,code FROM approval_audit") == [(owner, _MISMATCH)]


@pytest.mark.parametrize("operation", [_acquire, _initialize])
def test_resume_rejects_damage_present_only_in_committed_wal(layout, operation):
    private, public = layout
    path = public / "run.sqlite3"
    owner = _acquire(layout).event_id
    assert _initialize(layout).state == "resume_validation_required"
    with closing(sqlite3.connect(path)) as writer:
        writer.execute("PRAGMA wal_autocheckpoint=0")
        with writer:
            writer.execute("INSERT INTO capture_script_elements VALUES (1,'[]')")
        with closing(sqlite3.connect(path.as_uri() + "?immutable=1", uri=True)) as main_only:
            assert main_only.execute("SELECT * FROM capture_script_elements").fetchall() == []
        before = _entries(public)
        assert before[path.name + "-wal"][1]
        result = operation(layout)
        assert (result.event_id, result.state, result.error_code) == (owner, "rejected", _MISMATCH)
        assert _entries(public) == before
    assert _query(private, "SELECT event_id,code FROM approval_audit") == [(owner, _MISMATCH)]


@pytest.mark.parametrize("operation", [_acquire, _initialize])
def test_resume_rechecks_owner_token_on_committed_file(layout, operation):
    private, public = layout
    path = public / "run.sqlite3"
    owner = _acquire(layout).event_id
    assert _initialize(layout).state == "resume_validation_required"
    os.setxattr(path, initialization._OWNER_ATTRIBUTE, b"unrelated owner")
    before = _entries(public)
    result = operation(layout)
    assert (result.event_id, result.state, result.error_code) == (owner, "rejected", _MISMATCH)
    assert _entries(public) == before
    assert os.getxattr(path, initialization._OWNER_ATTRIBUTE) == b"unrelated owner"
    assert _query(private, "SELECT event_id,code FROM approval_audit") == [(owner, _MISMATCH)]


def _registration(private):
    return _query(private, "SELECT state,registration_event_id FROM approval_runs")


def test_registration_requires_public_commit_and_replays_without_io(layout, monkeypatch):
    private, public = layout
    path = public / "run.sqlite3"
    owner = _acquire(layout).event_id
    assert _complete_registration(layout).state == "empty"
    assert path.read_bytes() == b""
    assert _registration(private) == [("pre_registration", None)]
    assert _initialize(layout).state == "resume_validation_required"
    before = _entries(public)
    real_connect = sqlite3.connect

    def connect_read_only(database, *args, **kwargs):
        assert database != path.as_uri() + "?mode=rw"
        return real_connect(database, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", connect_read_only)
    result = _complete_registration(layout)
    assert (result.event_id, result.generation, result.state) == (owner, 1, "registered")
    assert _entries(public) == before
    assert _registration(private) == [("registered", owner)]
    _assert_reservation(private, owner=owner)  # Same reserved event, owner, and empty audit.
    private_before = _entries(private)

    def no_public_io(*args):
        pytest.fail("finalized registration touched the public file")

    monkeypatch.setattr(initialization, "_owned_public_file", no_public_io)
    assert _acquire(layout) == _initialize(layout) == _complete_registration(layout) == result
    with pytest.raises(ValueError, match="inputs differ"):
        _complete_registration(layout, private_criteria={"different": True})
    with pytest.raises(ValueError, match="recorded reservation"):
        _complete_registration(layout, operation_key="unrelated")
    with pytest.raises(ValueError, match="already registered"):
        _acquire(layout, operation_key="unrelated")
    assert _entries(private) == private_before
    assert _entries(public) == before
    restored = private.rename(private.with_name("restored-private"))
    public.rename(public.with_name("detached-public"))
    assert _complete_registration((restored, public)) == result
    assert _entries(restored) == private_before


def test_registration_records_current_event_and_preserves_original_owner(layout):
    private, public = layout
    path = public / "run.sqlite3"
    first = _acquire(layout).event_id
    sidecar = Path(f"{path}-wal")
    sidecar.write_bytes(b"unexpected original sidecar")
    denied = _acquire(layout)
    assert (denied.event_id, denied.error_code) == (first, _MISMATCH)
    sidecar.rename(public.parent / "displaced-wal")
    key = "second-key"
    second = _acquire(layout, operation_key=key).event_id
    assert _initialize(layout, operation_key=key).state == "resume_validation_required"
    before = _entries(public)
    completed = _complete_registration(layout, operation_key=key)
    assert (completed.event_id, completed.generation, completed.state) == (second, 2, "registered")
    assert _complete_registration(layout) == denied
    assert _complete_registration(layout, operation_key=key) == completed
    assert _query(
        private, "SELECT initialization_event_id,owner_event_id,registration_event_id "
        "FROM approval_runs",
    ) == [(first, first, second)]
    assert _query(private, "SELECT event_id,code FROM approval_audit") == [(first, _MISMATCH)]
    assert _entries(public) == before


@pytest.mark.parametrize(("sql", "error"), [
    ("DELETE FROM traffic_meta", _MISMATCH),
    ("INSERT INTO public_reports VALUES (0,'{}',x'7b7d',x'23')", "publication_metadata_invalid"),
])
def test_registration_fails_closed_on_stable_public_damage(layout, sql, error):
    private, public = layout
    path = public / "run.sqlite3"
    owner = _acquire(layout).event_id
    assert _initialize(layout).state == "resume_validation_required"
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(sql)
    before = _entries(public)
    result = _complete_registration(layout)
    assert (result.event_id, result.state, result.error_code) == (owner, "rejected", error)
    assert _registration(private) == [("pre_registration", None)]
    after = _entries(private)
    assert _complete_registration(layout) == _initialize(layout) == _acquire(layout) == result
    assert _entries(private) == after
    assert _entries(public) == before
    assert _query(private, "SELECT event_id,code FROM approval_audit") == [(owner, error)]


@pytest.mark.parametrize("phase", ["before_private_commit", "after_private_commit"])
def test_registration_survives_process_exit_on_private_commit(layout, monkeypatch, phase):
    private, public = layout
    private_path = private / "approval-workflow.sqlite3"
    owner = _acquire(layout).event_id
    assert _initialize(layout).state == "resume_validation_required"
    before = _entries(public)
    real_connect = sqlite3.connect

    class ExitConnection(sqlite3.Connection):
        def commit(self):
            if phase == "after_private_commit":
                super().commit()
            os._exit(81)

    def connect(database, *args, **kwargs):
        if database == private_path.as_uri() + "?mode=rw":
            kwargs["factory"] = ExitConnection
        return real_connect(database, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(sqlite3, "connect", connect)
        _run_until_process_exit(lambda: _complete_registration(layout))
    expected = (
        ("registered", owner) if phase == "after_private_commit" else ("pre_registration", None)
    )
    assert _registration(private) == [expected]
    _assert_reservation(private, owner=owner)
    assert _entries(public) == before
    result = _complete_registration(layout)
    assert (result.event_id, result.state) == (owner, "registered")
    assert _registration(private) == [("registered", owner)]
    assert _entries(public) == before


def test_registration_serializes_same_key_and_checks_public_once(layout, monkeypatch):
    private, public = layout
    owner = _acquire(layout).event_id
    assert _initialize(layout).state == "resume_validation_required"
    before = _entries(public)
    inspect = initialization._inspect_public
    checks = []
    barrier = Barrier(2)

    def counted(*args, **kwargs):
        checks.append("public inspection")
        return inspect(*args, **kwargs)

    def worker():
        barrier.wait(timeout=5)
        return _complete_registration(layout)

    monkeypatch.setattr(initialization, "_inspect_public", counted)
    with ThreadPoolExecutor(max_workers=2) as pool:
        pending = [pool.submit(worker) for _ in range(2)]
        first, second = [future.result(timeout=10) for future in pending]
    assert checks == ["public inspection"]
    assert first == second
    assert (first.event_id, first.state) == (owner, "registered")
    assert _registration(private) == [("registered", owner)]
    _assert_reservation(private, owner=owner)
    assert _entries(public) == before


def test_registration_checks_pending_file_again_after_private_update(layout, monkeypatch):
    private, public = layout
    private_path = private / "approval-workflow.sqlite3"
    path = public / "run.sqlite3"
    owner = _acquire(layout).event_id
    assert _initialize(layout).state == "resume_validation_required"
    original = path.read_bytes()
    real_connect = sqlite3.connect

    class ReplaceAfterUpdate(sqlite3.Connection):
        def execute(self, sql, parameters=()):
            cursor = super().execute(sql, parameters)
            if sql.startswith("UPDATE approval_runs SET state='registered'"):
                path.rename(public / "original.sqlite3")
                path.write_bytes(b"replacement")
            return cursor

    def connect(database, *args, **kwargs):
        if database == private_path.as_uri() + "?mode=rw":
            kwargs["factory"] = ReplaceAfterUpdate
        return real_connect(database, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", connect)
    found = _complete_registration(layout)
    assert (found.event_id, found.state, found.error_code) == (owner, "rejected", _MISMATCH)
    assert _registration(private) == [("pre_registration", None)]
    assert (public / "original.sqlite3").read_bytes() == original
    assert path.read_bytes() == b"replacement"
    assert _query(private, "SELECT event_id,code FROM approval_audit") == [(owner, _MISMATCH)]


def test_registration_retries_same_key_after_wal_changes_at_private_update(layout, monkeypatch):
    private, public = layout
    private_path = private / "approval-workflow.sqlite3"
    path = public / "run.sqlite3"
    owner = _acquire(layout).event_id
    assert _initialize(layout).state == "resume_validation_required"
    private_before = _entries(private)
    real_connect = sqlite3.connect
    observed = []
    with closing(real_connect(path)) as writer:
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.execute("CREATE INDEX compatible_events_index ON public_events(event)")
        wal = path.name + "-wal"
        wal_inode = _entries(public)[wal][0]

        class AppendAfterUpdate(sqlite3.Connection):
            def execute(self, sql, parameters=()):
                cursor = super().execute(sql, parameters)
                if sql.startswith("UPDATE approval_runs SET state='registered'"):
                    with writer:
                        writer.execute("UPDATE runs SET cutoff=7")
                    observed.append(_entries(public))
                return cursor

        def connect(database, *args, **kwargs):
            if database == private_path.as_uri() + "?mode=rw":
                kwargs["factory"] = AppendAfterUpdate
            return real_connect(database, *args, **kwargs)

        with monkeypatch.context() as patch:
            patch.setattr(sqlite3, "connect", connect)
            with pytest.raises(TrafficStoreBusy, match="WAL changed"):
                _complete_registration(layout)
        assert observed[0][wal][0] == wal_inode
        assert _entries(public) == observed[0]
        assert _entries(private) == private_before
        assert _registration(private) == [("pre_registration", None)]
        with writer:
            writer.execute("UPDATE runs SET cutoff=NULL")
        before_retry = _entries(public)
        result = _complete_registration(layout)
        assert (result.event_id, result.state) == (owner, "registered")
        assert _entries(public) == before_retry
    assert _registration(private) == [("registered", owner)]
    assert _query(private, "SELECT * FROM approval_audit") == []


def test_registration_upgrades_existing_private_v1_reservation(layout):
    private, public = layout
    owner = _acquire(layout).event_id
    assert _initialize(layout).state == "resume_validation_required"
    before = _entries(public)
    with closing(sqlite3.connect(private / "approval-workflow.sqlite3")) as db, db:
        db.execute("DROP TABLE IF EXISTS approval_publication_recoveries")
        db.execute("DROP TABLE IF EXISTS approval_publication_reservations")
        db.execute("DROP TABLE IF EXISTS approval_candidate_failures")
        db.execute("DROP TABLE IF EXISTS approval_candidates")
        columns = {row[1] for row in db.execute("PRAGMA table_info(approval_runs)")}
        if "registration_event_id" in columns:
            db.execute("ALTER TABLE approval_runs DROP COLUMN registration_event_id")
        operation_columns = {
            row[1] for row in db.execute("PRAGMA table_info(approval_db_operations)")
        }
        for column in ("resume_result", "resume_registration_event_id"):
            if column in operation_columns:
                db.execute(f"ALTER TABLE approval_db_operations DROP COLUMN {column}")
        db.execute("DROP TABLE approval_correction_request_audit")
        db.execute("DROP TABLE approval_correction_recoveries")
        db.execute("DROP TABLE approval_correction_reservations")
        db.execute("DROP TABLE approval_corrections")
        db.execute("PRAGMA user_version=1")
    result = _complete_registration(layout)
    assert (result.event_id, result.state) == (owner, "registered")
    assert _query(private, "PRAGMA user_version") == [(14,)]
    assert _registration(private) == [("registered", owner)]
    assert _entries(public) == before


def _resume_registered(layout, **overrides):
    private, public = layout
    args = _arguments(layout, {
        "operation_key": "resume-key",
        "registration_event_id": _event("run-1", 1),
        "registration_generation": 1,
    } | overrides)
    return ApprovalInitializationStore(private, public).resume_before_publication(**args)


def _registered_run(layout, **overrides):
    _acquire(layout, **overrides)
    assert _initialize(layout, **overrides).state == "resume_validation_required"
    result = _complete_registration(layout, **overrides)
    assert result.state == "registered"
    return result


def _resume_rows(private):
    return _query(
        private, "SELECT generation,event_id,error_code,resume_registration_event_id,"
        "resume_result FROM approval_db_operations WHERE kind='resume' ORDER BY generation",
    )


def test_registered_resume_distinguishes_new_check_from_historical_replay(layout, monkeypatch):
    private, public = layout
    path = public / "run.sqlite3"
    registered = _registered_run(layout)
    committed = _entries(public)
    event = _event("run-1", 1, "resume")
    inspect = initialization._inspect_public
    observations = []

    def check_reservation(*args, **kwargs):
        observations.append(_resume_rows(private))
        return inspect(*args, **kwargs)

    monkeypatch.setattr(initialization, "_inspect_public", check_reservation)
    result = _resume_registered(layout)
    assert (result.event_id, result.generation, result.state) == (event, 1, "unpublished_validated")
    assert observations == [[(1, event, None, registered.event_id, None)]]
    assert _entries(public) == committed
    assert _registration(private) == [("registered", registered.event_id)]
    assert _query(private, "SELECT * FROM approval_audit") == []
    assert _resume_rows(private) == [(1, event, None, registered.event_id, "unpublished_validated")]

    path.rename(public / "displaced.sqlite3")
    path.write_bytes(b"replacement")
    replaced, private_before = _entries(public), _entries(private)
    assert _complete_registration(layout) == registered
    assert _resume_registered(layout) == result
    assert _entries(private) == private_before
    denied = _resume_registered(layout, operation_key="fresh-resume")
    assert (denied.event_id, denied.generation, denied.error_code) == (
        _event("run-1", 2, "resume"), 2, _MISMATCH,
    )
    assert _entries(public) == replaced
    assert _query(private, "SELECT event_id,code FROM approval_audit") == [
        (denied.event_id, _MISMATCH),
    ]


@pytest.mark.parametrize(("case", "error"), [
    ("missing", _MISMATCH), ("token", _MISMATCH), ("nonwal", _MISMATCH),
    ("criteria", _MISMATCH), ("traffic", _MISMATCH), ("decision", _MISMATCH),
    ("orphan_revision", "publication_metadata_invalid"),
    ("missing_head_revision", "publication_metadata_invalid"),
])
def test_registered_resume_rejects_current_damage_without_rewriting_original(layout, case, error):
    private, public = layout
    path = public / "run.sqlite3"
    registered = _registered_run(layout)
    if case == "missing":
        path.rename(public.parent / "missing.sqlite3")
    elif case == "token":
        os.setxattr(path, initialization._OWNER_ATTRIBUTE, b"other token")
    else:
        changes = {
            "nonwal": "PRAGMA journal_mode=DELETE",
            "criteria": "UPDATE runs SET criteria_hash='different'",
            "traffic": "INSERT INTO capture_script_elements VALUES(1,'[]')",
            "decision": "INSERT INTO decisions VALUES('orphan','run-1','','{}')",
            "orphan_revision": "INSERT INTO public_reports VALUES (0,'{}',x'7b7d',x'23')",
            "missing_head_revision": "UPDATE archive SET head=0",
        }
        with closing(sqlite3.connect(path)) as writer, writer:
            writer.execute(changes[case]).fetchall()
    before = _entries(public)
    frozen = _query(private, "SELECT * FROM approval_runs")
    result = _resume_registered(layout)
    event = _event("run-1", 1, "resume")
    assert (result.event_id, result.state, result.error_code) == (event, "rejected", error)
    assert _resume_registered(layout) == result
    assert _complete_registration(layout) == registered
    assert _entries(public) == before
    assert _query(private, "SELECT * FROM approval_runs") == frozen
    assert _query(private, "SELECT event_id,code FROM approval_audit") == [(event, error)]
    assert _resume_rows(private) == [(1, event, error, registered.event_id, None)]


def _fixture_markdown(decision, revision=0, *, table=False):
    outcome = f"`{decision['objective_outcome']}`"
    verdict = f"`{decision['id']}` · `{decision['assessment']}` · {decision['reason']}"
    if table:
        header = [f"| 목표 결과 | {outcome} |", f"| 판정 | {verdict} |"]
    else:
        header = [f"- **목표 결과:** {outcome}", f"- **판정:** {verdict}"]
    lines = ["# 고정 보고서", *header, "", "## 근거", "공개 기록"]
    if revision:
        correction = decision["correction"]
        lines.extend([
            "", f"## 운영자 정정 · {revision}",
            f"- 정정 종류: `{correction['kind']}`", f"- 메모 해시: `{correction['note_sha256']}`",
        ])
    return ("\r\n".join(lines) + "\r\n").encode()


def _store_fixture_markdown(writer, revision, markdown):
    writer.execute(
        "UPDATE public_reports SET markdown=?,meta=json_set(meta,'$.markdown_sha256',?) "
        "WHERE revision=?", (markdown, hashlib.sha256(markdown).hexdigest(), revision),
    )


def _seed_published_head(writer, *, traffic=True, objective=_PUBLIC_OBJECTIVE, work=None):
    criteria_hash = _fixture_decision_id(objective)
    decision_id = _fixture_decision_id([
        "approval-workflow-v1", "initial", "run-1", criteria_hash, 1,
        "completed", "planner_completed", None,
    ])
    decision = {
        "id": decision_id, "run": "run-1", "version": "approval-workflow-v1",
        "parent": "", "criteria_hash": criteria_hash, "cutoff": 1, "status": "completed",
        "stop_reason": "planner_completed", "deadline_phase": None, "assessment": "complete",
        "objective_outcome": "achieved", "reason": "verified", "reasons": [],
        "unfinished": [], "work_items": [],
    }
    item_decision, records, refs = work if work is not None else ({}, {}, {})
    decision.update(item_decision)
    record = b'{"request":{"method":"GET"},"response":{"status":200}}'
    references = [{"id": "tx-1", "worker_run_id": "worker-1",
                   "sha256": hashlib.sha256(record).hexdigest()}] if traffic else []
    report = json.dumps({
        "schema_version": "base-harness-approval-workflow-rev-1",
        "run_id": "run-1", "revision": 0, "settlement": decision,
        "objective": objective, "work_records": records, "work_record_refs": refs,
        "note": "고정 원문",
        "reviewed_evidence_supply": {
            "traffic": {"status": "complete", "items": references},
            "snapshot": {"status": "complete", "items": []},
            "worker_summary": {"status": "complete", "items": []},
        },
    }, ensure_ascii=False, indent=2).encode() + b"\r\n"
    markdown = _fixture_markdown(decision)
    meta = json.dumps({
        "schema_version": 2, "run_id": "run-1", "revision": 0, "decision_id": decision["id"],
        "json_sha256": hashlib.sha256(report).hexdigest(),
        "markdown_sha256": hashlib.sha256(markdown).hexdigest(),
    })
    with writer:
        writer.execute("BEGIN IMMEDIATE")
        writer.execute("INSERT INTO decisions VALUES (?,'run-1','',?)", (
            decision_id, json.dumps(decision),
        ))
        writer.execute("UPDATE runs SET current=?,cutoff=1", (decision_id,))
        writer.execute("INSERT INTO public_reports VALUES (0,?,?,?)", (meta, report, markdown))
        writer.execute("UPDATE archive SET head=0,ended_at='fixed-end'")
        if traffic:
            writer.execute(
                "INSERT INTO traffic_entries "
                "(run_id,transaction_id,worker_run_id,created_at,record_json) "
                "VALUES ('run-1','tx-1','worker-1','fixed-time',?)", (record.decode(),),
            )
    return report, markdown


def _fixed_work_projection(*, complete=True, run="run-1", item_id="item-1", request="request-1"):
    request_id = request if complete else None
    owner = {"run_id": run, "item_id": item_id, "approval_request_id": request_id}
    refs = {}

    def reference(kind, data):
        envelope = {"kind": kind, "data": data, **owner}
        key = _fixture_decision_id(envelope)
        refs[key] = envelope
        return key

    scope = completion = assessment = review = None
    copies = []
    citations = []
    reasons = ["insufficient_evidence", "required_work_incomplete"]
    if complete:
        operation = {"resource": "synthetic-record", "action": "read"}
        scope = reference("scope", {"operations": [operation]})
        completion = reference("completion", {"scope_ref": scope, "operations": [operation]})
        data = {
            **owner, "scope_ref": scope, "completion_ref": completion,
            "operation": operation, "payload": {"count": 1, "label": "공개 증거"},
        }
        copies = [{"key": "evidence-1", "data": data, "sha256": _fixture_decision_id(data)}]
        citations = ["evidence-1"]
        assessment = reference("assessment", {"assessment": "met", "citations": citations})
        review = reference("review", {"assessment_ref": assessment, "review": "agreed"})
        reasons = []
    pointers = {
        "approval_request_id": request_id, "scope_ref": scope, "completion_ref": completion,
        "assessment_ref": assessment, "review_ref": review,
    }
    item = {
        "id": item_id, "request_status": "approved" if complete else "none", **pointers,
        "assessment": "met" if complete else "missing",
        "review": "agreed" if complete else "missing",
        "citations": citations, "reasons": reasons,
        "evidence": [{"key": copy["key"], "sha256": copy["sha256"]} for copy in copies],
    }
    decision = {"work_items": [item]}
    if not complete:
        decision.update(
            objective_outcome="incomplete", assessment="incomplete", unfinished=[item_id],
            reason="required_work_incomplete", reasons=reasons,
        )
    records = {item_id: {"run_id": run, "revision": 0, "evidence": copies, **pointers}}
    return decision, records, refs


@pytest.mark.parametrize("traffic", [False, True])
def test_registered_resume_defers_existing_publication_without_corruption_audit(layout, traffic):
    private, public = layout
    path = public / "run.sqlite3"
    registered = _registered_run(layout)
    with closing(sqlite3.connect(path)) as writer:
        report, markdown = _seed_published_head(writer, traffic=traffic)
        writer.execute("CREATE INDEX compatible_published_index ON public_events(event)")
    before = _entries(public)
    result = _resume_registered(layout)
    assert result.state == "published_validation_required" and result.error_code is None
    assert _resume_registered(layout) == result
    assert _complete_registration(layout) == registered
    assert _query(private, "SELECT * FROM approval_audit") == []
    assert RunDB(path).report("run-1", "json", 0) == report
    assert RunDB(path).report("run-1", "markdown", 0) == markdown
    assert _entries(public) == before


@pytest.mark.parametrize(("changes", "error"), [
    (("DROP TABLE traffic_entries",), _MISMATCH),
    (("DROP TABLE traffic_meta",), _MISMATCH),
    (("DROP TABLE capture_script_elements",), _MISMATCH),
    (("DROP TABLE public_events",), _MISMATCH),
    (("PRAGMA user_version=7",), _MISMATCH),
    (("CREATE TABLE extra_public_relation(value TEXT)",), _MISMATCH),
    (("CREATE VIEW extra_public_view AS SELECT 1",), _MISMATCH),
    (("CREATE TRIGGER unexpected AFTER UPDATE ON archive BEGIN SELECT 1; END",), _MISMATCH),
    (("INSERT INTO capture_script_elements VALUES(1,'[]')",), _MISMATCH),
    (("UPDATE traffic_entries SET run_id='foreign-run'",), _MISMATCH),
    (("DELETE FROM traffic_entries",), _MISMATCH),
    (("UPDATE traffic_entries SET worker_run_id='foreign-worker'",), _MISMATCH),
    (("UPDATE traffic_entries SET record_json='{}'",), _MISMATCH),
    (("UPDATE traffic_entries SET record_json='not-json'",), _MISMATCH),
    (("INSERT INTO traffic_entries(run_id,transaction_id,worker_run_id,created_at,record_json) "
      "VALUES ('run-1','unexpected','worker-1','fixed-time','{}')",), _MISMATCH),
    (("UPDATE runs SET current=NULL",), _MISMATCH),
    (("UPDATE runs SET current='another-decision'",), _MISMATCH),
    (("DELETE FROM decisions",), _MISMATCH),
    (("UPDATE decisions SET run='foreign-run'",), _MISMATCH),
    (("UPDATE public_reports SET meta='{}'", "DROP TABLE traffic_entries"),
     "publication_metadata_invalid"),
    (("UPDATE public_reports SET json=CAST(json_set(CAST(json AS TEXT), "
      "'$.settlement.id','embedded-mismatch') AS BLOB)",
      "UPDATE public_reports SET meta=json_set(meta,'$.json_sha256',fixture_sha256(json))",
      "DELETE FROM decisions"),
     "publication_metadata_invalid"),
])
def test_registered_resume_rejects_invalid_published_structure(layout, changes, error):
    private, public = layout
    path = public / "run.sqlite3"
    registered = _registered_run(layout)
    with closing(sqlite3.connect(path)) as writer:
        _seed_published_head(writer)
        writer.create_function("fixture_sha256", 1, lambda data: hashlib.sha256(data).hexdigest())
        with writer:
            writer.execute("BEGIN IMMEDIATE")
            for statement in changes:
                writer.execute(statement)
    before, frozen = _entries(public), _query(private, "SELECT * FROM approval_runs")
    event = _event("run-1", 1, "resume")
    result = _resume_registered(layout)
    assert (result.event_id, result.state, result.error_code) == (event, "rejected", error)
    private_before = _entries(private)
    assert _resume_registered(layout) == result
    assert _complete_registration(layout) == registered
    assert _entries(private) == private_before
    assert _entries(public) == before
    assert _query(private, "SELECT * FROM approval_runs") == frozen
    assert _query(private, "SELECT event_id,code FROM approval_audit") == [(event, error)]


def test_registered_resume_published_validation_uses_one_wal_snapshot(layout, monkeypatch):
    private, public = layout
    path = public / "run.sqlite3"
    registered = _registered_run(layout)
    event = _event("run-1", 1, "resume")
    copy_snapshot = initialization.copy_wal_snapshot
    snapshots = []
    with closing(sqlite3.connect(path)) as writer:
        writer.execute("PRAGMA wal_autocheckpoint=0")
        _seed_published_head(writer)
        with writer:
            writer.execute("UPDATE runs SET current='stale-decision'")

        def repair_after_copy(*args):
            snapshot = copy_snapshot(*args)
            with writer:
                writer.execute("UPDATE runs SET current=?", (_FIRST_DECISION,))
            snapshots.append(_entries(public))
            return snapshot

        with monkeypatch.context() as patch:
            patch.setattr(initialization, "copy_wal_snapshot", repair_after_copy)
            with pytest.raises(TrafficStoreBusy, match="WAL changed"):
                _resume_registered(layout)
        assert _entries(public) == snapshots[0]
        assert _resume_rows(private) == [(1, event, None, registered.event_id, None)]
        result = _resume_registered(layout)
        assert (result.event_id, result.state) == (event, "published_validation_required")
        assert _entries(public) == snapshots[0]
    assert _query(private, "SELECT * FROM approval_audit") == []


def _seed_corrected_head(writer, parent_report, *, parent_id=None, request_id=_CORRECTION_REQUEST):
    corrected = json.loads(parent_report)
    corrected["revision"] += 1
    revision = corrected["revision"]
    for record in corrected["work_records"].values():
        record["revision"] = revision
    parent_id = parent_id or corrected["settlement"]["id"]
    decision_id = _fixture_decision_id([
        "approval-workflow-v1", "correction", "run-1", parent_id, request_id,
    ])
    corrected["settlement"].update(
        id=decision_id, parent=parent_id, assessment="incomplete",
        objective_outcome="incomplete", correction={
            "kind": "operator_downgrade", "request_id": request_id,
            "note_sha256": "a" * 64,
        },
    )
    report = json.dumps(corrected, ensure_ascii=False, indent=2).encode() + b"\n"
    markdown = _fixture_markdown(corrected["settlement"], revision, table=True)
    meta = json.dumps({
        "run_id": "run-1", "revision": revision, "decision_id": decision_id,
        "json_sha256": hashlib.sha256(report).hexdigest(),
        "markdown_sha256": hashlib.sha256(markdown).hexdigest(),
    })
    with writer:
        writer.execute("INSERT INTO decisions VALUES (?,'run-1',?,?)", (
            decision_id, parent_id, json.dumps(corrected["settlement"]),
        ))
        writer.execute(
            "INSERT INTO public_reports VALUES (?,?,?,?)", (revision, meta, report, markdown),
        )
        writer.execute("UPDATE archive SET head=?", (revision,))
        writer.execute("UPDATE runs SET current=?", (decision_id,))
    return report, markdown


def test_registered_resume_published_head_rejects_current_at_previous_revision(layout):
    private, public = layout
    path = public / "run.sqlite3"
    _registered_run(layout)
    with closing(sqlite3.connect(path)) as writer:
        report, _ = _seed_published_head(writer)
        _seed_corrected_head(writer, report)
    published = _entries(public)
    deferred = _resume_registered(layout)
    assert deferred.state == "published_validation_required"
    assert _entries(public) == published

    with closing(sqlite3.connect(path)) as writer, writer:
        writer.execute("UPDATE runs SET current=?", (_FIRST_DECISION,))
    stale = _entries(public)
    assert _resume_registered(layout) == deferred
    result = _resume_registered(layout, operation_key="fresh-resume")
    assert (result.generation, result.state, result.error_code) == (2, "rejected", _MISMATCH)
    assert _entries(public) == stale
    assert _query(private, "SELECT event_id,code FROM approval_audit") == [
        (result.event_id, _MISMATCH),
    ]


@pytest.mark.parametrize("head", [0, 1], ids=["first", "correction"])
def test_published_history_preserves_fixed_bytes_in_detached_copy(layout, head):
    private, public = layout
    path = public / "run.sqlite3"
    _registered_run(layout)
    with closing(sqlite3.connect(path)) as writer:
        first = _seed_published_head(writer)
        expected = [first]
        if head:
            expected.append(_seed_corrected_head(writer, first[0]))
    before = _entries(public)
    result = _resume_registered(layout)
    assert result.state == "published_validation_required"
    assert _entries(public) == before
    assert _query(private, "SELECT * FROM approval_audit") == []

    restored_directory = public.parent / "restored"
    restored_directory.mkdir()
    restored = RunDB(restored_directory / path.name)
    assert set(before) == {path.name}
    restored.path.write_bytes(path.read_bytes())
    assert _entries(public) == before
    public.rename(public.with_name("parked-public"))
    copy_before = _entries(restored_directory)
    with restored.connect() as db:
        db.execute("BEGIN")
        catalog = set(db.execute("SELECT type,name,sql FROM main.sqlite_schema"))
        assert initialization._validate_committed_baseline(
            db, catalog, "run-1", _CRITERIA, _HASH, defer_published=True,
        ) == "published_validation_required"
        rows = db.execute(
            "SELECT revision,meta,json,markdown FROM public_reports ORDER BY revision",
        )
        for index, (row, raw) in enumerate(zip(rows, expected, strict=True)):
            revision, meta, raw_json, raw_markdown = row
            assert revision == index
            decision_id = (_FIRST_DECISION, _CORRECTED_DECISION)[index]
            body = db.execute("SELECT body FROM decisions WHERE id=?", (decision_id,)).fetchone()[0]
            assert body == json.dumps(json.loads(raw[0])["settlement"])
            assert (raw_json, raw_markdown) == raw
            assert [json.loads(meta)[key] for key in ("json_sha256", "markdown_sha256")] == [
                hashlib.sha256(data).hexdigest() for data in raw
            ]
    assert _entries(restored_directory) == copy_before


@pytest.mark.parametrize("head", [0, 1], ids=["first", "correction"])
@pytest.mark.parametrize("column", ["json", "markdown"])
@pytest.mark.parametrize("damage", ["bytes", "hash", "text", "null"])
def test_head_blob_rejects_single_column_damage(layout, head, column, damage):
    private, public = layout
    path = public / "run.sqlite3"
    registered = _registered_run(layout)
    with closing(sqlite3.connect(path)) as writer:
        first = _seed_published_head(writer)
        supplied = first if head == 0 else _seed_corrected_head(writer, first[0])
        raw, other = supplied if column == "json" else supplied[::-1]
        other_column = "markdown" if column == "json" else "json"
        with writer:
            writer.execute("BEGIN IMMEDIATE")
            if damage == "hash":
                wrong_hash = hashlib.sha256(raw + b" ").hexdigest()
                writer.execute(
                    "UPDATE public_reports SET meta=json_set(meta,?,?) WHERE revision=?",
                    (f"$.{column}_sha256", wrong_hash, head),
                )
            elif damage == "null":
                writer.execute("ALTER TABLE public_reports RENAME TO original_reports")
                writer.execute(
                    "CREATE TABLE public_reports(revision INTEGER PRIMARY KEY,meta TEXT NOT NULL,"
                    "json BLOB,markdown BLOB)",
                )
                writer.execute("INSERT INTO public_reports SELECT * FROM original_reports")
                writer.execute("DROP TABLE original_reports")
                writer.execute(f"UPDATE public_reports SET {column}=NULL WHERE revision=?", (head,))
            else:
                altered = raw.decode() if damage == "text" else raw + b" "
                writer.execute(f"UPDATE public_reports SET {column}=? WHERE revision=?", (
                    altered, head,
                ))
        assert writer.execute(
            f"SELECT {other_column} FROM public_reports WHERE revision=?", (head,),
        ).fetchone() == (other,)

    before = _entries(public)
    result = _resume_registered(layout)
    assert (result.state, result.error_code) == ("rejected", "publication_metadata_invalid")
    after = _entries(private)
    assert _resume_registered(layout) == result
    assert _complete_registration(layout) == registered
    assert _entries(private) == after
    assert _entries(public) == before
    assert _query(private, "SELECT event_id,code FROM approval_audit") == [
        (result.event_id, "publication_metadata_invalid"),
    ]


def test_head_blob_mismatch_precedes_projection_mismatch(layout):
    private, public = layout
    path = public / "run.sqlite3"
    _registered_run(layout)
    with closing(sqlite3.connect(path)) as writer:
        _, markdown = _seed_published_head(writer)
        with writer:
            writer.execute("UPDATE public_reports SET markdown=?", (markdown + b" ",))
            writer.execute("UPDATE runs SET current='other-decision'")
            writer.execute("DROP TABLE traffic_entries")
    before = _entries(public)
    result = _resume_registered(layout)
    assert result.error_code == "publication_metadata_invalid"
    assert _entries(public) == before
    assert _query(private, "SELECT event_id,code FROM approval_audit") == [
        (result.event_id, "publication_metadata_invalid"),
    ]


def test_head_blob_wal_contention_keeps_same_resume_pending(layout, monkeypatch):
    private, public = layout
    path = public / "run.sqlite3"
    registered = _registered_run(layout)
    event = _event("run-1", 1, "resume")
    original_copy = initialization.copy_wal_snapshot
    snapshots = []
    with closing(sqlite3.connect(path)) as writer:
        writer.execute("PRAGMA wal_autocheckpoint=0")
        _, markdown = _seed_published_head(writer)
        with writer:
            writer.execute("UPDATE public_reports SET markdown=?", (markdown + b" ",))

        def repair_after_copy(*args):
            snapshot = original_copy(*args)
            with writer:
                writer.execute("UPDATE public_reports SET markdown=?", (markdown,))
            snapshots.append(_entries(public))
            return snapshot

        with monkeypatch.context() as patch:
            patch.setattr(initialization, "copy_wal_snapshot", repair_after_copy)
            with pytest.raises(TrafficStoreBusy, match="WAL changed"):
                _resume_registered(layout)
        assert _resume_rows(private) == [(1, event, None, registered.event_id, None)]
        assert _entries(public) == snapshots[0]
        result = _resume_registered(layout)
        assert (result.event_id, result.state) == (event, "published_validation_required")
        assert _entries(public) == snapshots[0]
    assert _query(private, "SELECT * FROM approval_audit") == []


def _rewrite_head_settlement(writer, head, update):
    raw = writer.execute("SELECT json FROM public_reports WHERE revision=?", (head,)).fetchone()[0]
    document = json.loads(raw)
    update(document["settlement"])
    altered = json.dumps(document, ensure_ascii=False).encode()
    writer.execute(
        "UPDATE public_reports SET json=?,meta=json_set(meta,'$.json_sha256',?) WHERE revision=?",
        (altered, hashlib.sha256(altered).hexdigest(), head),
    )
    return document["settlement"]


@pytest.mark.parametrize(("status", "stop", "phase", "outcome", "reason"), [
    ("completed", "deadline_exceeded", "assessment", "incomplete", "deadline_expired"),
    ("cancelled", "cancelled", None, "cancelled", "run_cancelled"),
    ("failed", "permission_denied", None, "failed", "run_failed"),
    ("completed", "max_rounds", None, "incomplete", "max_rounds"),
])
def test_head_decision_accepts_other_terminal_outcomes_at_zero_cutoff(
    layout, status, stop, phase, outcome, reason,
):
    private, public = layout
    _registered_run(layout)
    expected_id = _fixture_decision_id([
        "approval-workflow-v1", "initial", "run-1", _HASH, 0, status, stop, phase,
    ])
    with closing(sqlite3.connect(public / "run.sqlite3")) as writer:
        _seed_published_head(writer, traffic=False)
        with writer:
            body = _rewrite_head_settlement(writer, 0, lambda value: value.update(
                id=expected_id, cutoff=0, status=status, stop_reason=stop, deadline_phase=phase,
                objective_outcome=outcome, assessment="incomplete", reason=reason, reasons=[reason],
            ))
            writer.execute("UPDATE decisions SET id=?,body=?", (
                expected_id, json.dumps(body, sort_keys=True, indent=4).encode(),
            ))
            writer.execute("UPDATE runs SET current=?,cutoff=0", (expected_id,))
            writer.execute("UPDATE public_reports SET meta=json_set(meta,'$.decision_id',?)", (
                expected_id,
            ))
            _store_fixture_markdown(writer, 0, _fixture_markdown(body))
    before = _entries(public)
    assert _resume_registered(layout).state == "published_validation_required"
    assert _entries(public) == before
    assert _query(private, "SELECT * FROM approval_audit") == []


@pytest.mark.parametrize("head", [0, 1], ids=["first", "correction"])
@pytest.mark.parametrize("damage", [
    "bad_body", "duplicate_key", "scalar_body", "different_nested_type", "different_order",
    "wrong_version", "wrong_run", "wrong_criteria", "wrong_outcome", "wrong_phase",
    "wrong_decision_id", "missing_cutoff", "negative_cutoff", "boolean_cutoff", "float_cutoff",
    "different_cutoff", "compound",
])
def test_head_decision_rejects_inconsistent_body_and_cutoff(layout, head, damage):
    private, public = layout
    path = public / "run.sqlite3"
    registered = _registered_run(layout)
    decision_id = (_FIRST_DECISION, _CORRECTED_DECISION)[head]
    with closing(sqlite3.connect(path)) as writer:
        first = _seed_published_head(writer)
        report, markdown = first if head == 0 else _seed_corrected_head(writer, first[0])
        with writer:
            if damage in ("bad_body", "duplicate_key", "scalar_body", "compound"):
                body = {
                    "bad_body": b"[]",
                    "duplicate_key": json.dumps(json.loads(report)["settlement"]).replace(
                        '"cutoff": 1', '"cutoff": 1, "cutoff": 1', 1,
                    ),
                    "scalar_body": 3.5, "compound": b"invalid JSON",
                }[damage]
                writer.execute("UPDATE decisions SET body=? WHERE id=?", (body, decision_id))
                if damage == "compound":
                    writer.execute(
                        "UPDATE public_reports SET markdown=? WHERE revision=?",
                        (markdown + b" ", head),
                    )
            elif damage in ("different_nested_type", "different_order"):
                stored, embedded = (
                    ([{"key": True}], [{"key": 1}]) if damage == "different_nested_type"
                    else (["first", "second"], ["second", "first"])
                )
                body = _rewrite_head_settlement(writer, head, lambda value: value.update(
                    work_items=embedded,
                ))
                body["work_items"] = stored
                writer.execute(
                    "UPDATE decisions SET body=? WHERE id=?", (json.dumps(body), decision_id),
                )
            elif damage == "wrong_decision_id":
                wrong_id = "a" * 64
                body = _rewrite_head_settlement(
                    writer, head, lambda value: value.update(id=wrong_id),
                )
                writer.execute(
                    "UPDATE public_reports SET meta=json_set(meta,'$.decision_id',?) "
                    "WHERE revision=?",
                    (wrong_id, head),
                )
                writer.execute(
                    "UPDATE decisions SET id=?,body=? WHERE id=?",
                    (wrong_id, json.dumps(body), decision_id),
                )
                writer.execute("UPDATE runs SET current=?", (wrong_id,))
            elif damage in ("missing_cutoff", "negative_cutoff", "different_cutoff"):
                cutoff = {
                    "missing_cutoff": None, "negative_cutoff": -1, "different_cutoff": 2,
                }[damage]
                writer.execute("UPDATE runs SET cutoff=?", (cutoff,))
            else:
                field, wrong_value = {
                    "wrong_version": ("version", "csv-summary-v2"),
                    "wrong_run": ("run", "foreign-run"),
                    "wrong_criteria": ("criteria_hash", "a" * 64),
                    "wrong_outcome": ("objective_outcome", "failed"),
                    "wrong_phase": ("deadline_phase", "review"),
                    "boolean_cutoff": ("cutoff", True),
                    "float_cutoff": ("cutoff", 1.0),
                }[damage]
                body = _rewrite_head_settlement(
                    writer, head, lambda value: value.update({field: wrong_value}),
                )
                writer.execute(
                    "UPDATE decisions SET body=? WHERE id=?", (json.dumps(body), decision_id),
                )
            if damage != "compound":
                found_id, *_ = initialization._published_revision(writer, "run-1", head)
                assert found_id == ("a" * 64 if damage == "wrong_decision_id" else decision_id)
    public_before = _entries(public)
    expected = "publication_metadata_invalid" if damage == "compound" else _MISMATCH
    result = _resume_registered(layout)
    assert (result.state, result.error_code) == ("rejected", expected)
    private_after = _entries(private)
    assert _resume_registered(layout) == result
    assert _complete_registration(layout) == registered
    assert _entries(private) == private_after
    assert _entries(public) == public_before
    assert _query(private, "SELECT event_id,code FROM approval_audit") == [
        (result.event_id, expected),
    ]


def test_head_decision_checks_first_cutoff_against_head(layout):
    private, public = layout
    _registered_run(layout)
    with closing(sqlite3.connect(public / "run.sqlite3")) as writer:
        report, _ = _seed_published_head(writer)
        _seed_corrected_head(writer, report)
        before = _entries(public)
        accepted = _resume_registered(layout)
        assert accepted.state == "published_validation_required"
        assert _entries(public) == before
        with writer:
            writer.execute(
                "UPDATE decisions SET body=json_set(body,'$.cutoff',0) WHERE id=?",
                (_FIRST_DECISION,),
            )
        damaged = _entries(public)
        assert _resume_registered(layout) == accepted
        denied = _resume_registered(layout, operation_key="check-initial-cutoff")
        assert (denied.generation, denied.state, denied.error_code) == (2, "rejected", _MISMATCH)
        assert _entries(public) == damaged
    assert _query(private, "SELECT event_id,code FROM approval_audit") == [
        (denied.event_id, _MISMATCH),
    ]


def test_head_decision_wal_change_retries_same_resume_without_audit(layout, monkeypatch):
    private, public = layout
    path = public / "run.sqlite3"
    registered = _registered_run(layout)
    event = _event("run-1", 1, "resume")
    copy_snapshot = initialization.copy_wal_snapshot
    repaired = []
    with closing(sqlite3.connect(path)) as writer:
        writer.execute("PRAGMA wal_autocheckpoint=0")
        report, _ = _seed_published_head(writer)
        _seed_corrected_head(writer, report)
        with writer:
            writer.execute("UPDATE runs SET cutoff=2")

        def repair_after_copy(*args):
            snapshot = copy_snapshot(*args)
            with writer:
                writer.execute("UPDATE runs SET cutoff=1")
            repaired.append(_entries(public))
            return snapshot

        with monkeypatch.context() as patch:
            patch.setattr(initialization, "copy_wal_snapshot", repair_after_copy)
            with pytest.raises(TrafficStoreBusy, match="WAL changed"):
                _resume_registered(layout)
        assert _resume_rows(private) == [(1, event, None, registered.event_id, None)]
        assert _query(private, "SELECT * FROM approval_audit") == []
        assert _entries(public) == repaired[0]
        result = _resume_registered(layout)
        assert (result.event_id, result.state) == (event, "published_validation_required")
        assert _resume_registered(layout) == result
        assert _complete_registration(layout) == registered
        assert _entries(public) == repaired[0]
    assert _query(private, "SELECT * FROM approval_audit") == []


@pytest.mark.parametrize(("damage", "error"), [
    ("absent_parent_with_valid_id", _MISMATCH),
    ("incomplete_parent", _MISMATCH),
    ("second_downgrade", _MISMATCH),
    ("skip_parent", _MISMATCH),
    ("missing_middle", "publication_metadata_invalid"),
    ("missing_first_report", "publication_metadata_invalid"),
    ("extra_report", "publication_metadata_invalid"),
    ("wrong_previous_report_number", "publication_metadata_invalid"),
    ("bad_previous_hash", "publication_metadata_invalid"),
    ("bad_previous_hash_and_head_body", "publication_metadata_invalid"),
    ("bad_head_hash_and_parent", "publication_metadata_invalid"),
    ("bad_previous_body", _MISMATCH),
    ("missing_previous_decision", _MISMATCH),
    ("foreign_previous_decision", _MISMATCH),
    ("extra_foreign_decision", _MISMATCH),
    ("changed_reason", _MISMATCH),
    ("changed_supply", _MISMATCH),
])
def test_published_history_rejects_invalid_links_and_history(layout, damage, error):
    private, public = layout
    incomplete = damage == "incomplete_parent"
    objective = _WORK_OBJECTIVE if incomplete else _PUBLIC_OBJECTIVE
    options = {"public_objective": objective}
    registered = _registered_run(layout, **options)
    with closing(sqlite3.connect(public / "run.sqlite3")) as writer:
        first, first_markdown = _seed_published_head(
            writer, objective=objective, work=_fixed_work_projection(complete=False)
            if incomplete else None,
        )
        if incomplete:
            initial = _resume_registered(
                layout, operation_key="before-invalid-correction", **options,
            )
            assert initial.state == "published_validation_required"

        parent = "b" * 64 if damage in ("absent_parent_with_valid_id", "skip_parent") else None
        corrected, corrected_markdown = _seed_corrected_head(writer, first, parent_id=parent)
        if damage in ("second_downgrade", "missing_middle"):
            _seed_corrected_head(writer, corrected, request_id="02" * 16)
        if damage == "skip_parent":
            _seed_corrected_head(writer, corrected, parent_id=_FIRST_DECISION, request_id="02" * 16)

        with writer:
            if damage == "missing_middle":
                writer.execute("DELETE FROM public_reports WHERE revision=1")
            elif damage == "missing_first_report":
                writer.execute("DELETE FROM public_reports WHERE revision=0")
            elif damage == "extra_report":
                writer.execute(
                    "INSERT INTO public_reports SELECT 2,meta,json,markdown FROM public_reports "
                    "WHERE revision=1",
                )
            elif damage == "wrong_previous_report_number":
                writer.execute("UPDATE public_reports SET meta=json_set(meta,'$.revision',5) "
                               "WHERE revision=0")
            elif damage in ("bad_previous_hash", "bad_previous_hash_and_head_body"):
                writer.execute("UPDATE public_reports SET markdown=? WHERE revision=0", (
                    first_markdown + b" ",
                ))
                if damage == "bad_previous_hash_and_head_body":
                    writer.execute("UPDATE decisions SET body='{}' WHERE id=?", (
                        _CORRECTED_DECISION,
                    ))
            elif damage == "bad_head_hash_and_parent":
                writer.execute("UPDATE decisions SET parent='unrelated' WHERE id=?", (
                    _CORRECTED_DECISION,
                ))
                writer.execute("UPDATE public_reports SET markdown=? WHERE revision=1", (
                    corrected_markdown + b" ",
                ))
            elif damage == "bad_previous_body":
                writer.execute("UPDATE decisions SET body=json_set(body,'$.reason','changed') "
                               "WHERE id=?", (_FIRST_DECISION,))
            elif damage == "missing_previous_decision":
                writer.execute("DELETE FROM decisions WHERE id=?", (_FIRST_DECISION,))
            elif damage == "foreign_previous_decision":
                writer.execute("UPDATE decisions SET run='other-run' WHERE id=?", (
                    _FIRST_DECISION,
                ))
            elif damage == "extra_foreign_decision":
                writer.execute("INSERT INTO decisions VALUES ('other','other-run','','{}')")
            elif damage == "changed_reason":
                body = _rewrite_head_settlement(
                    writer, 1, lambda value: value.update(reason="changed"),
                )
                writer.execute("UPDATE decisions SET body=? WHERE id=?", (
                    json.dumps(body), _CORRECTED_DECISION,
                ))
            elif damage == "changed_supply":
                altered = json.loads(first)
                altered["reviewed_evidence_supply"]["worker_summary"]["status"] = "partial"
                blob = json.dumps(altered).encode()
                writer.execute(
                    "UPDATE public_reports SET json=?,meta=json_set(meta,'$.json_sha256',?) "
                    "WHERE revision=0", (blob, hashlib.sha256(blob).hexdigest()),
                )

    before = _entries(public)
    result = _resume_registered(layout, **options)
    assert (result.state, result.error_code) == ("rejected", error)
    private_after = _entries(private)
    assert _resume_registered(layout, **options) == result
    assert _complete_registration(layout, **options) == registered
    assert _entries(private) == private_after
    assert _entries(public) == before
    assert _query(private, "SELECT event_id,code FROM approval_audit") == [
        (result.event_id, error),
    ]


@pytest.mark.parametrize("damage", [
    None, "flag_flip", "basis_added", "basis_deleted", "nested_type", "correction_basis",
])
def test_correction_preserves_decision_fields(layout, damage):
    private, public = layout
    path = public / "run.sqlite3"
    registered = _registered_run(layout)
    extension = {"flag": True, "opaque_basis": {"references": [{"count": 1, "label": "근거"}]}}
    with closing(sqlite3.connect(path)) as writer:
        _seed_published_head(writer)
        with writer:
            body = _rewrite_head_settlement(writer, 0, lambda value: value.update(extension))
            writer.execute("UPDATE decisions SET body=?", (json.dumps(body),))
        original = writer.execute("SELECT json FROM public_reports WHERE revision=0").fetchone()[0]
        corrected, markdown = _seed_corrected_head(writer, original)

        def change_basis(value):
            if damage == "flag_flip":
                value["flag"] = False
            elif damage == "basis_added":
                value["basis"] = {"override": True}
            elif damage == "basis_deleted":
                del value["opaque_basis"]
            elif damage == "nested_type":
                value["opaque_basis"]["references"][0]["count"] = 1.0
            elif damage == "correction_basis":
                value["correction"]["basis"] = "override"

        if damage:
            with writer:
                child = _rewrite_head_settlement(writer, 1, change_basis)
                writer.execute("UPDATE decisions SET body=? WHERE id=?", (
                    json.dumps(child), _CORRECTED_DECISION,
                ))
        else:
            assert all(
                json.loads(corrected)["settlement"][key] == value
                for key, value in extension.items()
            )

    before = _entries(public)
    result = _resume_registered(layout)
    private_after = _entries(private)
    audit = _query(private, "SELECT event_id,code FROM approval_audit")
    if damage:
        assert (result.state, result.error_code) == ("rejected", _MISMATCH)
        assert audit == [(result.event_id, _MISMATCH)]
    else:
        assert (result.state, result.error_code) == ("published_validation_required", None)
        assert audit == []
        assert RunDB(path).report("run-1", "json", 0) == original
        assert RunDB(path).report("run-1", "json", 1) == corrected
        assert RunDB(path).report("run-1", "markdown", 1) == markdown
    assert _resume_registered(layout) == result
    assert _complete_registration(layout) == registered
    assert _entries(private) == private_after
    assert _entries(public) == before


def _store_work_document(writer, document):
    revision = document["revision"]
    decision = document["settlement"]
    blob = json.dumps(document, ensure_ascii=False, indent=2).encode()
    writer.execute(
        "UPDATE public_reports SET json=?,meta=json_set(meta,'$.json_sha256',?) WHERE revision=?",
        (blob, hashlib.sha256(blob).hexdigest(), revision),
    )
    writer.execute("UPDATE decisions SET body=? WHERE id=?", (
        json.dumps(decision), decision["id"],
    ))


@pytest.mark.parametrize(("head", "complete", "damage"), [
    (0, True, None), (1, True, None), (0, False, None),
    (0, True, "objective"), (0, True, "item_id"), (0, True, "request_state"),
    (0, True, "missing_record"), (0, True, "foreign_record"), (1, True, "record_revision"),
    (0, True, "unused_ref"), (0, True, "ref_owner"), (0, True, "completion_outside_scope"),
    (0, True, "evidence_hash"), (0, True, "evidence_foreign"), (0, True, "citation"),
    (0, True, "missing_review"), (0, True, "unfinished"), (0, False, "false_achievement"),
    (0, True, "false_reason"), (0, False, "unknown_reason"), (1, True, "compound"),
])
def test_approval_work_projection_matches_fixed_public_inputs(layout, head, complete, damage):
    private, public = layout
    path = public / "run.sqlite3"
    options = {"public_objective": _WORK_OBJECTIVE}
    criteria = json.dumps(_WORK_OBJECTIVE, sort_keys=True, separators=(",", ":")).encode()
    registered = _registered_run(layout, **options)
    with closing(sqlite3.connect(path)) as writer:
        first = _seed_published_head(
            writer, objective=_WORK_OBJECTIVE, work=_fixed_work_projection(complete=complete),
        )
        stored = [first]
        if head:
            stored.append(_seed_corrected_head(writer, first[0]))
        raw, markdown = stored[-1]
        if damage:
            altered = json.loads(raw)
            _damage_work_projection(altered, damage)
            with writer:
                _store_work_document(writer, altered)
                if damage == "compound":
                    writer.execute("UPDATE public_reports SET markdown=? WHERE revision=?", (
                        markdown + b" ", head,
                    ))
    before = _entries(public)
    result = _resume_registered(layout, **options)
    private_after = _entries(private)
    assert _resume_registered(layout, **options) == result
    assert _complete_registration(layout, **options) == registered
    assert _entries(private) == private_after
    assert _entries(public) == before
    audit = _query(private, "SELECT event_id,code FROM approval_audit")
    if damage:
        code = "publication_metadata_invalid" if damage == "compound" else _MISMATCH
        assert (result.state, result.error_code) == ("rejected", code)
        assert audit == [(result.event_id, code)]
        return

    assert result.state == "published_validation_required" and audit == []
    restored_dir = public.with_name("restored-work")
    restored_dir.mkdir()
    restored = RunDB(restored_dir / path.name)
    restored.path.write_bytes(path.read_bytes())
    public.rename(public.with_name("parked-work"))
    copied = _entries(restored_dir)
    with restored.connect() as reader:
        reader.execute("BEGIN")
        catalog = set(reader.execute("SELECT type,name,sql FROM main.sqlite_schema"))
        assert initialization._validate_committed_baseline(
            reader, catalog, "run-1", criteria, hashlib.sha256(criteria).hexdigest(),
            defer_published=True,
        ) == "published_validation_required"
        reports = reader.execute("SELECT json,markdown FROM public_reports ORDER BY revision")
        assert reports.fetchall() == stored
        for report, _ in stored:
            expected = json.loads(report)["settlement"]
            row = reader.execute(
                "SELECT body FROM decisions WHERE id=?", (expected["id"],),
            ).fetchone()
            assert row == (json.dumps(expected),)
    assert _entries(restored_dir) == copied


def _damage_work_projection(document, damage):
    decision = document["settlement"]
    item = decision["work_items"][0]
    records = document["work_records"]
    record = records["item-1"]
    refs = document["work_record_refs"]
    if damage == "objective":
        document["objective"]["goal"] = "other goal"
    elif damage == "item_id":
        item["id"] = "other-item"
    elif damage == "request_state":
        item["request_status"] = "denied"
    elif damage == "missing_record":
        records.clear()
    elif damage in ("foreign_record", "compound"):
        record["run_id"] = "foreign"
    elif damage == "record_revision":
        record["revision"] = True
    elif damage == "unused_ref":
        refs["unused"] = {}
    elif damage in ("ref_owner", "completion_outside_scope", "missing_review"):
        field = "completion_ref" if damage == "completion_outside_scope" else "review_ref"
        envelope = refs.pop(item[field])
        if damage == "ref_owner":
            envelope["approval_request_id"] = "foreign"
        elif damage == "completion_outside_scope":
            envelope["data"]["operations"] = [{"resource": "outside", "action": "read"}]
        if damage == "missing_review":
            item[field] = record[field] = None
        else:
            new_key = _fixture_decision_id(envelope)
            refs[new_key] = envelope
            item[field] = record[field] = new_key
            if field == "completion_ref":
                copy = record["evidence"][0]
                copy["data"]["completion_ref"] = new_key
                copy["sha256"] = item["evidence"][0]["sha256"] = _fixture_decision_id(copy["data"])
    elif damage in ("evidence_hash", "evidence_foreign"):
        copy = record["evidence"][0]
        copy["data"]["payload"]["count"] = 2
        if damage == "evidence_foreign":
            copy["data"]["item_id"] = "foreign"
            copy["sha256"] = item["evidence"][0]["sha256"] = _fixture_decision_id(copy["data"])
    elif damage == "citation":
        item["citations"] = ["unpublished-evidence"]
    elif damage == "unfinished":
        decision["unfinished"] = ["item-1"]
    elif damage == "false_achievement":
        decision.update(objective_outcome="achieved", assessment="complete", reason="verified")
    elif damage == "false_reason":
        decision["reason"] = "required_work_incomplete"
    elif damage == "unknown_reason":
        item["reasons"].append("unknown")
        decision["reasons"].append("unknown")


@pytest.mark.parametrize("approval", [False, True], ids=["unapproved-assessed", "disagreement"])
def test_approval_work_projection_accepts_incomplete_with_public_assessment(layout, approval):
    private, public = layout
    options = {"public_objective": _WORK_OBJECTIVE}
    _registered_run(layout, **options)
    decision, records, refs = _fixed_work_projection(complete=approval)
    item = decision["work_items"][0]
    record = records[item["id"]]
    owner = {
        "run_id": "run-1", "item_id": item["id"],
        "approval_request_id": item["approval_request_id"],
    }
    if approval:
        refs.pop(item["review_ref"])
        reason = "review_disagreement"
        data = {"assessment_ref": item["assessment_ref"], "review": "disagreed"}
        envelope = {"kind": "review", "data": data, **owner}
        field = "review_ref"
        item.update(review="disagreed", reasons=[reason])
        decision.update(objective_outcome="incomplete", assessment="incomplete",
                        reason=reason, reasons=[reason])
    else:
        data = {"assessment": "unmet", "citations": []}
        envelope = {"kind": "assessment", "data": data, **owner}
        field = "assessment_ref"
        item["assessment"] = "unmet"
    key = _fixture_decision_id(envelope)
    refs[key] = envelope
    item[field] = record[field] = key
    with closing(sqlite3.connect(public / "run.sqlite3")) as writer:
        _seed_published_head(writer, objective=_WORK_OBJECTIVE, work=(decision, records, refs))
    before = _entries(public)
    assert _resume_registered(layout, **options).state == "published_validation_required"
    assert _entries(public) == before
    assert _query(private, "SELECT * FROM approval_audit") == []


@pytest.mark.parametrize(("head", "reason", "valid"), [
    (0, None, True),
    (0, "approval_denied", False),
    (1, "approval_denied", False),
    (0, "deadline_expired", False),
    (0, "required_work_incomplete", False),
    (0, "review_disagreement", False),
    (0, "insufficient_evidence", False),
    (0, "hash_mismatch", True),
    (1, "missing_citation", True),
])
def test_approval_item_reasons_distinguish_public_contradictions(layout, head, reason, valid):
    private, public = layout
    path = public / "run.sqlite3"
    options = {"public_objective": _WORK_OBJECTIVE}
    registered = _registered_run(layout, **options)
    decision, records, refs = _fixed_work_projection()
    if reason:
        decision["work_items"][0]["reasons"] = [reason]
    with closing(sqlite3.connect(path)) as writer:
        report, markdown = _seed_published_head(
            writer, objective=_WORK_OBJECTIVE, work=(decision, records, refs),
        )
        if head:
            report, markdown = _seed_corrected_head(writer, report)
    before = _entries(public)
    result = _resume_registered(layout, **options)
    if valid:
        assert (result.state, result.error_code) == ("published_validation_required", None)
        assert RunDB(path).report("run-1", "json", head) == report
        assert RunDB(path).report("run-1", "markdown", head) == markdown
        audit = []
    else:
        assert (result.state, result.error_code) == ("rejected", _MISMATCH)
        audit = [(result.event_id, _MISMATCH)]
    frozen = _entries(private)
    assert _resume_registered(layout, **options) == result
    assert _complete_registration(layout, **options) == registered
    assert _query(private, "SELECT event_id,code FROM approval_audit") == audit
    assert _entries(private) == frozen
    assert _entries(public) == before


@pytest.mark.parametrize(("status", "status_reason"), [
    ("denied", "approval_denied"), ("expired", "deadline_expired"), ("cancelled", None),
])
@pytest.mark.parametrize("damage", ["none", "work_request_id", "claimed_scope", "assessment_owner"])
def test_approval_item_request_ids_preserve_unapproved_projection(
    layout, status, status_reason, damage,
):
    private, public = layout
    options = {"public_objective": _WORK_OBJECTIVE}
    _registered_run(layout, **options)
    decision, records, refs = _fixed_work_projection(complete=False)
    item = decision["work_items"][0]
    record = records[item["id"]]
    item.update(request_status=status, assessment="unmet")
    if status_reason is not None:
        item["reasons"] = decision["reasons"] = sorted([*item["reasons"], status_reason])
    if damage == "work_request_id":
        item["approval_request_id"] = record["approval_request_id"] = "selected-unapproved"
    if damage == "claimed_scope":
        scope = {
            "kind": "scope", "run_id": "run-1", "item_id": item["id"], "approval_request_id": None,
            "data": {"operations": [{"resource": "synthetic-record", "action": "read"}]},
        }
        key = _fixture_decision_id(scope)
        item["scope_ref"] = record["scope_ref"] = key
        refs[key] = scope
    assessment = {
        "kind": "assessment", "run_id": "run-1", "item_id": item["id"],
        "approval_request_id": "selected-unapproved" if damage == "assessment_owner" else None,
        "data": {"assessment": "unmet", "citations": []},
    }
    key = _fixture_decision_id(assessment)
    item["assessment_ref"] = record["assessment_ref"] = key
    refs[key] = assessment
    with closing(sqlite3.connect(public / "run.sqlite3")) as writer:
        _seed_published_head(writer, objective=_WORK_OBJECTIVE, work=(decision, records, refs))
    before = _entries(public)
    result = _resume_registered(layout, **options)
    if damage == "none":
        assert (result.state, result.error_code) == ("published_validation_required", None)
        audit = []
    else:
        assert (result.state, result.error_code) == ("rejected", _MISMATCH)
        audit = [(result.event_id, _MISMATCH)]
    assert _resume_registered(layout, **options) == result
    assert _query(private, "SELECT event_id,code FROM approval_audit") == audit
    assert _entries(public) == before


def test_approval_work_projection_retries_same_key_after_wal_repair(layout, monkeypatch):
    private, public = layout
    options = {"public_objective": _WORK_OBJECTIVE}
    registered = _registered_run(layout, **options)
    event = _event("run-1", 1, "resume")
    copy_snapshot = initialization.copy_wal_snapshot
    repaired = []
    with closing(sqlite3.connect(public / "run.sqlite3")) as writer:
        writer.execute("PRAGMA wal_autocheckpoint=0")
        raw, _ = _seed_published_head(
            writer, objective=_WORK_OBJECTIVE, work=_fixed_work_projection(),
        )
        altered = json.loads(raw)
        _damage_work_projection(altered, "foreign_record")
        with writer:
            _store_work_document(writer, altered)

        def repair_after_copy(*args):
            snapshot = copy_snapshot(*args)
            with writer:
                writer.execute(
                    "UPDATE public_reports SET json=?,meta=json_set(meta,'$.json_sha256',?)",
                    (raw, hashlib.sha256(raw).hexdigest()),
                )
            repaired.append(_entries(public))
            return snapshot

        with monkeypatch.context() as patch:
            patch.setattr(initialization, "copy_wal_snapshot", repair_after_copy)
            with pytest.raises(TrafficStoreBusy, match="WAL changed"):
                _resume_registered(layout, **options)
        assert _entries(public) == repaired[0]
        assert _resume_rows(private) == [(1, event, None, registered.event_id, None)]
        result = _resume_registered(layout, **options)
        assert (result.event_id, result.state) == (event, "published_validation_required")
        assert _entries(public) == repaired[0]
    assert _query(private, "SELECT * FROM approval_audit") == []


def _fixed_finished_event(report):
    decision = json.loads(report)["settlement"]
    return {
        "seq": 7, "ts": "2026-11-27T00:00:00Z", "run_id": "run-1",
        "intent_id": "", "event": "engine_run_finished",
        "data": {
            "status": decision["status"], "stop_reason": decision["stop_reason"],
            "objective_outcome": decision["objective_outcome"], "settlement": decision,
        },
    }


@pytest.mark.parametrize(("head", "damage"), [
    (0, "empty"), (1, "empty"), (0, "none"), (1, "none"), (1, "head_event"),
    (0, "alert"), (1, "receipt"), (0, "revalidation"), (1, "nonterminal"),
    (0, "foreign"), (1, "wrong_kind"), (0, "wrong_sequence"), (0, "wrong_intent"),
    (1, "wrong_decision"), (0, "altered_decision"), (1, "wrong_outcome"),
    (0, "invalid_json"), (0, "oversize"), (1, "duplicate"), (1, "compound"),
])
def test_published_auxiliary_rows_follow_approval_contract(layout, head, damage):
    private, public = layout
    path = public / "run.sqlite3"
    registered = _registered_run(layout)
    with closing(sqlite3.connect(path)) as writer:
        first = _seed_published_head(writer)
        report, markdown = _seed_corrected_head(writer, first[0]) if head else first
        event = _fixed_finished_event(report if damage == "head_event" else first[0])
        kind = "engine_run_finished"
        if damage == "head_event":
            event["data"]["rounds"] = 3
        elif damage == "nonterminal":
            kind = event["event"] = "engine_run_started"
        elif damage == "foreign":
            event["run_id"] = "other-run"
        elif damage == "wrong_kind":
            event["event"] = "engine_run_started"
        elif damage == "wrong_sequence":
            event["seq"] = 8
        elif damage == "wrong_intent":
            event["intent_id"] = "other-intent"
        elif damage == "wrong_decision":
            event["data"]["settlement"]["id"] = "b" * 64
        elif damage == "altered_decision":
            event["data"]["settlement"]["cutoff"] = True
        elif damage == "wrong_outcome":
            event["data"]["objective_outcome"] = "incomplete"
        raw = json.dumps(event, ensure_ascii=False, indent=2)
        if damage == "invalid_json":
            raw = '{"seq":7,"seq":7}'
        elif damage == "oversize":
            raw += " " * initialization.MAX_EVENT
        with writer:
            if damage != "empty":
                writer.execute("INSERT INTO public_events VALUES (7,'',?,?)", (kind, raw))
            if damage in ("alert", "compound"):
                writer.execute("INSERT INTO alerts VALUES ('run-1',NULL,'publication_conflict')")
            if damage == "receipt":
                writer.execute("INSERT INTO receipts (seq,run) VALUES (8,'run-1')")
            if damage == "revalidation":
                writer.execute("INSERT INTO public_revalidation VALUES ('synthetic','{}')")
            if damage == "compound":
                writer.execute("UPDATE public_reports SET markdown=? WHERE revision=?", (
                    markdown + b" ", head,
                ))
            if damage == "duplicate":
                event["seq"] = 8
                writer.execute("INSERT INTO public_events VALUES (8,'',?,?)", (
                    kind, json.dumps(event),
                ))

    before = _entries(public)
    result = _resume_registered(layout)
    frozen = _entries(private)
    audit = _query(private, "SELECT event_id,code FROM approval_audit")
    if damage in ("empty", "none", "head_event"):
        assert (result.state, result.error_code) == ("published_validation_required", None)
        assert audit == []
        assert RunDB(path).events("run-1") == ([] if damage == "empty" else [event])
        assert RunDB(path).report("run-1", "json", head) == report
        assert RunDB(path).report("run-1", "markdown", head) == markdown
    else:
        code = "publication_metadata_invalid" if damage == "compound" else _MISMATCH
        assert (result.state, result.error_code) == ("rejected", code)
        assert audit == [(result.event_id, code)]
    assert _resume_registered(layout) == result
    assert _complete_registration(layout) == registered
    assert _entries(private) == frozen
    assert _entries(public) == before
    if head and damage == "none":
        restored_dir = public.with_name("restored-auxiliary")
        restored_dir.mkdir()
        restored = RunDB(restored_dir / path.name)
        restored.path.write_bytes(path.read_bytes())
        public.rename(public.with_name("parked-auxiliary"))
        copy_before = _entries(restored_dir)
        with restored.connect() as reader:
            reader.execute("BEGIN")
            catalog = set(reader.execute("SELECT type,name,sql FROM main.sqlite_schema"))
            assert initialization._validate_committed_baseline(
                reader, catalog, "run-1", _CRITERIA, _HASH, defer_published=True,
            ) == "published_validation_required"
            assert reader.execute("SELECT body FROM public_events").fetchone() == (raw,)
        assert restored.events("run-1") == [event]
        assert restored.report("run-1", "json", head) == report
        assert _entries(restored_dir) == copy_before


def test_published_auxiliary_wal_repair_retries_same_event(layout, monkeypatch):
    private, public = layout
    registered = _registered_run(layout)
    event = _event("run-1", 1, "resume")
    copy_snapshot = initialization.copy_wal_snapshot
    repaired = []
    with closing(sqlite3.connect(public / "run.sqlite3")) as writer:
        writer.execute("PRAGMA wal_autocheckpoint=0")
        first, _ = _seed_published_head(writer)
        finish = _fixed_finished_event(first)
        with writer:
            writer.execute("INSERT INTO public_events VALUES (7,'','engine_run_finished',?)", (
                json.dumps(finish | {"run_id": "foreign"}),
            ))

        def repair_after_copy(*args):
            snapshot = copy_snapshot(*args)
            with writer:
                writer.execute("UPDATE public_events SET body=?", (json.dumps(finish),))
            repaired.append(_entries(public))
            return snapshot

        with monkeypatch.context() as patch:
            patch.setattr(initialization, "copy_wal_snapshot", repair_after_copy)
            with pytest.raises(TrafficStoreBusy, match="WAL changed"):
                _resume_registered(layout)
        assert _entries(public) == repaired[0]
        assert _resume_rows(private) == [(1, event, None, registered.event_id, None)]
        result = _resume_registered(layout)
        assert (result.event_id, result.state) == (event, "published_validation_required")
        assert _resume_registered(layout) == result
        assert _entries(public) == repaired[0]
    assert _query(private, "SELECT * FROM approval_audit") == []


def test_published_history_wal_change_retries_ancestor_check(layout, monkeypatch):
    private, public = layout
    registered = _registered_run(layout)
    event = _event("run-1", 1, "resume")
    copy_snapshot = initialization.copy_wal_snapshot
    repaired = []
    with closing(sqlite3.connect(public / "run.sqlite3")) as writer:
        writer.execute("PRAGMA wal_autocheckpoint=0")
        first, markdown = _seed_published_head(writer)
        _seed_corrected_head(writer, first)
        with writer:
            writer.execute("UPDATE public_reports SET markdown=? WHERE revision=0", (
                markdown + b" ",
            ))

        def repair_after_copy(*args):
            snapshot = copy_snapshot(*args)
            with writer:
                writer.execute("UPDATE public_reports SET markdown=? WHERE revision=0", (
                    markdown,
                ))
            repaired.append(_entries(public))
            return snapshot

        with monkeypatch.context() as patch:
            patch.setattr(initialization, "copy_wal_snapshot", repair_after_copy)
            with pytest.raises(TrafficStoreBusy, match="WAL changed"):
                _resume_registered(layout)
        assert _entries(public) == repaired[0]
        assert _resume_rows(private) == [(1, event, None, registered.event_id, None)]
        assert _query(private, "SELECT * FROM approval_audit") == []
        result = _resume_registered(layout)
        assert (result.event_id, result.state) == (event, "published_validation_required")
        assert _resume_registered(layout) == result
        assert _entries(public) == repaired[0]
    assert _query(private, "SELECT * FROM approval_audit") == []


@pytest.mark.parametrize(("head", "damage"), [
    (0, "none"), (1, "none"), (1, "diagnostic"),
    (0, "wrong_outcome"), (1, "wrong_verdict_id"), (1, "wrong_assessment"),
    (0, "wrong_reason"), (0, "missing_outcome"), (1, "missing_verdict"),
    (1, "duplicate_outcome"), (0, "duplicate_verdict"), (1, "missing_correction"),
    (1, "duplicate_correction"), (1, "wrong_correction_kind"), (1, "wrong_note_hash"),
    (1, "damaged_ancestor"), (0, "invalid_utf8"), (1, "metadata_priority"),
    (1, "projection_priority"),
])
def test_approval_markdown_matches_committed_decisions(layout, head, damage):
    private, public = layout
    path = public / "run.sqlite3"
    registered = _registered_run(layout)
    with closing(sqlite3.connect(path)) as writer:
        first = _seed_published_head(writer)
        report, markdown = _seed_corrected_head(writer, first[0]) if head else first
        revision = 0 if damage == "damaged_ancestor" else head
        target = first[1] if damage == "damaged_ancestor" else markdown
        altered = _alter_fixture_markdown(target, damage)
        with writer:
            if damage == "metadata_priority":
                writer.execute("UPDATE public_reports SET markdown=? WHERE revision=?", (
                    altered, revision,
                ))
            else:
                _store_fixture_markdown(writer, revision, altered)
            if damage == "projection_priority":
                writer.execute("DELETE FROM decisions WHERE id=?", (_CORRECTED_DECISION,))
        saved_report = writer.execute(
            "SELECT json FROM public_reports WHERE revision=?", (head,),
        ).fetchone()
        assert saved_report == (report,)
    before = _entries(public)
    result = _resume_registered(layout)
    frozen = _entries(private)
    if damage in ("none", "diagnostic"):
        assert (result.state, result.error_code) == ("published_validation_required", None)
        audit = []
    else:
        code = {
            "metadata_priority": "publication_metadata_invalid",
            "projection_priority": _MISMATCH,
        }.get(damage, "publication_markdown_invalid")
        assert (result.state, result.error_code) == ("rejected", code)
        audit = [(result.event_id, code)]
    assert _resume_registered(layout) == result
    assert _complete_registration(layout) == registered
    assert _query(private, "SELECT event_id,code FROM approval_audit") == audit
    assert _entries(private) == frozen
    assert _entries(public) == before
    if damage == "diagnostic":
        restored_dir = public.with_name("restored-markdown")
        restored_dir.mkdir()
        restored = RunDB(restored_dir / path.name)
        restored.path.write_bytes(path.read_bytes())
        public.rename(public.with_name("parked-markdown"))
        copy_before = _entries(restored_dir)
        with restored.connect() as reader:
            reader.execute("BEGIN")
            catalog = set(reader.execute("SELECT type,name,sql FROM main.sqlite_schema"))
            assert initialization._validate_committed_baseline(
                reader, catalog, "run-1", _CRITERIA, _HASH, defer_published=True,
            ) == "published_validation_required"
        assert restored.report("run-1", "json", head) == report
        assert restored.report("run-1", "markdown", head) == altered
        assert restored.report("run-1", "markdown", 0) == first[1]
        assert _entries(restored_dir) == copy_before


def _alter_fixture_markdown(raw, damage):
    if damage == "invalid_utf8":
        return raw + b"\xff"
    lines = raw.decode().splitlines()
    outcome = next(i for i, line in enumerate(lines) if "목표 결과" in line)
    verdict = next(i for i, line in enumerate(lines) if "판정" in line)
    if damage in ("wrong_outcome", "damaged_ancestor", "metadata_priority", "projection_priority"):
        lines[outcome] = lines[outcome].replace("`achieved`", "`failed`").replace(
            "`incomplete`", "`failed`",
        )
    elif damage == "wrong_verdict_id":
        lines[verdict] = lines[verdict].replace(_CORRECTED_DECISION, _FIRST_DECISION)
    elif damage == "wrong_assessment":
        lines[verdict] = lines[verdict].replace("`incomplete`", "`complete`")
    elif damage == "wrong_reason":
        lines[verdict] = lines[verdict].replace("verified", "insufficient_evidence")
    elif damage == "missing_outcome":
        del lines[outcome]
    elif damage == "missing_verdict":
        del lines[verdict]
    elif damage == "duplicate_outcome":
        lines.insert(outcome, lines[outcome])
    elif damage == "duplicate_verdict":
        lines.insert(verdict, lines[verdict])
    elif damage == "missing_correction":
        lines.remove("## 운영자 정정 · 1")
    elif damage == "duplicate_correction":
        lines.append("## 운영자 정정 · 1")
    elif damage == "wrong_correction_kind":
        lines[-2] = lines[-2].replace("operator_downgrade", "operator_promote")
    elif damage == "wrong_note_hash":
        lines[-1] = lines[-1].replace("a" * 64, "b" * 64)
    elif damage == "diagnostic":
        section = lines.index("## 근거") + 1
        lines[section:section] = [
            "- **목표 결과:** `achieved`", "| 판정 | 옛 진단 |",
            "```markdown", "## 운영자 정정 · 1", "```",
        ]
    return ("\r\n".join(lines) + "\r\n").encode()


def test_registered_resume_rejects_mismatched_backup_times(layout):
    private, public = layout
    path = public / "run.sqlite3"
    earlier_private = private.with_name("earlier-private")
    earlier_private.mkdir(mode=0o700)
    _acquire(layout)
    with closing(sqlite3.connect(path)) as writer:
        assert writer.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
    earlier_public = path.read_bytes()
    assert _initialize(layout).state == "resume_validation_required"
    backup = earlier_private / "approval-workflow.sqlite3"
    with closing(sqlite3.connect(private / backup.name)) as db, closing(
        sqlite3.connect(backup),
    ) as copy:
        db.backup(copy)
    backup.chmod(0o600)
    assert _complete_registration(layout).state == "registered"
    current = _entries(public)
    earlier = _entries(earlier_private)
    with pytest.raises(ValueError, match="current completed registration"):
        _resume_registered((earlier_private, public))
    assert _entries(earlier_private) == earlier
    assert _entries(public) == current
    assert _resume_rows(earlier_private) == []

    inode = path.stat().st_ino
    path.write_bytes(earlier_public)
    assert path.stat().st_ino == inode
    stale = _entries(public)
    result = _resume_registered(layout)
    assert result.error_code == _MISMATCH
    assert _entries(public) == stale
    assert _registration(private) == [("registered", _event("run-1", 1))]


def test_registered_resume_requires_current_generation_and_fixed_inputs(layout):
    private, public = layout
    path = public / "run.sqlite3"
    _acquire(layout)
    sidecar = Path(f"{path}-wal")
    sidecar.write_bytes(b"foreign sidecar")
    assert _acquire(layout).state == "rejected"
    sidecar.rename(public.parent / "displaced-wal")
    key = {"operation_key": "second-initialization"}
    _acquire(layout, **key)
    _initialize(layout, **key)
    registered = _complete_registration(layout, **key)
    before, private_before = _entries(public), _entries(private)
    with pytest.raises(ValueError, match="current completed registration"):
        _resume_registered(layout)
    with pytest.raises(ValueError, match="invalid registration event or generation"):
        _resume_registered(layout, registration_event_id=registered.event_id)
    actual = {"registration_event_id": registered.event_id, "registration_generation": 2}
    with pytest.raises(ValueError, match="inputs differ"):
        _resume_registered(layout, **actual, policy_snapshot={"different": True})
    assert _entries(private) == private_before
    result = _resume_registered(layout, **actual)
    assert (result.generation, result.state) == (1, "unpublished_validated")
    assert _entries(public) == before
    assert _resume_rows(private) == [
        (1, result.event_id, None, registered.event_id, "unpublished_validated"),
    ]


def test_registered_resume_rejects_inconsistent_private_generation(layout):
    private, public = layout
    _registered_run(layout)
    before = _entries(public)
    with closing(sqlite3.connect(private / "approval-workflow.sqlite3")) as db, db:
        db.execute("UPDATE approval_db_operations SET generation=7 WHERE kind='initialize'")
    private_before = _entries(private)
    with pytest.raises(ValueError, match="event or owner is inconsistent"):
        _resume_registered(layout)
    assert _entries(private) == private_before
    assert _entries(public) == before


def test_registered_resume_preserves_completed_registration_in_private_v2(layout):
    private, public = layout
    registered = _registered_run(layout)
    before = _entries(public)
    with closing(sqlite3.connect(private / "approval-workflow.sqlite3")) as db, db:
        operation_columns = {
            row[1] for row in db.execute("PRAGMA table_info(approval_db_operations)")
        }
        for column in ("resume_result", "resume_registration_event_id"):
            if column in operation_columns:
                db.execute(f"ALTER TABLE approval_db_operations DROP COLUMN {column}")
        db.execute("DROP TABLE IF EXISTS approval_publication_recoveries")
        db.execute("DROP TABLE IF EXISTS approval_publication_reservations")
        db.execute("DROP TABLE IF EXISTS approval_candidate_failures")
        db.execute("DROP TABLE IF EXISTS approval_candidates")
        db.execute("DROP TABLE approval_correction_request_audit")
        db.execute("DROP TABLE approval_correction_recoveries")
        db.execute("DROP TABLE approval_correction_reservations")
        db.execute("DROP TABLE approval_corrections")
        db.execute("PRAGMA user_version=2")
    assert _resume_registered(layout).state == "unpublished_validated"
    assert _query(private, "PRAGMA user_version") == [(14,)]
    assert _complete_registration(layout) == registered
    assert _entries(public) == before


def test_registered_resume_retries_after_wal_contention(layout, monkeypatch):
    private, public = layout
    path = public / "run.sqlite3"
    registered = _registered_run(layout)
    event = _event("run-1", 1, "resume")
    copy_snapshot = initialization.copy_wal_snapshot
    observed = []
    with closing(sqlite3.connect(path)) as writer:
        writer.execute("PRAGMA wal_autocheckpoint=0")
        with writer:
            writer.execute("UPDATE runs SET criteria='{}'")

        def repair_after_copy(*args):
            uri = copy_snapshot(*args)
            with writer:
                writer.execute("UPDATE runs SET criteria=?", (_CRITERIA.decode(),))
            observed.append(_entries(public))
            return uri

        with monkeypatch.context() as patch:
            patch.setattr(initialization, "copy_wal_snapshot", repair_after_copy)
            with pytest.raises(TrafficStoreBusy, match="WAL changed"):
                _resume_registered(layout)
        assert _entries(public) == observed[0]
        assert _resume_rows(private) == [(1, event, None, registered.event_id, None)]
        with pytest.raises(ValueError, match="original operation key"):
            _resume_registered(layout, operation_key="another-resume")
        result = _resume_registered(layout)
        assert (result.event_id, result.generation, result.state) == (
            event, 1, "unpublished_validated",
        )
        assert _entries(public) == observed[0]
        assert _query(private, "SELECT * FROM approval_audit") == []


def test_registration_rechecks_public_name_after_final_token_check(layout, monkeypatch):
    private, public = layout
    path = public / "run.sqlite3"
    reservation = _acquire(layout)
    _initialize(layout)
    check_token = initialization._check_owner_token
    original = path.read_bytes()
    count = 0

    def replace_on_final_check(fd, token):
        nonlocal count
        check_token(fd, token)
        count += 1
        if count == 2:
            path.rename(public / "displaced.sqlite3")
            path.write_bytes(b"replacement")

    monkeypatch.setattr(initialization, "_check_owner_token", replace_on_final_check)
    result = _complete_registration(layout)
    assert (result.event_id, result.state, result.error_code) == (
        reservation.event_id, "rejected", _MISMATCH,
    )
    assert _registration(private) == [("pre_registration", None)]
    assert path.read_bytes() == b"replacement"
    assert (public / "displaced.sqlite3").read_bytes() == original
    assert _query(private, "SELECT event_id,code FROM approval_audit") == [
        (reservation.event_id, _MISMATCH),
    ]
