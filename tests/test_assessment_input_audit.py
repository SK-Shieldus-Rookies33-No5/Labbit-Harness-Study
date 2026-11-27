import hashlib
import json
import shutil
import sqlite3
import stat
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import asdict, replace

import pytest
from test_approval_publication_roundtrip import _build_public_copies
from test_run_db_cli import snapshot

from base_harness.report import assessment_input_audit as audit
from base_harness.report.assessment_source import AssessmentSourceError
from base_harness.report.assessment_source_store import freeze_assessment_source

_FIXED = "source_fixed"
_RECHECKED = "before_envelope"


@pytest.fixture(scope="module")
def archives(tmp_path_factory):
    return _build_public_copies(tmp_path_factory.mktemp("audit-origin"))


@pytest.fixture
def prepared(tmp_path, archives, request):
    paths, initial, _, _ = archives
    selected_copy = paths[getattr(request, "param", 1)]
    origin = tmp_path / "public.sqlite3"
    shutil.copyfile(selected_copy, origin)
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    expected = hashlib.sha256(origin.read_bytes()).hexdigest()
    binding = audit.AssessmentInputBinding(
        "synthetic-input", initial.run, 1, expected, "operator-fixture",
        "independent-grant-fixture", hashlib.sha256(b"synthetic scope").hexdigest(),
    )
    fixed = freeze_assessment_source(
        origin, private, key=binding.key, run_id=initial.run, revision=1, expected_sha256=expected,
    )
    return origin, private, binding, fixed


def _record(private, binding, phase=_FIXED, *, operator=None):
    check = operator if operator is not None else lambda item: item == binding
    return audit._record_assessment_input_audit(
        private, binding, phase=phase, verify_operator_authority=check,
    )


def _read(private, binding, phase=_FIXED):
    return audit._read_assessment_input_audit(private, key=binding.key, phase=phase)


def _database(private):
    return private / audit._AUDIT_DIR / audit._DB


@pytest.mark.parametrize("prepared", [0, 1], indirect=True, ids=["closed", "backup"])
def test_audit_binds_both_observations_and_restores_with_verified_input(prepared, tmp_path):
    public, private, binding, fixed = prepared
    original = snapshot(public.parent)
    source_bytes = snapshot(fixed.path.parent)
    first = _record(private, binding)
    final = _record(private, binding, _RECHECKED)
    for phase, row in ((_FIXED, first), (_RECHECKED, final)):
        assert row.binding == binding
        assert row.phase == phase and row.recorded_at
        assert (row.observed_sha256, row.decision_id) == (
            hashlib.sha256(public.read_bytes()).hexdigest(), fixed.source.decision_id,
        )
    path = _database(private)
    before = snapshot(path.parent)
    assert _record(private, binding) == _read(private, binding) == first
    assert _record(private, binding, _RECHECKED) == _read(private, binding, _RECHECKED) == final
    assert snapshot(path.parent) == before
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert snapshot(public.parent) == original
    assert snapshot(fixed.path.parent) == source_bytes

    detached = tmp_path / "detached-audit"
    shutil.copytree(private, detached)
    public.unlink()
    shutil.rmtree(private)
    assert _read(detached, binding) == first
    assert _read(detached, binding, _RECHECKED) == final
    assert _record(detached, binding, _RECHECKED) == final
    assert snapshot(_database(detached).parent) == before


def test_audit_needs_separate_authority_and_first_observation(prepared):
    public, private, binding, fixed = prepared
    before = snapshot(public.parent), snapshot(fixed.path.parent)
    seen = []

    def denied(value):
        seen.append(value)
        return False

    with pytest.raises(AssessmentSourceError, match="^assessment_source_invalid$") as err:
        _record(private, binding, operator=denied)
    assert err.value.__cause__ is None
    assert seen == [binding]
    with pytest.raises(AssessmentSourceError):
        _record(private, binding, _RECHECKED)
    assert _read(private, binding) is None
    assert not _database(private).exists()
    assert (snapshot(public.parent), snapshot(fixed.path.parent)) == before


def test_audit_accepts_identical_binding_replaced_between_calls(prepared):
    public, private, binding, fixed = prepared
    first = _record(private, binding)
    manifest = fixed.path.parent / "binding.json"
    replacement = manifest.with_name("replacement.json")
    replacement.write_bytes(manifest.read_bytes())
    replacement.chmod(0o400)
    assert replacement.stat().st_ino != manifest.stat().st_ino
    replacement.replace(manifest)
    protected = snapshot(public.parent), snapshot(fixed.path.parent)
    before_replay = snapshot(_database(private).parent)

    assert _record(private, binding) == first
    assert snapshot(_database(private).parent) == before_replay
    final = _record(private, binding, _RECHECKED)
    assert _record(private, binding, _RECHECKED) == final
    assert _read(private, binding) == first
    assert (snapshot(public.parent), snapshot(fixed.path.parent)) == protected


def test_audit_revalidates_fixed_copy_and_preserves_prior_records_on_conflict(prepared):
    public, private, binding, fixed = prepared
    first = _record(private, binding)
    raw = snapshot(_database(private).parent)
    for newer in (
        replace(binding, revision=0), replace(binding, operator_subject="other"),
        replace(binding, authority_ref="another-grant"), replace(binding, scope_sha256="a" * 64),
    ):
        for phase in (_FIXED, _RECHECKED):
            with pytest.raises(AssessmentSourceError):
                _record(private, newer, phase)
        assert _read(private, binding) == first
        assert snapshot(_database(private).parent) == raw

    fixed.path.chmod(0o600)
    fixed.path.write_bytes(b"damaged")
    fixed.path.chmod(0o400)
    damaged = snapshot(fixed.path.parent)
    for phase in (_FIXED, _RECHECKED):
        with pytest.raises(AssessmentSourceError):
            _record(private, binding, phase)
    assert _read(private, binding, _RECHECKED) is None
    assert snapshot(_database(private).parent) == raw
    assert snapshot(fixed.path.parent) == damaged
    assert hashlib.sha256(public.read_bytes()).hexdigest() == binding.expected_sha256


def test_audit_cooperating_calls_are_serialized_and_idempotent(prepared):
    _, private, binding, _ = prepared
    for phase in (_FIXED, _RECHECKED):
        with ThreadPoolExecutor(max_workers=4) as pool:
            future = [pool.submit(_record, private, binding, phase) for _ in range(4)]
            records = [result.result(timeout=5) for result in future]
        assert len(set(records)) == 1
    with closing(sqlite3.connect(_database(private))) as db:
        assert db.execute("SELECT count(*) FROM input_audit").fetchone() == (2,)


@pytest.mark.parametrize("failure", ["unsafe-file", "sidecar", "wrong-schema"])
def test_audit_storage_failures_do_not_overwrite_prior_observation(prepared, failure):
    public, private, binding, fixed = prepared
    _record(private, binding)
    path = _database(private)
    if failure == "unsafe-file":
        path.chmod(0o644)
    elif failure == "sidecar":
        path.with_name(path.name + "-journal").symlink_to(fixed.path)
    else:
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("PRAGMA user_version=99")
    protected = (snapshot(path.parent), snapshot(fixed.path.parent), snapshot(public.parent))
    with pytest.raises(audit.AssessmentInputAuditUnavailable, match="^plan_unavailable$"):
        _record(private, binding, _RECHECKED)
    actual = snapshot(path.parent), snapshot(fixed.path.parent), snapshot(public.parent)
    assert actual == protected


_CRASH = """
import json, os, sqlite3, sys
from base_harness.report import assessment_input_audit as audit
private, raw, point, phase = sys.argv[1:]
binding = audit.AssessmentInputBinding(**json.loads(raw))
connect, record = sqlite3.connect, audit._record
class Connection(sqlite3.Connection):
    def __exit__(self, *args):
        if point == "before":
            os._exit(71)
        super().__exit__(*args)
        os._exit(71)
def instrument(path, *args, **kwargs):
    if str(path).endswith("?mode=rw"):
        return connect(path, *args, factory=Connection, **kwargs)
    return connect(path, *args, **kwargs)
def trace(*args):
    result = record(*args)
    print(result.recorded_at, flush=True)
    return result
audit.sqlite3.connect = instrument
audit._record = trace
audit._record_assessment_input_audit(private, binding, phase=phase,
                                     verify_operator_authority=lambda binding: True)
"""


@pytest.mark.parametrize("phase", [_FIXED, _RECHECKED])
@pytest.mark.parametrize("point", ["before", "after"])
def test_commit_crash_and_replay_preserve_prior_audit(prepared, point, phase):
    public, private, binding, fixed = prepared
    first = _record(private, binding) if phase == _RECHECKED else None
    protected = snapshot(public.parent), snapshot(fixed.path.parent)
    process = subprocess.run(
        [sys.executable, "-c", _CRASH, str(private), json.dumps(asdict(binding)), point, phase],
        capture_output=True, timeout=10,
    )
    assert process.returncode == 71, process.stderr
    initial_timestamp = process.stdout.decode().strip()
    assert initial_timestamp
    final = _record(private, binding, phase)
    assert (final.recorded_at == initial_timestamp) is (point == "after")
    assert _read(private, binding, phase) == final
    if first is not None:
        assert _read(private, binding) == first
    with closing(sqlite3.connect(_database(private))) as db:
        expected = 1 if phase == _FIXED else 2
        assert db.execute("SELECT count(*) FROM input_audit").fetchone() == (expected,)
    assert (snapshot(public.parent), snapshot(fixed.path.parent)) == protected


def test_audit_rolls_back_when_binding_file_changes_after_staging(prepared, monkeypatch):
    public, private, binding, fixed = prepared
    first = _record(private, binding)
    before = snapshot(_database(private).parent), snapshot(public.parent)
    original = audit._record

    def stage(*args):
        row = original(*args)
        manifest = fixed.path.parent / "binding.json"
        manifest.chmod(0o600)
        manifest.write_bytes(b"replacement")
        manifest.chmod(0o400)
        return row

    monkeypatch.setattr(audit, "_record", stage)
    with pytest.raises(AssessmentSourceError):
        _record(private, binding, _RECHECKED)
    assert _read(private, binding, _RECHECKED) is None
    assert _read(private, binding) == first
    assert (snapshot(_database(private).parent), snapshot(public.parent)) == before


def test_audit_authority_unavailability_does_not_open_store(prepared):
    _, private, binding, _ = prepared

    def unavailable(value):
        raise RuntimeError("private authority detail")

    with pytest.raises(audit.AssessmentInputAuditUnavailable, match="^plan_unavailable$"):
        _record(private, binding, operator=unavailable)
    assert not _database(private).exists()


def test_source_invalid_precedes_unavailable_authority(prepared):
    public, private, binding, fixed = prepared
    fixed.path.chmod(0o600)
    fixed.path.write_bytes(b"invalid fixed archive")
    fixed.path.chmod(0o400)
    before = snapshot(public.parent), snapshot(fixed.path.parent)
    called = []

    def unavailable(_):
        called.append(True)
        raise RuntimeError("private dependency diagnostic")

    with pytest.raises(AssessmentSourceError, match="^assessment_source_invalid$"):
        _record(private, binding, operator=unavailable)
    assert not called and not _database(private).exists()
    assert (snapshot(public.parent), snapshot(fixed.path.parent)) == before


@pytest.mark.parametrize("area", ["root", "audit-directory"])
def test_unsafe_audit_directories_are_storage_unavailable(prepared, area):
    public, private, binding, fixed = prepared
    original = _record(private, binding)
    path = _database(private)
    protected = snapshot(path.parent), snapshot(public.parent), snapshot(fixed.path.parent)
    directory = private if area == "root" else path.parent
    directory.chmod(0o755)
    with pytest.raises(audit.AssessmentInputAuditUnavailable, match="^plan_unavailable$"):
        _record(private, binding, _RECHECKED)
    with pytest.raises(audit.AssessmentInputAuditUnavailable, match="^plan_unavailable$"):
        _read(private, binding)
    directory.chmod(0o700)
    assert _read(private, binding) == original
    assert _read(private, binding, _RECHECKED) is None
    actual = snapshot(path.parent), snapshot(public.parent), snapshot(fixed.path.parent)
    assert actual == protected


_HOLD_LOCK = """
import fcntl, os, sqlite3, sys
kind, path = sys.argv[1:]
if kind == "directory":
    lock = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    fcntl.flock(lock, fcntl.LOCK_EX)
else:
    lock = sqlite3.connect(path)
    lock.execute("BEGIN IMMEDIATE")
print("ready", flush=True)
sys.stdin.read()
"""
_TRY_LOCK = """
import json, sys, time
from base_harness.report import assessment_input_audit as audit
private, raw, operation = sys.argv[1:]
binding = audit.AssessmentInputBinding(**json.loads(raw))
audit._AUDIT_WAIT_SECONDS = 0.2
started = time.monotonic()
try:
    if operation == "record":
        audit._record_assessment_input_audit(
            private, binding, phase="before_envelope", verify_operator_authority=lambda _: True,
        )
    else:
        audit._read_assessment_input_audit(private, key=binding.key, phase="source_fixed")
except audit.AssessmentInputAuditUnavailable as err:
    print(json.dumps([err.code, type(err.__cause__).__name__, time.monotonic() - started]))
"""


@pytest.mark.parametrize(("kind", "operation", "cause"), [
    ("directory", "record", "BlockingIOError"),
    ("directory", "read", "BlockingIOError"),
    ("sqlite", "record", "OperationalError"),
])
def test_separate_process_lock_is_bounded_and_same_input_retries_after_release(
    prepared, kind, operation, cause,
):
    public, private, binding, fixed = prepared
    first = _record(private, binding)
    path = _database(private)
    protected = snapshot(path.parent), snapshot(public.parent), snapshot(fixed.path.parent)
    target = private if kind == "directory" else path
    with subprocess.Popen(
        [sys.executable, "-c", _HOLD_LOCK, kind, str(target)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True,
    ) as holder:
        try:
            assert holder.stdout.readline().strip() == "ready"
            result = subprocess.run(
                [sys.executable, "-c", _TRY_LOCK, str(private), json.dumps(asdict(binding)),
                 operation],
                capture_output=True, timeout=2, text=True,
            )
            assert (result.returncode, result.stderr) == (0, "")
            code, exception, elapsed = json.loads(result.stdout)
            assert (code, exception) == ("plan_unavailable", cause)
            assert 0.1 <= elapsed < 1.5
            assert (snapshot(path.parent), snapshot(public.parent),
                    snapshot(fixed.path.parent)) == protected
        finally:
            holder.communicate(timeout=5)
    assert holder.returncode == 0
    assert _read(private, binding) == first
    assert _read(private, binding, _RECHECKED) is None
    final = _record(private, binding, _RECHECKED)
    assert _record(private, binding, _RECHECKED) == final
    assert _read(private, binding) == first
    assert (snapshot(public.parent), snapshot(fixed.path.parent)) == protected[1:]


_EVENT = "a2" * 16
_CANCEL_EVENT = "b4" * 16


def _setup(private, failures=(), *, event=_EVENT, cancelled=False, verify=lambda _: True):
    return audit._record_assessment_setup_audit(
        private, event_id=event, confirmed_failures=failures, cancelled=cancelled,
        verify_event_authority=verify,
    )


def _read_setup(private, event=_EVENT):
    return audit._read_assessment_setup_audit(private, event_id=event)


def test_prefreeze_failures_and_cancellation_store_only_the_fixed_result(tmp_path, archives):
    paths, *_ = archives
    public = tmp_path / "original.sqlite3"
    shutil.copyfile(paths[0], public)
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    protected = snapshot(tmp_path)
    seen = []

    def verify(value):
        seen.append(value)
        return True

    cases = (
        ("assessment_config_conflict", "assessment_capture_disabled"),
        ("assessment_capture_disabled", "assessment_source_invalid"),
        ("assessment_source_invalid", "assessment_secret_registry_invalid"),
        ("assessment_secret_registry_invalid", "assessment_budget_invalid"),
        ("assessment_budget_invalid", "plan_unavailable"),
        ("plan_unavailable",),
    )
    expected = []
    for index, failures in enumerate(cases):
        event = f"{index:032x}"
        record = _setup(private, failures[::-1], event=event, verify=verify)
        assert (record.event.event_id, record.event.outcome, record.event.reason) == (
            event, "assessment_setup_failed", failures[0],
        )
        assert _read_setup(private, event) == record
        expected.append((event, "assessment_setup_failed", failures[0], record.recorded_at))
    cancel = _setup(private, event=_CANCEL_EVENT, cancelled=True, verify=verify)
    assert (cancel.event.outcome, cancel.event.reason) == ("cancelled", None)
    assert _read_setup(private, _CANCEL_EVENT) == cancel
    assert seen[-1] == cancel.event and len(seen) == len(cases) + 1
    expected.append((_CANCEL_EVENT, "cancelled", None, cancel.recorded_at))
    db_path = _database(private)
    with closing(sqlite3.connect(db_path)) as db:
        assert db.execute("SELECT * FROM setup_audit ORDER BY event_id").fetchall() == expected
        assert db.execute("SELECT * FROM input_audit").fetchall() == []
    assert snapshot(tmp_path) == protected
    assert list(private.iterdir()) == [db_path.parent]
    assert list(db_path.parent.iterdir()) == [db_path]
    assert stat.S_IMODE(db_path.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(db_path.stat().st_mode) == 0o600


@pytest.mark.parametrize("failures,cancelled,event", [
    ((), False, _EVENT),
    (("assessment_source_invalid",), True, _EVENT),
    (("plan_rejected",), False, _EVENT),
    (("private-path-or-diagnostic",), False, _EVENT),
    ((), True, "raw-request-content"),
])
def test_prefreeze_audit_rejects_unfixed_payload_without_creating_store(
    tmp_path, failures, cancelled, event,
):
    seen = []
    with pytest.raises(AssessmentSourceError, match="^assessment_source_invalid$"):
        _setup(tmp_path, failures, event=event, cancelled=cancelled, verify=seen.append)
    assert seen == []
    assert list(tmp_path.iterdir()) == []


def test_prefreeze_audit_distinguishes_denied_and_unavailable_authority(tmp_path):
    def unavailable(_):
        raise RuntimeError("private dependency detail")

    with pytest.raises(AssessmentSourceError, match="^assessment_source_invalid$"):
        _setup(tmp_path, cancelled=True, verify=lambda _: False)
    with pytest.raises(audit.AssessmentInputAuditUnavailable, match="^plan_unavailable$") as err:
        _setup(tmp_path, cancelled=True, verify=unavailable)
    assert err.value.__cause__ is None
    assert _read_setup(tmp_path) is None
    assert list(tmp_path.iterdir()) == []
    assert _setup(tmp_path, cancelled=True) == _read_setup(tmp_path)


def test_prefreeze_concurrent_replay_and_detached_restore_preserve_success(prepared, tmp_path):
    public, private, binding, fixed = prepared
    first = _record(private, binding)
    assert _read_setup(private) is None
    protected = snapshot(public.parent), snapshot(fixed.path.parent)
    fail = ("assessment_source_invalid",)
    with ThreadPoolExecutor(max_workers=4) as pool:
        pending = [pool.submit(_setup, private, fail) for _ in range(4)]
        results = [future.result(timeout=8) for future in pending]
    assert len(set(results)) == 1
    original = results[0]
    assert _read(private, binding) == first
    final = _record(private, binding, _RECHECKED)
    assert _read(private, binding, _RECHECKED) == final
    raw = snapshot(_database(private).parent)
    with pytest.raises(AssessmentSourceError):
        _setup(private, cancelled=True)
    with pytest.raises(AssessmentSourceError):
        _setup(private, fail, verify=lambda _: False)
    assert _setup(private, ("plan_unavailable", *fail)) == original
    assert snapshot(_database(private).parent) == raw
    assert (snapshot(public.parent), snapshot(fixed.path.parent)) == protected

    detached = tmp_path / "restored"
    shutil.copytree(private, detached)
    public.unlink()
    shutil.rmtree(private)
    assert _read_setup(detached) == original
    assert _setup(detached, fail) == original
    assert _read(detached, binding) == first
    assert _read(detached, binding, _RECHECKED) == final
    assert snapshot(_database(detached).parent) == raw


def test_prefreeze_audit_lock_contention_leaves_no_terminal_record(prepared, monkeypatch):
    public, private, binding, fixed = prepared
    first = _record(private, binding)
    path = _database(private)
    protected = snapshot(path.parent), snapshot(public.parent), snapshot(fixed.path.parent)
    monkeypatch.setattr(audit, "_AUDIT_WAIT_SECONDS", 0.1)
    with subprocess.Popen(
        [sys.executable, "-c", _HOLD_LOCK, "sqlite", str(path)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    ) as holder:
        try:
            assert holder.stdout.readline().strip() == "ready"
            with pytest.raises(audit.AssessmentInputAuditUnavailable, match="^plan_unavailable$"):
                _setup(private, cancelled=True)
            assert _read_setup(private) is None
        finally:
            holder.communicate(timeout=5)
    assert holder.returncode == 0
    actual = snapshot(path.parent), snapshot(public.parent), snapshot(fixed.path.parent)
    assert actual == protected
    assert _setup(private, cancelled=True) == _read_setup(private)
    assert _read(private, binding) == first


_SETUP_CRASH = """
import os, sqlite3, sys
from base_harness.report import assessment_input_audit as audit
private, event_id, point = sys.argv[1:]
connect = sqlite3.connect
class Connection(sqlite3.Connection):
    def __exit__(self, *args):
        recorded_at, = self.execute("SELECT recorded_at FROM setup_audit").fetchone()
        print(recorded_at, flush=True)
        if point == "before":
            os._exit(72)
        super().__exit__(*args)
        os._exit(72)
def instrument(path, *args, **kwargs):
    if str(path).endswith("?mode=rw"):
        return connect(path, *args, factory=Connection, **kwargs)
    return connect(path, *args, **kwargs)
audit.sqlite3.connect = instrument
audit._record_assessment_setup_audit(private, event_id=event_id, cancelled=True,
                                     verify_event_authority=lambda _: True)
"""


@pytest.mark.parametrize("point", ["before", "after"])
def test_prefreeze_audit_crash_preserves_record_and_schema_transaction(prepared, point, tmp_path):
    public, private, binding, fixed = prepared
    first = _record(private, binding)
    protected = snapshot(public.parent), snapshot(fixed.path.parent)
    process = subprocess.run(
        [sys.executable, "-c", _SETUP_CRASH, str(private), _EVENT, point],
        capture_output=True, timeout=10, text=True,
    )
    assert process.returncode == 72, process.stderr
    assert process.stdout.strip()
    db_path = _database(private)
    detached = tmp_path / "crash-copy"
    shutil.copytree(db_path.parent, detached)
    with closing(sqlite3.connect(detached / db_path.name)) as db:
        expected_version = 2 if point == "after" else 1
        assert db.execute("PRAGMA user_version").fetchone() == (expected_version,)
        assert db.execute("SELECT count(*) FROM input_audit").fetchone() == (1,)
        setup_table = db.execute(
            "SELECT name FROM sqlite_schema WHERE name='setup_audit'",
        ).fetchone()
        assert setup_table == (("setup_audit",) if point == "after" else None)
    if point == "after":
        assert _read_setup(private).recorded_at == process.stdout.strip()
    retried = _setup(private, cancelled=True)
    assert (retried.recorded_at == process.stdout.strip()) is (point == "after")
    assert _setup(private, cancelled=True) == _read_setup(private) == retried
    assert _read(private, binding) == first
    with closing(sqlite3.connect(db_path)) as db:
        assert db.execute("SELECT count(*) FROM setup_audit").fetchone() == (1,)
    assert (snapshot(public.parent), snapshot(fixed.path.parent)) == protected
