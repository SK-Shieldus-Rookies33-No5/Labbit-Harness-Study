"""Cancellation contracts using synthetic private authority and real SQLite."""

import json
import os
import pickle
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import replace
from threading import Barrier

import pytest
import test_assessment_initialization as source

from base_harness import assessment_cancellation as cancel
from base_harness import assessment_initialization as init
from base_harness.report import assessment_input_audit as audit
from base_harness.report.assessment_source import AssessmentSourceError
from base_harness.settlement import IntegrityError

fixture = source.fixture
A = "a" * 31 + "1"
B = "a" * 31 + "2"
ASSESSMENT_ATTEMPT = "b" * 32


def _stored_input(private, path, request):
    record = private / "approved-input.pkl"
    with os.fdopen(os.open(record, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as file:
        pickle.dump((path, request), file)
        file.flush()
        os.fsync(file.fileno())
    return record


def _invoke(private, path, request, event=A, **overrides):
    options = dict(
        event_id=event,
        operator_subject="synthetic-canceller",
        load_approved_input=lambda key, op: (path, request),
        verify_initialization_authority=lambda observed: observed == request,
        verify_cancellation_authority=lambda received: (
            received.request == request
            and received.operator_subject == "synthetic-canceller"
            and received.event_id == event
        ),
    )
    options.update(overrides)
    return cancel.cancel_assessment(private, request.binding.key, request.operation_key, **options)


def _assessment_state(path):
    return source._rows(path, "SELECT evaluation_status,evaluation_phases FROM runs")


def _events(private):
    db = private / "assessment-input-audit" / "audit.sqlite3"
    if not source._rows(db, "SELECT name FROM sqlite_schema WHERE name='cancellation_audit'"):
        return []
    return source._rows(
        db,
        "SELECT event_id,attempt,result,revision FROM cancellation_audit ORDER BY event_id,attempt",
    )


def _after_end(private):
    db = private / "assessment-input-audit" / "audit.sqlite3"
    return source._rows(db, "SELECT attempt,phase,code FROM assessment_after_end")


def _accepted_assessment(db, result):
    receipt = source._canonical(
        {
            "version": "reviewed-evidence-v1",
            "run_id": result.run_id,
            "plan_id": "synthetic-plan",
            "parent_sha256": result.manifest_sha256,
            "payload": {
                "manifest_sha256": result.manifest_sha256,
                "steps": [
                    {
                        "step_id": "s1",
                        "status": "supported",
                        "citations": [
                            {"kind": "traffic", "id": "public-tx", "worker_run_id": "worker-a"},
                        ],
                    }
                ],
                "exchange_commitment": "a" * 64,
            },
        }
    )
    db.execute(
        "INSERT INTO receipts VALUES (2,?,?,?,?,?,1,?,'accepted')",
        (
            result.run_id,
            "reviewed_assessment",
            result.run_id,
            ASSESSMENT_ATTEMPT,
            source._sha(receipt),
            receipt,
        ),
    )
    db.execute('UPDATE runs SET evaluation_phases=\'{"assessment":"ok","review":null}\'')
    return receipt


def _publish_fixture(path, result, status, phases, code):
    """Supply a known publication to the cancellation reader without exercising a publisher."""
    report = source._canonical(
        {
            "run_id": result.run_id,
            "revision": 0,
            "status": status,
            "exit_code": code,
        }
    )
    markdown = b"# Synthetic stored evaluation\n"
    meta = source._canonical(
        {
            "json_sha256": source._sha(report),
            "markdown_sha256": source._sha(markdown),
        }
    ).decode()
    with closing(sqlite3.connect(path)) as db, db:
        _, parent = db.execute("SELECT max(seq),claimed FROM receipts").fetchone()
        seq = db.execute("SELECT max(seq)+1 FROM receipts").fetchone()[0]
        terminal = json.loads(db.execute("SELECT source_terminal_facts FROM runs").fetchone()[0])
        receipt = source._canonical(
            {
                "version": "reviewed-evidence-v1",
                "run_id": result.run_id,
                "plan_id": "synthetic-plan",
                "parent_sha256": parent,
                "payload": terminal | {"phases": phases, "evaluation_status": status},
            }
        )
        db.execute(
            "INSERT INTO receipts VALUES (?,?,?,?,?,?,1,?,'accepted')",
            (
                seq,
                result.run_id,
                "reviewed_terminal_facts",
                result.run_id,
                "d" * 32,
                source._sha(receipt),
                receipt,
            ),
        )
        decision = "f" * 64
        db.execute("INSERT INTO decisions VALUES (?,?,'','{}')", (decision, result.run_id))
        db.execute("INSERT INTO public_reports VALUES (0,?,?,?)", (meta, report, markdown))
        db.execute("UPDATE archive SET head=0")
        db.execute(
            "UPDATE runs SET evaluation_status=?, evaluation_phases=?, cutoff=?, current=?",
            (status, source._canonical(phases).decode(), seq, decision),
        )
    return report, markdown


def test_f4_reservation_recovered_by_cancellation_process_without_original_caller(fixture):
    private, path, request, _, _ = fixture
    record = _stored_input(private, path, request)
    script = """
import json, os, pickle, signal, sys
from pathlib import Path
from base_harness import assessment_cancellation as cancel, assessment_initialization as init

def load(*_):
    with open(sys.argv[1], "rb") as f:
        return pickle.load(f)

private, action = Path(sys.argv[1]).parent, sys.argv[2]
if action == "reserve":
    path, request = load()
    init._publish = lambda *_: os.kill(os.getpid(), signal.SIGKILL)
    init.initialize_assessment(
        private, path, request, verify_initialization_authority=lambda _: True,
    )
else:
    assert "request" not in globals() and "path" not in globals()
    result = cancel.cancel_assessment(
        private, sys.argv[3], sys.argv[4], event_id=sys.argv[5],
        operator_subject="synthetic-canceller", load_approved_input=load,
        verify_initialization_authority=lambda _: True,
        verify_cancellation_authority=lambda authority: authority.event_id == sys.argv[5],
    )
    print(json.dumps([result.status, result.exit_code, result.initialization.run_id,
                      result.initialization.attempt]))
"""
    args = [sys.executable, "-c", script, str(record)]
    assert subprocess.run([*args, "reserve"], timeout=15).returncode == -9
    (reserved,) = source._audit_rows(private)
    assert list(path.parent.iterdir()) == []
    result = subprocess.check_output(
        [*args, "cancel", request.binding.key, request.operation_key, A],
        timeout=15,
    )
    assert json.loads(result) == ["cancelled", 130, reserved[2], reserved[-1]]
    assert _assessment_state(path) == [
        ("cancelled", '{"assessment":"cancelled","review":"cancelled"}')
    ]
    assert source._rows(path, "SELECT seq,run,attempt FROM receipts") == [
        (1, reserved[2], reserved[-1])
    ]
    assert source._rows(path, "SELECT head FROM archive") == [(None,)]
    assert source._rows(path, "SELECT current,cutoff FROM runs") == [(None, None)]
    assert _events(private) == [(A, 1, "cancelled", None)]
    resumed = source._initialize(private, path, request)
    assert resumed.run_id == reserved[2]
    assert cancel.assessment_phase_start(path, resumed, "assessment") == (
        cancel.AssessmentPhaseStart(False, 130)
    )


@pytest.mark.parametrize("already_failed", [False, True])
def test_pre_reservation_cancel_or_conflicting_setup_failure(fixture, already_failed):
    private, path, request, _, _ = fixture
    if already_failed:
        existing = audit._record_assessment_setup_audit(
            private,
            event_id=request.setup_event_id,
            confirmed_failures=("assessment_secret_registry_invalid",),
            verify_event_authority=lambda _: True,
        )
        with pytest.raises(AssessmentSourceError):
            _invoke(private, path, request)
    else:
        result = _invoke(private, path, request)
        assert (result.status, result.exit_code, result.initialization) == ("cancelled", 130, None)
        existing = audit._read_assessment_setup_audit(private, event_id=request.setup_event_id)
        assert _invoke(private, path, request) == result
        with pytest.raises(init.AssessmentSetupCancelled):
            source._initialize(private, path, request)
    assert audit._read_assessment_setup_audit(private, event_id=request.setup_event_id) == existing
    assert not list(path.parent.iterdir())


@pytest.mark.parametrize("event", [A, B])
def test_rolled_back_intent_is_closed_before_next_authorized_attempt(fixture, monkeypatch, event):
    private, path, request, _, _ = fixture
    result = source._initialize(private, path, request)
    actual_write = cancel._write

    @contextmanager
    def lose_before_commit(*args):
        with actual_write(*args) as db:
            yield db
            raise OSError("synthetic rollback")

    monkeypatch.setattr(cancel, "_write", lose_before_commit)
    with pytest.raises(audit.AssessmentInputAuditUnavailable):
        _invoke(private, path, request)
    assert _assessment_state(path) == [(None, '{"assessment":null,"review":null}')]
    assert _events(private) == [(A, 1, "pending", None)]
    monkeypatch.setattr(cancel, "_write", actual_write)
    assert _invoke(private, path, request, event).initialization == result
    assert _events(private) == [
        (A, 1, "unapplied", None),
        (event, 2 if event == A else 1, "cancelled", None),
    ]
    assert (
        source._rows(
            private / "assessment-input-audit" / "audit.sqlite3",
            "SELECT * FROM initialization_failures",
        )
        == []
    )


def test_committed_cancellation_replay_after_publication_precedes_late_audit(fixture, monkeypatch):
    private, path, request, _, _ = fixture
    initialized = source._initialize(private, path, request)
    finish = cancel._finish_intent

    def unavailable(*args, **kw):
        raise OSError("synthetic private audit unavailable")

    monkeypatch.setattr(cancel, "_finish_intent", unavailable)
    with pytest.raises(audit.AssessmentInputAuditUnavailable):
        _invoke(private, path, request)
    assert _events(private) == [(A, 1, "pending", None)]
    phases = {"assessment": "cancelled", "review": "cancelled"}
    report, markdown = _publish_fixture(path, initialized, "cancelled", phases, 130)
    monkeypatch.setattr(cancel, "_finish_intent", finish)
    result = _invoke(private, path, request)
    assert (result.status, result.exit_code) == ("cancelled", 130)
    assert _events(private) == [(A, 1, "cancelled", None)]
    before = source.snapshot(path.parent)
    late = _invoke(private, path, request, B)
    assert _invoke(private, path, request, B) == late
    assert (late.status, late.exit_code, late.revision) == ("published", 130, 0)
    assert (late.json_report, late.markdown) == (report, markdown)
    assert _events(private) == [(A, 1, "cancelled", None), (B, 1, "late", 0)]
    assert source.snapshot(path.parent) == before


@pytest.mark.parametrize("published", [False, True])
def test_existing_failure_or_publication_is_preserved_on_audit_retry(
    fixture, monkeypatch, published
):
    private, path, request, _, _ = fixture
    initialized = source._initialize(private, path, request)
    phases = {"assessment": "timeout", "review": "unavailable"}
    if published:
        report, markdown = _publish_fixture(path, initialized, "completed", phases, 5)
    else:
        with closing(sqlite3.connect(path)) as db, db:
            db.execute(
                "UPDATE runs SET evaluation_status='failed', evaluation_phases=?",
                (source._canonical(phases).decode(),),
            )
    finish = cancel._finish_intent

    def unavailable(*_):
        raise OSError("synthetic audit write unavailable")

    monkeypatch.setattr(cancel, "_finish_intent", unavailable)
    with pytest.raises(audit.AssessmentInputAuditUnavailable):
        _invoke(private, path, request)
    monkeypatch.setattr(cancel, "_finish_intent", finish)
    result = _invoke(private, path, request)
    assert _invoke(private, path, request) == result
    if published:
        assert (result.status, result.exit_code, result.json_report, result.markdown) == (
            "published",
            5,
            report,
            markdown,
        )
        assert _events(private) == [(A, 1, "late", 0)]
    else:
        assert (result.status, result.exit_code) == ("failed", 1)
        assert _events(private) == [(A, 1, "late_failed", None)]
        assert _assessment_state(path) == [("failed", source._canonical(phases).decode())]


@pytest.mark.parametrize("phase", ["assessment", "review"])
def test_phase_start_race_preserves_only_accepted_receipts(fixture, phase):
    private, path, request, _, _ = fixture
    initialized = source._initialize(private, path, request)
    starts = []
    if phase == "review":
        assert cancel.assessment_phase_start(path, initialized, "assessment").allowed
        starts.append("assessment")
        with closing(sqlite3.connect(path)) as db, db:
            _accepted_assessment(db, initialized)
    assert cancel.assessment_phase_start(path, initialized, phase).allowed
    _invoke(private, path, request)
    phases = {"assessment": "ok" if phase == "review" else "cancelled", "review": "cancelled"}
    assert _assessment_state(path) == [("cancelled", source._canonical(phases).decode())]
    # The caller already passed the gate once. Further gates observe the committed cancellation.
    starts.append(phase)
    assert len(starts) == (2 if phase == "review" else 1)
    assert all(
        cancel.assessment_phase_start(path, initialized, name)
        == cancel.AssessmentPhaseStart(False, 130)
        for name in ("assessment", "review")
    )
    before = source._rows(path, "SELECT * FROM receipts ORDER BY seq")
    attempt = "e" * 32
    for _ in range(2):
        assert (
            cancel.accept_assessment_phase_result(
                private,
                path,
                initialized,
                phase=phase,
                attempt=attempt,
                submission_sha256="e" * 64,
                receive=lambda _: pytest.fail("late result entered writer"),
            )
            == "receipt_after_evaluation_end"
        )
    assert _after_end(private) == [(attempt, phase, "receipt_after_evaluation_end")]
    assert source._rows(path, "SELECT * FROM receipts ORDER BY seq") == before
    assert _assessment_state(path) == [("cancelled", source._canonical(phases).decode())]


@pytest.mark.parametrize("instruction", ["cancel-before-any", "cancel-before-review", "both"])
def test_checks_before_each_phase_skip_cancelled_calls(fixture, instruction):
    private, path, request, _, _ = fixture
    initialized = source._initialize(private, path, request)
    if instruction == "cancel-before-any":
        _invoke(private, path, request)
        assert source._initialize(private, path, request) == initialized
    starts = []
    if cancel.assessment_phase_start(path, initialized, "assessment").allowed:
        starts.append("assessment")
        assert cancel.accept_assessment_phase_result(
            private,
            path,
            initialized,
            phase="assessment",
            attempt=ASSESSMENT_ATTEMPT,
            submission_sha256="a" * 64,
            receive=lambda db: _accepted_assessment(db, initialized),
        )
        if instruction == "cancel-before-review":
            _invoke(private, path, request)
    if cancel.assessment_phase_start(path, initialized, "review").allowed:
        starts.append("review")
    expected = {
        "cancel-before-any": [],
        "cancel-before-review": ["assessment"],
        "both": ["assessment", "review"],
    }
    assert starts == expected[instruction]
    if instruction == "cancel-before-review":
        assert cancel.assessment_phase_start(path, initialized, "review").exit_code == 130
        assert _assessment_state(path) == [
            ("cancelled", '{"assessment":"ok","review":"cancelled"}')
        ]


@pytest.mark.parametrize("pending", [False, True])
def test_foreign_cancelled_archive_is_preserved_before_intent(
    fixture, tmp_path, monkeypatch, pending,
):
    private, path, request, producer, _ = fixture

    def stop(*args):
        raise OSError("synthetic interrupted write")

    with monkeypatch.context() as patch:
        if pending:
            source._initialize(private, path, request)
            patch.setattr(cancel, "_commit_cancel", stop)
            with pytest.raises(audit.AssessmentInputAuditUnavailable):
                _invoke(private, path, request)
            path.rename(tmp_path / "original-evaluation.db")
        else:
            patch.setattr(init, "_publish", stop)
            with pytest.raises(audit.AssessmentInputAuditUnavailable):
                source._initialize(private, path, request)
    prior_events = [(A, 1, "pending", None)] if pending else []
    assert _events(private) == prior_events
    other = tmp_path / "other-private"
    origin = producer / "original.sqlite3"
    other_request = source._approved_input(origin, other, source._read(origin, source.RUN, 0))
    source._initialize(other, path, other_request)
    reservation = source._audit_rows(private)
    with closing(sqlite3.connect(path)) as keeper:
        keeper.execute("SELECT head FROM archive").fetchone()
        _invoke(other, path, other_request)
        before = source.snapshot(path.parent)
        assert before[path.name + "-wal"][0]
        with pytest.raises(IntegrityError, match="^publication_conflict$"):
            _invoke(private, path, request)
        assert source.snapshot(path.parent) == before
        assert source._audit_rows(private) == reservation
    assert _events(private) == prior_events
    assert ("publication_conflict",) in source._rows(
        private / "assessment-input-audit" / "audit.sqlite3",
        "SELECT code FROM initialization_failures",
    )


def test_recovery_verifies_exact_keys_and_current_authority(fixture):
    private, path, request, _, _ = fixture
    source._initialize(private, path, request)
    before = source.snapshot(path.parent)
    archived = source._audit_rows(private)
    for options, error in (
        ({"load_approved_input": lambda *_: None}, AssessmentSourceError),
        (
            {"load_approved_input": lambda *_: (path, replace(request, operation_key="different"))},
            AssessmentSourceError,
        ),
        (
            {"load_approved_input": lambda *_: (path.with_name("different.db"), request)},
            AssessmentSourceError,
        ),
        ({"verify_initialization_authority": lambda _: False}, AssessmentSourceError),
        ({"verify_cancellation_authority": lambda _: False}, AssessmentSourceError),
    ):
        with pytest.raises(error):
            _invoke(private, path, request, **options)
    assert source.snapshot(path.parent) == before and source._audit_rows(private) == archived
    assert _events(private) == []


def test_two_cancellation_callers_share_one_winning_event(fixture):
    private, path, request, _, _ = fixture
    initialized = source._initialize(private, path, request)
    ready = Barrier(2)

    def invoke(event):
        ready.wait(timeout=5)
        return _invoke(private, path, request, event)

    with ThreadPoolExecutor(2) as executor:
        results = list(executor.map(invoke, (A, B)))
    assert [(result.initialization, result.exit_code) for result in results] == [
        (initialized, 130),
        (initialized, 130),
    ]
    assert sorted(row[2] for row in _events(private)) == ["already_cancelled", "cancelled"]
    assert source._rows(path, "SELECT seq FROM receipts") == [(1,)]
    with pytest.raises(AssessmentSourceError):
        _invoke(
            private,
            path,
            request,
            A,
            operator_subject="different",
            verify_cancellation_authority=lambda _: True,
        )
    assert len(_events(private)) == 2
