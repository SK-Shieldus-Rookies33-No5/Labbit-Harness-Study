"""Synthetic authority and real SQLite for the offline initialization boundary."""

import fcntl
import hmac
import json
import os
import pickle
import shutil
import signal
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import replace
from pathlib import Path
from threading import Barrier

import pytest
import test_assessment_source
from test_assessment_projection import _DECLARED, _IN, _OUT, _public_db
from test_assessment_source import RUN, _canonical, _read, _sha, _v2_case
from test_run_db_cli import snapshot

from base_harness import assessment_initialization as init
from base_harness.errors import TrafficSchemaError
from base_harness.report import assessment_input_audit as audit
from base_harness.report.assessment_projection import AssessmentSecretRegistryError
from base_harness.report.assessment_scope import AssessmentEvidenceScope, AssessmentSourceScope
from base_harness.report.assessment_source import AssessmentSourceError
from base_harness.report.assessment_source_store import freeze_assessment_source
from base_harness.run_db import RunDB
from base_harness.settlement import IntegrityError
from base_harness.traffic.store import TrafficStore

approved_fixture = test_assessment_source.approved


def _approved_input(origin, private, source, *, before_envelope=True):
    private.mkdir(0o700)
    binding = audit.AssessmentInputBinding(
        "input-fixture",
        source.run_id,
        source.revision,
        source.snapshot_sha256,
        "private-operator-fixture",
        "private-authority-fixture",
        _sha(b"scope-fixture"),
    )
    freeze_assessment_source(
        origin,
        private,
        key=binding.key,
        run_id=binding.run_id,
        revision=binding.revision,
        expected_sha256=binding.expected_sha256,
    )
    for phase in ("source_fixed", "before_envelope") if before_envelope else ("source_fixed",):
        audit._record_assessment_input_audit(
            private,
            binding,
            phase=phase,
            verify_operator_authority=lambda observed: observed == binding,
        )
    scopes = AssessmentSourceScope(
        source.run_id,
        source.revision,
        source.snapshot_sha256,
        frozenset({_IN, _OUT}),
        tuple(
            AssessmentEvidenceScope(
                row.kind,
                row.id,
                row.worker_run_id,
                row.sha256,
                frozenset({_OUT if row.id == "outside" else _IN}),
            )
            for row in source.evidence
        ),
    )
    plan = {
        "mode": "reviewed_evidence_v1",
        "source_run_id": source.run_id,
        "source_revision": source.revision,
        "source_snapshot_sha256": source.snapshot_sha256,
        "plan_id": "synthetic-plan",
        "policy_version": 1,
        "approved": True,
        "allowed_hosts": ["synthetic.example.test:443"],
        "allowed_paths": ["/accepted"],
        "steps": [
            {
                "step_id": "s1",
                "required": True,
                "evidence_kinds": ["traffic", "snapshot"],
                "required_work_ids": list(source.required_work_ids),
            }
        ],
    }
    key = b"\xd0" * 32
    secret_plan = _canonical({
        "kind": "plan", "plan_id": plan["plan_id"], "data": "private synthetic goal",
    })
    plan["private_commitment"] = hmac.digest(key, secret_plan, "sha256").hex()
    plan_ref = private / "private-plan-audit-reference"
    plan_ref.write_bytes(_canonical({"key": key.hex(), "canonical": secret_plan.decode()}))
    plan_ref.chmod(0o600)
    return init.ApprovedAssessmentInitialization(
        binding,
        "stable-operation",
        "a" * 32,
        "private-plan-audit-reference",
        _canonical(plan | {"plan_sha256": _sha(_canonical(plan))}),
        scopes,
        frozenset({_IN}),
        (_DECLARED,),
    )


@pytest.fixture
def fixture(tmp_path):
    origin_dir = tmp_path / "producer"
    origin_dir.mkdir()
    origin = origin_dir / "original.sqlite3"
    records = _public_db(origin)
    private = tmp_path / "private"
    request = _approved_input(origin, private, _read(origin, RUN, 0))
    public = tmp_path / "public"
    public.mkdir()
    return private, public / "run.sqlite3", request, origin_dir, records


def _initialize(private, path, request):
    return init.initialize_assessment(
        private,
        path,
        request,
        verify_initialization_authority=lambda observed: observed is request,
        verify_setup_event_authority=lambda observed, event: (
            observed is request and event == _c1_event(request)
        ),
    )


def _c1_event(request):
    return audit.AssessmentSetupEvent(
        request.setup_event_id, "assessment_setup_failed", "assessment_secret_registry_invalid",
    )


def _rows(path, sql, args=()):
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        return db.execute(sql, args).fetchall()


def _audit_rows(private):
    return _rows(
        private / "assessment-input-audit" / "audit.sqlite3",
        "SELECT input_key,operation_key,run,destination,criteria_hash,manifest_sha256,attempt "
        "FROM initialization_audit ORDER BY operation_key",
    )


def _expected_v2(records):
    traffic, _, snapshot, summary = records
    safe_url = "https://synthetic.example.test/accepted?view=general"
    expected_traffic = {
        "transaction_id": "public-tx",
        "worker_run_id": "worker-a",
        "run_id": RUN,
        "request": {
            "url": safe_url,
            "method": "get",
            "headers": [{"name": "Accept", "value": "text/plain"}],
            "query": [],
            "body": {"text": '{"description":"[masked]"}'},
        },
        "response": {"status": 200, "headers": []},
        "execution": {"sent_at": "2026-11-27T00:00:00+00:00"},
        "note": "[masked]",
    }
    expected_snapshot = snapshot | {
        "note": "[masked] public note [masked]",
        "masked_transaction": snapshot["masked_transaction"] | {"request": {"headers": []}},
    }
    return (
        ("traffic", "public-tx", "worker-a", _canonical(expected_traffic)),
        ("snapshot", "snap-public-tx", "worker-a", _canonical(expected_snapshot)),
        ("worker_summary", "worker-a", "worker-a", _canonical(summary)),
    )


def _assert_public(path, result, request, expected, omitted, terminal):
    assert _rows(path, "SELECT run,version,head FROM archive") == [(result.run_id, 1, None)]
    criteria_hash = _sha(request.criteria)
    assert _rows(
        path,
        "SELECT run,version,criteria,criteria_hash,cutoff,current,source_terminal_facts,"
        "evaluation_status,evaluation_phases FROM runs",
    ) == [
        (
            result.run_id,
            "reviewed-evidence-v1",
            request.criteria.decode(),
            criteria_hash,
            None,
            None,
            _canonical(terminal).decode(),
            None,
            '{"assessment":null,"review":null}',
        ),
    ]
    assert _rows(
        path,
        "SELECT run,kind,id,worker_run_id,sha256,data FROM reviewed_evidence_copies ORDER BY rowid",
    ) == [(result.run_id, k, i, w, _sha(data), data) for k, i, w, data in expected]
    manifest = _canonical(
        {
            "version": "reviewed-evidence-v1",
            "run_id": result.run_id,
            "plan_id": json.loads(request.criteria)["plan_id"],
            "parent_sha256": criteria_hash,
            "payload": {
                "items": [
                    {"kind": k, "id": i, "worker_run_id": w, "sha256": _sha(data)}
                    for k, i, w, data in expected
                ],
                "omitted_kinds": omitted,
            },
        }
    )
    assert result.manifest_sha256 == _sha(manifest)
    assert _rows(path, "SELECT * FROM receipts") == [
        (
            1,
            result.run_id,
            "reviewed_evidence_manifest",
            result.run_id,
            result.attempt,
            _sha(manifest),
            1,
            manifest,
            "accepted",
        ),
    ]
    assert (
        _rows(path, "SELECT * FROM public_reports") == _rows(path, "SELECT * FROM decisions") == []
    )
    assert _rows(path, "PRAGMA user_version") == [(1,)]


def test_atomic_initialization_detached_file_and_backup(fixture, tmp_path, monkeypatch):
    private, path, request, origin_dir, records = fixture
    origin_before = snapshot(origin_dir)
    expected = _expected_v2(records)
    original_verify = init._verify_snapshot

    def verify_approval(observed):
        record = json.loads((private / observed.plan_audit_ref).read_bytes())
        calculated = hmac.digest(
            bytes.fromhex(record["key"]), record["canonical"].encode(), "sha256",
        ).hex()
        return observed == request and hmac.compare_digest(
            json.loads(observed.criteria)["private_commitment"], calculated,
        )

    def observe(db, prepared, expected_schema, **kwargs):
        if kwargs.get("initializing"):
            assert not path.exists()
            assert len(_audit_rows(private)) == 1
            assert db.in_transaction
            with closing(
                sqlite3.connect(init_path(db).as_uri() + "?mode=ro", uri=True)
            ) as separate:
                assert separate.execute("SELECT name FROM sqlite_schema").fetchall() == []
        return original_verify(db, prepared, expected_schema, **kwargs)

    monkeypatch.setattr(init, "_verify_snapshot", observe)
    result = init.initialize_assessment(
        private, path, request, verify_initialization_authority=verify_approval,
    )
    assert _initialize(private, path, request) == result
    assert _audit_rows(private) == [
        (
            request.binding.key,
            request.operation_key,
            result.run_id,
            str(path),
            _sha(request.criteria),
            result.manifest_sha256,
            result.attempt,
        )
    ]
    assert snapshot(origin_dir) == origin_before
    assert set(snapshot(path.parent)) == {path.name}
    assert path.read_bytes()[18:20] == b"\x02\x02"
    detached = tmp_path / "detached"
    detached.mkdir()
    backup = detached / "backup.sqlite3"
    RunDB(path).backup(backup)
    copy = detached / path.name
    shutil.copyfile(path, copy)
    for restored in (copy, backup):
        before = snapshot(detached)
        _assert_public(
            restored,
            result,
            request,
            expected,
            [],
            {
                "status": "completed",
                "stop_reason": "planner_completed",
                "required_work": [],
            },
        )
        rows = _rows(
            restored,
            "SELECT run_id,intent_id,worker_run_id,transaction_id,source,"
            "created_at,method,url,status_code,record_json FROM traffic_entries",
        )
        assert rows == [
            (
                result.run_id,
                "",
                "worker-a",
                "public-tx",
                "assessment",
                "2026-11-27T00:00:00+00:00",
                "GET",
                "https://synthetic.example.test/accepted?view=general",
                200,
                expected[0][3].decode(),
            )
        ]
        with TrafficStore(restored, read_only=True) as traffic:
            row = traffic.get(result.run_id, "worker-a", "public-tx")
            assert _canonical(row.record) == expected[0][3]
        assert snapshot(detached) == before
        for marker in (
            _DECLARED,
            "F0UR",
            "private-operator-fixture",
            "private-plan-audit-reference",
            "private synthetic goal",
        ):
            assert marker.encode() not in restored.read_bytes()


def init_path(db):
    return Path(db.execute("PRAGMA database_list").fetchone()[2])


def test_verified_approval_source_uses_selected_supply(approved_fixture, tmp_path):
    copies, first, _, _, _ = approved_fixture
    origin = copies[0]
    private = tmp_path / "private"
    request = _approved_input(origin, private, _read(origin, first.run, 0))
    path = tmp_path / "evaluation.db"
    result = _initialize(private, path, request)
    expected = []
    supply = json.loads(first.frozen_supply)
    for kind in ("traffic", "snapshot", "worker_summary"):
        for item in supply[kind]["items"]:
            if kind == "traffic":
                (record,) = (row for row in first.traffic_rows if row.transaction_id == item["id"])
                data = _canonical(
                    json.loads(record.record_json)
                    | {
                        "run_id": first.run,
                        "transaction_id": item["id"],
                        "worker_run_id": item["worker_run_id"],
                    }
                )
            else:
                data = _canonical(item["data"])
            expected.append((kind, item["id"], item["worker_run_id"], data))
    _assert_public(
        path,
        result,
        request,
        expected,
        ["snapshot"],
        {
            "status": "completed",
            "stop_reason": "planner_completed",
            "required_work": [],
        },
    )


def test_initialization_preserves_unfinished_terminal_facts(tmp_path):
    origin = tmp_path / "source.db"
    _v2_case(origin, completed=False, explicit=True, status="cancelled")
    private = tmp_path / "private"
    request = _approved_input(origin, private, _read(origin, RUN, 0))
    path = tmp_path / "evaluation.db"
    result = _initialize(private, path, request)
    assert _rows(path, "SELECT run,source_terminal_facts,evaluation_status FROM runs") == [
        (
            result.run_id,
            '{"required_work":["review"],"status":"cancelled","stop_reason":"cancelled"}',
            None,
        ),
    ]


def test_empty_supply_still_has_first_manifest_and_traffic_schema(tmp_path):
    origin = tmp_path / "source.db"
    _v2_case(origin, shape="receipt", declared=False)
    private = tmp_path / "private"
    request = _approved_input(origin, private, _read(origin, RUN, 0))
    path = tmp_path / "evaluation.db"
    result = _initialize(private, path, request)
    _assert_public(path, result, request, (), ["traffic", "snapshot", "worker_summary"], {
        "status": "completed", "stop_reason": "planner_completed", "required_work": [],
    })
    assert _rows(path, "SELECT * FROM traffic_entries") == []
    assert _rows(path, "SELECT value FROM traffic_meta") == [("base-harness-traffic-sqlite-1",)]


@pytest.mark.parametrize("group", ["archive", "runs", "copies", "traffic", "manifest"])
def test_partial_stage_failure_rolls_back_and_reuses_private_attempt(fixture, monkeypatch, group):
    private, path, request, _, _ = fixture
    real = init._stage_rows
    observed = []
    tables = {
        "archive": "archive",
        "runs": "runs",
        "copies": "reviewed_evidence_copies",
        "traffic": "traffic_entries",
        "manifest": "receipts",
    }

    def fail(db, prepared):
        def intercept(sql):
            if sql.startswith("INSERT INTO main." + tables[group]):
                # Interrupt after this step by denying the next write, or by
                # raising immediately after all writes for the last step.
                observed.append(sql)

        db.set_trace_callback(intercept)

        def authorize(action, table, *_):
            if (
                action == sqlite3.SQLITE_INSERT
                and table in tables.values()
                and observed
                and table != tables[group]
            ):
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        db.set_authorizer(authorize)
        real(db, prepared)
        raise OSError("synthetic stage interruption")

    monkeypatch.setattr(init, "_stage_rows", fail)
    with pytest.raises(audit.AssessmentInputAuditUnavailable, match="^plan_unavailable$"):
        _initialize(private, path, request)
    assert observed and not list(path.parent.iterdir())
    (reserved,) = _audit_rows(private)
    monkeypatch.setattr(init, "_stage_rows", real)
    result = _initialize(private, path, request)
    assert (result.run_id, result.manifest_sha256, result.attempt) == (reserved[2], *reserved[-2:])


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE traffic_entries SET seq=42",
        "UPDATE receipts SET claimed=printf('%064d', 0)",
        "UPDATE reviewed_evidence_copies SET data=X'7B7D' WHERE kind='snapshot'",
        "UPDATE traffic_entries SET method='POST'",
    ],
)
def test_precommit_projection_mismatch_is_rolled_back(fixture, monkeypatch, sql):
    private, path, request, _, _ = fixture
    real = init._stage_rows

    def corrupt(db, prepared):
        real(db, prepared)
        db.execute(sql)

    monkeypatch.setattr(init, "_stage_rows", corrupt)
    with pytest.raises(IntegrityError, match="^publication_projection_mismatch$"):
        _initialize(private, path, request)
    assert list(path.parent.iterdir()) == []
    assert _rows(
        private / "assessment-input-audit" / "audit.sqlite3",
        "SELECT code FROM initialization_failures",
    ) == [("publication_projection_mismatch",)]


def test_restarts_after_response_loss_and_competing_requests_preserve_progress(
    fixture, monkeypatch
):
    private, path, request, _, _ = fixture
    real = init._publish
    committed = []

    def lose_response(path, prepared):
        committed.append(real(path, prepared))
        raise OSError("simulated lost response")

    monkeypatch.setattr(init, "_publish", lose_response)
    with pytest.raises(audit.AssessmentInputAuditUnavailable, match="^plan_unavailable$"):
        _initialize(private, path, request)
    (result,) = committed
    monkeypatch.setattr(init, "_publish", real)
    first = _rows(path, "SELECT * FROM receipts")
    data = _canonical(
        {
            "version": "reviewed-evidence-v1",
            "run_id": result.run_id,
            "plan_id": "synthetic-plan",
            "parent_sha256": result.manifest_sha256,
            "payload": {
                "manifest_sha256": result.manifest_sha256,
                "steps": [],
                "exchange_commitment": "a" * 64,
            },
        }
    )
    with closing(sqlite3.connect(path)) as live, live:
        live.execute(
            "UPDATE runs SET evaluation_status='cancelled', evaluation_phases="
            """'{"assessment":"ok","review":"cancelled"}'"""
        )
        live.execute(
            "INSERT INTO receipts VALUES (2,?,?,?,? ,?,1,?,'accepted')",
            (result.run_id, "reviewed_assessment", result.run_id, "b" * 32, _sha(data), data),
        )
        live.commit()
        before = snapshot(path.parent)
        participants = Barrier(2)

        def resume():
            participants.wait(timeout=5)
            return _initialize(private, path, request)

        with ThreadPoolExecutor(2) as workers:
            futures = [workers.submit(resume) for _ in range(2)]
            assert [future.result(timeout=15) for future in futures] == [result, result]
        assert snapshot(path.parent) == before
        assert live.execute("SELECT evaluation_status,evaluation_phases FROM runs").fetchall() == [
            ("cancelled", '{"assessment":"ok","review":"cancelled"}'),
        ]
        assert live.execute("SELECT * FROM receipts ORDER BY seq").fetchall()[0:1] == first
    assert len(_audit_rows(private)) == 1


@pytest.mark.parametrize("point", ["reservation", "reserved", "staged_commit", "installed"])
def test_abrupt_process_exit_and_retry(fixture, tmp_path, point):
    private, path, request, _, _ = fixture
    arguments = tmp_path / "args.pkl"
    arguments.write_bytes(pickle.dumps((private, path, request)))
    script = """
import os, pickle, signal, sys
from base_harness import assessment_initialization as init
from base_harness.report import assessment_input_audit as audit
with open(sys.argv[1], "rb") as f:
    private, path, request = pickle.load(f)
point = sys.argv[2]
if point == "reservation":
    original = audit._reserve_initialization
    def fail(*args):
        original(*args)
        os._exit(77)
    audit._reserve_initialization = fail
elif point == "reserved":
    def kill(path, prepared):
        os.kill(os.getpid(), signal.SIGKILL)
    init._publish = kill
elif point == "staged_commit":
    original = init._build
    def fail(*args):
        original(*args)
        os._exit(77)
    init._build = fail
elif point == "installed":
    original = init._publish
    def fail(*args):
        original(*args)
        os._exit(77)
    init._publish = fail
init.initialize_assessment(private, path, request, verify_initialization_authority=lambda _: True)
"""
    completed = subprocess.run([sys.executable, "-c", script, str(arguments), point], timeout=20)
    assert completed.returncode == (-signal.SIGKILL if point == "reserved" else 77)
    assert path.exists() == (point == "installed")
    prior = []
    if point == "reservation":
        assert _rows(
            private / "assessment-input-audit" / "audit.sqlite3",
            "SELECT name FROM sqlite_schema WHERE name='initialization_audit'",
        ) == []
    else:
        prior = _audit_rows(private)
        assert len(prior) == 1
        assert prior[0][0:2] == (request.binding.key, request.operation_key)
        assert prior[0][3:5] == (str(path), _sha(request.criteria))
    if point in ("reservation", "reserved"):
        assert list(path.parent.iterdir()) == []
    if point == "staged_commit":
        with pytest.raises(AssessmentSourceError):
            _setup_cancel(private, request)
        assert audit._read_assessment_setup_audit(private, event_id=request.setup_event_id) is None
        assert _audit_rows(private) == prior
    if point == "reserved":
        subprocess.run(
            [sys.executable, "-c", script, str(arguments), "recover"], check=True, timeout=20,
        )
        assert _audit_rows(private) == prior
        assert _rows(path, "SELECT seq,run,attempt,claimed FROM receipts") == [
            (1, prior[0][2], prior[0][-1], prior[0][-2]),
        ]
    result = _initialize(private, path, request)
    assert [item.name for item in path.parent.iterdir()] == [path.name]
    assert len(_audit_rows(private)) == 1
    if prior:
        assert _audit_rows(private) == prior
        assert (result.run_id, result.attempt) == (prior[0][2], prior[0][-1])
    assert _rows(path, "SELECT seq,run,attempt FROM receipts") == [
        (1, result.run_id, result.attempt)
    ]


def _setup_cancel(private, request):
    return audit._record_assessment_setup_audit(
        private,
        event_id=request.setup_event_id,
        cancelled=True,
        verify_event_authority=lambda event: event.event_id == request.setup_event_id,
    )


def test_committed_preapproval_cancellation_blocks_initialization_even_without_source(
    fixture, tmp_path,
):
    _, path, request, _, _ = fixture
    private = tmp_path / "cancelled-before-freeze"
    private.mkdir(0o700)
    cancelled = _setup_cancel(private, request)
    with pytest.raises(init.AssessmentSetupCancelled, match="^cancelled$") as result:
        _initialize(private, path, request)
    assert result.value.exit_code == 130 and not list(path.parent.iterdir())
    assert audit._read_assessment_setup_audit(private, event_id=request.setup_event_id) == cancelled
    assert _rows(
        private / "assessment-input-audit" / "audit.sqlite3",
        "SELECT name FROM sqlite_schema WHERE name='initialization_audit'",
    ) == []


def test_failure_audit_occurs_after_public_lock_and_sqlite_rollback(fixture, monkeypatch):
    private, path, request, _, _ = fixture
    lock_private = audit._audit_root
    lock_public = init.lock_private_directory
    operations = []

    def check_unlocked(directory):
        fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(fd)

    @contextmanager
    def private_audit(*args):
        check_unlocked(path.parent)
        operations.append("audit")
        with lock_private(*args) as root:
            yield root

    def public_lock(*args):
        check_unlocked(private)
        operations.append("public")
        return lock_public(*args)

    def fail(db, prepared):
        assert db.in_transaction
        raise OSError("synthetic public write failure")

    monkeypatch.setattr(audit, "_audit_root", private_audit)
    monkeypatch.setattr(init, "lock_private_directory", public_lock)
    monkeypatch.setattr(init, "_stage_rows", fail)
    with pytest.raises(audit.AssessmentInputAuditUnavailable):
        _initialize(private, path, request)
    assert operations == ["audit", "public", "audit"]
    assert list(path.parent.iterdir()) == []


def _replan(request, **changes):
    plan = json.loads(request.criteria)
    del plan["plan_sha256"]
    plan.update(changes)
    return replace(request, criteria=_canonical(plan | {"plan_sha256": _sha(_canonical(plan))}))


def test_same_operation_and_path_conflicts_preserve_reservation_and_archive(fixture):
    private, path, request, _, _ = fixture
    result = _initialize(private, path, request)
    saved = _audit_rows(private)
    before = snapshot(path.parent)
    for changed in (
        _replan(request, plan_id="other-plan"),
        replace(request, declared_secrets=(_DECLARED, "unused-other-secret")),
        replace(request, declared_secrets=(_DECLARED, "reviewed_evidence")),
        replace(request, operation_key="other-operation", setup_event_id="b" * 32),
    ):
        with pytest.raises(IntegrityError, match="^publication_conflict$"):
            _initialize(private, path, changed)
        assert snapshot(path.parent) == before and _audit_rows(private) == saved
    second = _initialize(
        private, path.with_name("other.sqlite3"),
        replace(request, operation_key="other-operation", setup_event_id="b" * 32),
    )
    assert second.run_id != result.run_id and second.attempt != result.attempt
    assert len(_audit_rows(private)) == 2


@pytest.mark.parametrize("crossing_private_roots", [False, True])
def test_concurrent_initialization_never_overwrites(
    fixture, tmp_path, monkeypatch, crossing_private_roots
):
    private, path, request, producer, _ = fixture
    other, other_request = private, request
    if crossing_private_roots:
        other = tmp_path / "another-audit"
        origin = producer / "original.sqlite3"
        other_request = _approved_input(origin, other, _read(origin, RUN, 0))
    synchronized = Barrier(2)
    real = init._publish

    def race(*args):
        synchronized.wait(timeout=5)
        return real(*args)

    monkeypatch.setattr(init, "_publish", race)
    with ThreadPoolExecutor(2) as pool:
        a = pool.submit(_initialize, private, path, request)
        b = pool.submit(_initialize, other, path, other_request)
        winners, losers = [], []
        for attempt in (a, b):
            try:
                winners.append(attempt.result(timeout=15))
            except IntegrityError as exc:
                losers.append(str(exc))
    winner = winners[0]
    if crossing_private_roots:
        assert winners == [winner] and losers == ["publication_conflict"]
    else:
        assert winners == [winner, winner] and not losers
        assert len(_audit_rows(private)) == 1
    assert _rows(path, "SELECT seq,run,attempt FROM receipts") == [
        (1, winner.run_id, winner.attempt)
    ]
    assert [member.name for member in path.parent.iterdir()] == [path.name]


def test_fixed_source_changed_after_staging_never_installs(fixture, monkeypatch):
    private, path, request, producer, _ = fixture
    before = snapshot(producer)
    build = init._build

    def replace_fixed(staged, prepared):
        build(staged, prepared)
        prepared.fixed_path.rename(prepared.fixed_path.with_name("moved"))
        prepared.fixed_path.touch()

    monkeypatch.setattr(init, "_build", replace_fixed)
    with pytest.raises(AssessmentSourceError, match="^assessment_source_invalid$"):
        _initialize(private, path, request)
    assert snapshot(producer) == before
    assert list(path.parent.iterdir()) == []
    assert _rows(
        private / "assessment-input-audit" / "audit.sqlite3",
        "SELECT code FROM initialization_failures",
    ) == [("assessment_source_invalid",)]


@pytest.mark.parametrize("existing", ["empty", "journal", "symlink"])
def test_existing_unowned_paths_are_never_adopted(fixture, existing):
    private, path, request, _, _ = fixture
    if existing == "empty":
        path.touch()
    elif existing == "journal":
        path.with_suffix(".sqlite3-journal").write_bytes(b"unrelated bytes")
    else:
        path.symlink_to(path.with_name("absent"))
    before = [
        (p.name, p.lstat().st_ino, p.read_bytes() if p.is_file() else None)
        for p in path.parent.iterdir()
    ]
    with pytest.raises(IntegrityError, match="^publication_conflict$"):
        _initialize(private, path, request)
    assert [
        (p.name, p.lstat().st_ino, p.read_bytes() if p.is_file() else None)
        for p in path.parent.iterdir()
    ] == before
    failures = _rows(
        private / "assessment-input-audit" / "audit.sqlite3",
        "SELECT input_key,operation_key,code FROM initialization_failures",
    )
    assert failures == [(request.binding.key, request.operation_key, "publication_conflict")]


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE runs SET source_terminal_facts='{}'",
        "UPDATE runs SET evaluation_phases='{}'",
        "UPDATE traffic_entries SET seq=42",
        "UPDATE receipts SET claimed=printf('%064d',0)",
        "UPDATE reviewed_evidence_copies SET data=X'7B7D' WHERE kind='snapshot'",
        "UPDATE traffic_entries SET method='POST'",
        "UPDATE traffic_entries SET record_json=json_set(record_json,'$.run_id','other')",
        "DELETE FROM traffic_meta",
        "DROP INDEX reviewed_copy_worker",
        "ALTER TABLE runs ADD COLUMN not_approved TEXT",
        "CREATE TABLE private_notes(raw TEXT)",
    ],
)
def test_replay_rejects_damage_without_public_changes(fixture, sql):
    private, path, request, _, _ = fixture
    _initialize(private, path, request)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(sql)
    before = snapshot(path.parent)
    with pytest.raises(IntegrityError, match="^publication_projection_mismatch$"):
        _initialize(private, path, request)
    assert snapshot(path.parent) == before


def test_replay_rejects_swapped_traffic_positions_in_live_wal(fixture):
    private, path, request, _, _ = fixture
    request = _replan(
        replace(request, requested_scope=frozenset({_IN, _OUT})),
        allowed_paths=["/accepted", "/other"],
    )
    result = _initialize(private, path, request)
    assert _initialize(private, path, request) == result
    saved = _audit_rows(private)
    manifest = json.loads(_rows(path, "SELECT data FROM receipts WHERE seq=1")[0][0])
    assert [item["id"] for item in manifest["payload"]["items"] if item["kind"] == "traffic"] == [
        "outside", "public-tx",
    ]
    assert any(item["kind"] == "snapshot" for item in manifest["payload"]["items"])
    with closing(sqlite3.connect(path)) as writer:
        assert writer.execute(
            "SELECT seq,transaction_id FROM traffic_entries ORDER BY seq",
        ).fetchall() == [(1, "outside"), (2, "public-tx")]
        with writer:
            writer.execute("UPDATE traffic_entries SET seq=seq+10")
            writer.execute("UPDATE traffic_entries SET seq=13-seq")
        before = snapshot(path.parent)
        assert before[path.name + "-wal"][0]
        with pytest.raises(IntegrityError, match="^publication_projection_mismatch$"):
            _initialize(private, path, request)
        assert snapshot(path.parent) == before
        assert writer.execute(
            "SELECT seq,transaction_id FROM traffic_entries ORDER BY seq",
        ).fetchall() == [(1, "public-tx"), (2, "outside")]
    assert _audit_rows(private) == saved
    assert _rows(
        private / "assessment-input-audit" / "audit.sqlite3",
        "SELECT code FROM initialization_failures",
    ) == [("publication_projection_mismatch",)]


def test_missing_input_observation_and_denied_authority_create_no_evaluation(fixture, tmp_path):
    private, path, complete, producer, _ = fixture
    origin = producer / "original.sqlite3"
    incomplete = tmp_path / "incomplete"
    request = _approved_input(origin, incomplete, _read(origin, RUN, 0), before_envelope=False)
    with pytest.raises(AssessmentSourceError):
        _initialize(incomplete, path, request)
    with pytest.raises(AssessmentSourceError):
        init.initialize_assessment(
            private, path, complete, verify_initialization_authority=lambda _: False
        )
    assert not list(path.parent.iterdir())
    assert (
        _rows(
            incomplete / "assessment-input-audit" / "audit.sqlite3",
            "SELECT name FROM sqlite_schema WHERE name='initialization_audit'",
        )
        == []
    )


@pytest.mark.parametrize("bad", ["unreadable_registry", "public_token", "manifest_metadata"])
def test_public_registry_failure_leaves_only_private_terminal_audit(fixture, monkeypatch, bad):
    private, path, request, _, _ = fixture
    if bad == "unreadable_registry":
        from base_harness.report import assessment_projection

        def fail(*args):
            raise ValueError

        monkeypatch.setattr(assessment_projection, "_secrets", fail)
    elif bad == "public_token":
        request = _replan(
            replace(request, declared_secrets=("privateMarker_004",)),
            allowed_paths=["/privateMarker_004"],
        )
    else:
        public_check = init._public_check

        def inject_after_reservation_write(value, encoded, variants, *, replay):
            if isinstance(value, list):
                value = [*value, _DECLARED]
                encoded = _canonical(value)
            return public_check(value, encoded, variants, replay=replay)

        monkeypatch.setattr(init, "_public_check", inject_after_reservation_write)
    first_audit = None
    for _ in range(2):
        with pytest.raises(
            AssessmentSecretRegistryError, match="^assessment_secret_registry_invalid$",
        ):
            _initialize(private, path, request)
        saved = audit._read_assessment_setup_audit(private, event_id=request.setup_event_id)
        if first_audit is None:
            first_audit = saved
        else:
            assert saved == first_audit
    assert list(path.parent.iterdir()) == []
    event = audit._read_assessment_setup_audit(private, event_id=request.setup_event_id).event
    assert (event.outcome, event.reason) == (
        "assessment_setup_failed",
        "assessment_secret_registry_invalid",
    )
    audit_db = private / "assessment-input-audit" / "audit.sqlite3"
    assert _rows(audit_db, "SELECT count(*) FROM setup_audit") == [(1,)]
    assert _rows(audit_db, "SELECT phase FROM input_audit ORDER BY recorded_at") == [
        ("source_fixed",), ("before_envelope",),
    ]
    assert (
        _rows(
            private / "assessment-input-audit" / "audit.sqlite3",
            "SELECT name FROM sqlite_schema WHERE name='initialization_audit'",
        )
        == []
    )


def _c1_request(request):
    return _replan(
        replace(request, declared_secrets=("privateMarker_004",)),
        allowed_paths=["/privateMarker_004"],
    )


def test_c1_does_not_infer_setup_audit_authority(fixture):
    private, path, request, _, _ = fixture
    request = _c1_request(request)
    with pytest.raises(AssessmentSourceError, match="^assessment_source_invalid$"):
        init.initialize_assessment(
            private, path, request, verify_initialization_authority=lambda _: True,
        )
    assert audit._read_assessment_setup_audit(private, event_id=request.setup_event_id) is None
    assert not path.exists()


@pytest.mark.parametrize("fault", ["subject", "request", "outcome", "reason", "revoked", "offline"])
def test_c1_rechecks_exact_event_authority_under_private_lock(fixture, fault):
    private, path, request, _, _ = fixture
    request = _c1_request(request)
    authorized = request
    expected = _c1_event(request)
    if fault == "subject":
        binding = replace(request.binding, operator_subject="different")
        authorized = replace(request, binding=binding)
    elif fault == "request":
        authorized = replace(request, operation_key="different")
    elif fault == "outcome":
        expected = replace(expected, outcome="cancelled")
    elif fault == "reason":
        expected = replace(expected, reason="assessment_source_invalid")

    audited = []
    revoked = False
    audit_db = private / "assessment-input-audit" / "audit.sqlite3"
    before = _rows(audit_db, "SELECT * FROM input_audit")

    def verify_initialization(observed):
        nonlocal revoked
        revoked = fault == "revoked"
        return observed == request

    def verify_event(observed, event):
        fd = os.open(private, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with pytest.raises(BlockingIOError):
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(fd)
        audited.append((observed, event))
        if fault == "offline":
            raise OSError("synthetic unavailable authorization")
        return not revoked and observed == authorized and event == expected

    error = audit.AssessmentInputAuditUnavailable if fault == "offline" else AssessmentSourceError
    with pytest.raises(error, match=f"^{error.code}$"):
        init.initialize_assessment(
            private, path, request,
            verify_initialization_authority=verify_initialization,
            verify_setup_event_authority=verify_event,
        )
    assert audited == [(request, _c1_event(request))]
    assert not list(path.parent.iterdir())
    assert audit._read_assessment_setup_audit(private, event_id=request.setup_event_id) is None
    assert _rows(audit_db, "SELECT * FROM input_audit") == before


def test_c1_rechecks_authority_before_returning_existing_event(fixture):
    private, path, request, _, _ = fixture
    request = _c1_request(request)
    with pytest.raises(AssessmentSecretRegistryError):
        _initialize(private, path, request)
    saved = audit._read_assessment_setup_audit(private, event_id=request.setup_event_id)
    assert saved.event == _c1_event(request)
    with pytest.raises(AssessmentSourceError):
        init.initialize_assessment(
            private, path, request,
            verify_initialization_authority=lambda _: True,
            verify_setup_event_authority=lambda *_: False,
        )
    assert audit._read_assessment_setup_audit(private, event_id=request.setup_event_id) == saved
    assert not list(path.parent.iterdir())


def test_fixed_reservation_projection_failure_is_not_a_setup_event(fixture, monkeypatch):
    private, path, request, _, _ = fixture
    _initialize(private, path, request)
    before = snapshot(path.parent)
    reserved = _audit_rows(private)
    public_check = init._public_check

    def inject(value, encoded, variants, *, replay):
        assert replay
        return public_check([value, _DECLARED], encoded, variants, replay=replay)

    monkeypatch.setattr(init, "_public_check", inject)
    with pytest.raises(IntegrityError, match="^publication_projection_mismatch$"):
        _initialize(private, path, request)
    assert snapshot(path.parent) == before and _audit_rows(private) == reserved
    assert audit._read_assessment_setup_audit(private, event_id=request.setup_event_id) is None
    assert _rows(
        private / "assessment-input-audit" / "audit.sqlite3",
        "SELECT code FROM initialization_failures",
    ) == [("publication_projection_mismatch",)]


def test_backup_rejects_broken_assessment_traffic_metadata(fixture, tmp_path):
    private, path, request, _, _ = fixture
    _initialize(private, path, request)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("DELETE FROM traffic_meta")
    backup = tmp_path / "result.db"
    with pytest.raises(TrafficSchemaError):
        RunDB(path).backup(backup)
    assert not backup.exists()


def test_initialized_evaluation_has_no_public_decision(fixture, tmp_path):
    from test_run_db_cli import cli

    private, path, request, _, _ = fixture
    result = _initialize(private, path, request)
    detached = tmp_path / "detached-summary" / "run.sqlite3"
    detached.parent.mkdir()
    RunDB(path).backup(detached)
    before = detached.read_bytes()
    archive = RunDB(detached)
    for read in (archive.summary, archive.outcome):
        with pytest.raises(ValueError, match="published decision missing"):
            read(result.run_id)
    proc = cli("summary", detached)
    assert proc.returncode == 1 and not proc.stdout
    assert detached.read_bytes() == before
