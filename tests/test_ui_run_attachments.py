"""Local HTTP and SQLite acceptance for private UI run attachments."""

import json
import multiprocessing
import shutil
import sqlite3
import stat
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from hashlib import sha256
from types import SimpleNamespace

import httpx
import pytest
from test_ui_existing_jobs import _publish_v2_revision, _write_cli_job

from base_harness import ui_attachments, ui_jobs, ui_start_store
from base_harness.run_db import NAME, RunDB
from base_harness.run_plan import EFFECTIVE_CONFIG_NAME
from base_harness.settlement import Criteria, SettlementStore
from base_harness.types import RunLifecycleStatus, RunSnapshot
from base_harness.ui_attachments import AttachmentReservation, Attachments
from base_harness.ui_jobs import UiJobServer, UiJobService

OWNER_A = {"Authorization": "Bearer fixture-a"}
OWNER_B = {"Authorization": "Bearer fixture-b"}
REQ = "req-attachment-01"
ATTACHMENTS = [
    {"name": "<file-marker-한글😀>.txt", "text": '\ufeffprivate-text-marker\r\n한글😀\\"'},
    {"name": "empty.txt", "text": ""},
    {"name": "<file-marker-한글😀>.txt", "text": "another"},
]


def compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def start(client, attachments=ATTACHMENTS, req=REQ, headers=OWNER_A, job="fixture"):
    payload = {"start_request_id": req}
    if attachments is not None:
        payload["attachments"] = attachments
    return client.post(f"/jobs/{job}/start", json=payload, headers=headers)


def fields(attachments=ATTACHMENTS):
    return [
        {"name": item["name"], "size_bytes": len(item["text"].encode())} for item in attachments
    ]


@pytest.fixture
def local(tmp_path, monkeypatch):
    experiments = tmp_path / "jobs"
    out = tmp_path / "runs"
    state = tmp_path / "state"
    for name in ("fixture", "other"):
        _write_cli_job(experiments, name=name, objective="Synthetic archive fixture")

    class FakeHarness:
        calls = []
        cancellations = []
        closed = []

        def close(self):
            self.closed.append("harness")

        on_start = staticmethod(lambda *_: None)

        def __init__(self, config, **kwargs):
            self.config = config

        def create_manager(self, *, out_dir, **kwargs):
            class FakeManager:
                def start_run(self, spec, *, run_id, background):
                    assert background is True
                    FakeHarness.calls.append((run_id, spec))
                    db = out_dir / run_id / NAME
                    if not FakeHarness.on_start("before", db, run_id):
                        RunDB(db).initialize(run_id)
                    FakeHarness.on_start("initialized", db, run_id)
                    snap = RunSnapshot(run_id, spec, RunLifecycleStatus.RUNNING)
                    self.snap = snap
                    return snap

                def get_snapshot(self, run_id):
                    assert self.snap.run_id == run_id
                    return self.snap

                def cancel_run(self, run_id, *, reason):
                    FakeHarness.cancellations.append((run_id, reason))

                def shutdown(self, *, wait=False):
                    FakeHarness.closed.append(("manager", wait))

            return FakeManager()

    monkeypatch.setattr(ui_jobs, "Harness", FakeHarness)

    @contextmanager
    def service(**options):
        svc = UiJobService(
            experiments_dir=experiments,
            out_dir=out,
            state_dir=state,
            model_factory=lambda _: object(),
            **options,
        )
        try:
            with (
                UiJobServer(
                    svc, port=0, token_principals={"fixture-a": "alice", "fixture-b": "bob"}
                ) as server,
                httpx.Client(base_url=server.url, trust_env=False, timeout=8) as client,
            ):
                yield svc, client
        finally:
            svc.close()

    return out, state, FakeHarness, service


def test_owner_detail_private_pin_and_closed_archive_restore(local, tmp_path):
    out, state, fake, service = local
    with service() as (svc, client):
        first = start(client)
        assert first.status_code == 201, first.text
        run = first.json()["run_id"]
        path = f"/runs/{run}"
        run_dir = out / run
        bob = start(client, headers=OWNER_B)
        assert bob.status_code == 201 and bob.json()["run_id"] != run
        detail = client.get(path, headers=OWNER_A)
        assert detail.status_code == 200
        assert detail.json()["attachments"] == fields()
        assert "private-text-marker" not in detail.text
        assert client.get(path, headers=OWNER_B).status_code == 403
        assert client.get(path, headers={"Authorization": "Bearer invalid"}).status_code == 401
        assert client.get("/runs/not-present", headers=OWNER_A).status_code == 404
        assert [row["run_id"] for row in client.get("/runs", headers=OWNER_B).json()["runs"]] == [
            bob.json()["run_id"]
        ]

        row = svc._store.get_start("alice", REQ)
        other_row = svc._store.get_start("bob", REQ)
        assert row["attachment_nonce"] != other_row["attachment_nonce"]
        assert row["attachment_fingerprint"] != other_row["attachment_fingerprint"]
        (private,) = run_dir.glob(".ui-attachments-*")
        assert private.name == ".ui-attachments-" + row["attachment_nonce"]
        manifest = json.loads((private / "manifest.json").read_bytes())
        assert manifest["version"] == 1 and manifest["nonce"] == row["attachment_nonce"]
        assert stat.S_IMODE(private.stat().st_mode) == 0o700
        assert stat.S_IMODE((private / ".documents").stat().st_mode) == 0o700
        assert stat.S_IMODE((private / "manifest.json").stat().st_mode) == 0o600
        for index, item in enumerate(ATTACHMENTS, 1):
            document_id = f"d{index:02d}"
            pin = private / ".documents" / document_id
            expected = item["text"].encode()
            assert pin.read_bytes() == expected
            assert stat.S_IMODE(pin.stat().st_mode) == 0o600
            assert manifest["items"][index - 1] == {
                **fields()[index - 1],
                "id": document_id,
                "sha256": sha256(expected).hexdigest(),
            }
        spec = fake.calls[0][1]
        assert not spec.document_hashes and set(spec.metadata) <= {"experiment", "ui_job_id"}
        assert not (run_dir / ".documents").exists()

        replay = start(client)
        lookup = client.get(f"/starts/{REQ}", headers=OWNER_A)
        assert replay.status_code == 200 and replay.json()["run_id"] == run
        assert lookup.json()["status"] == "created" and lookup.json()["run_id"] == run
        assert len(fake.calls) == 2
        assert "attachments" not in first.json()["run"]
        assert "attachments" not in replay.json()["run"]
        assert "attachments" not in lookup.json()["run"]
        assert "attachments" not in client.get("/runs", headers=OWNER_A).json()["runs"][0]

        db = run_dir / NAME
        SettlementStore(db).start(run, Criteria())
        expected = _publish_v2_revision(db, run_id=run, revision=0)
        reports = f"{path}/report/revisions/0/published"
        assert client.get(f"{reports}/json", headers=OWNER_A).content == expected[0]
        assert client.get(f"{reports}/markdown", headers=OWNER_A).content == expected[1]
        public = [
            first.content,
            bob.content,
            replay.content,
            lookup.content,
            (run_dir / EFFECTIVE_CONFIG_NAME).read_bytes(),
            compact(svc.audit_rows()),
            db.read_bytes(),
            (state / "ui_job_starts.sqlite3").read_bytes(),
            *expected,
        ]
        for suffix in ("state", "events", "permissions", "report/revisions"):
            response = client.get(f"{path}/{suffix}", headers=OWNER_A)
            public.append(response.content)
        for content in public:
            for marker in (b"file-marker-", b"private-text-marker", private.name.encode()):
                assert marker not in content

        restore = tmp_path / "portable"
        restore.mkdir()
        RunDB(db).backup(restore / NAME)
        assert list(restore.iterdir()) == [restore / NAME]

    with service() as (_, client):
        assert client.get(path, headers=OWNER_A).json()["attachments"] == fields()
        assert client.get(f"{reports}/json", headers=OWNER_A).content == expected[0]
        assert client.get(f"{reports}/markdown", headers=OWNER_A).content == expected[1]
        clean = start(client, attachments=[], req="req-attachment-02")
        assert clean.status_code == 201 and clean.json()["run_id"] != run
        assert (
            client.get("/runs/" + clean.json()["run_id"], headers=OWNER_A).json()["attachments"]
            == []
        )

    with RunDB(restore / NAME).connect() as db:
        restored = db.execute(
            "SELECT json, markdown FROM public_reports WHERE revision=0"
        ).fetchone()
    assert restored == expected
    assert json.loads(restored[0])["evidence_snapshots"] == []


def test_wire_validation_before_reservation(local):
    out, _, fake, service = local
    body_prefix = b'{"start_request_id":"req-attachment-01","attachments":'
    malformed = [
        (
            b'{"start_request_id":"req-attachment-01","start_request_id":"req-attachment-02"}',
            "invalid_json",
        ),
        (body_prefix + b'[{"name":"a","name":"b","text":""}]}', "invalid_json"),
        (body_prefix + b'[{"name":"a","text":"\xff"}]}', "invalid_json"),
        (body_prefix + rb'[{"name":"a","text":"\ud800"}]}', "invalid_attachments"),
        (body_prefix + rb'[{"name":"\ud800","text":""}]}', "invalid_attachments"),
        (b'{"start_request_id":"req-attachment-01","owner":"alice"}', "invalid_request"),
    ]
    invalid_attachments = [
        None,
        {},
        "text",
        [None],
        [1],
        [[]],
        [{}],
        [{"name": "a", "text": 1}],
        [{"name": "a", "text": "a", "size_bytes": 1}],
        [{"name": "a", "text": "\0"}],
        [{"name": "a", "text": ""}] * 21,
        *(
            [{"name": name, "text": ""}]
            for name in (
                "",
                " ",
                ".",
                "..",
                "../secret-marker",
                "/secret-marker",
                "C:secret-marker",
                "C:\\secret-marker",
                "a\\b",
                "a\n",
                "a\u202e",
                "한" * 85 + "X",
            )
        ),
    ]
    malformed.extend(
        (body_prefix + compact(value) + b"}", "invalid_attachments")
        for value in invalid_attachments
    )

    with service() as (svc, client):

        def post(raw, content_type="application/json"):
            return client.post(
                "/jobs/fixture/start",
                content=raw,
                headers={**OWNER_A, "Content-Type": content_type},
            )

        for raw, code in malformed:
            response = post(raw)
            assert response.status_code == 400, response.text
            assert response.json()["error"]["code"] == code and "secret-marker" not in response.text

        file_limit = 1024 * 1024
        request_limit = 2 * 1024 * 1024
        text = '\ufeff\r\n한😀\\"'
        text += "x" * (file_limit - len(text.encode()))
        attachments = [{"name": "한" * 85, "text": text}, {"name": "second.txt", "text": ""}]
        raw = body_prefix + compact(attachments) + b"}"
        attachments[1]["text"] = "x" * (request_limit - len(raw))
        raw = body_prefix + compact(attachments) + b"}"
        assert len(raw) == request_limit
        assert post(raw + b" ").status_code == 413
        assert post(raw, "text/plain").status_code == 415
        oversized_file = [{"name": "oversized.txt", "text": "x" * (file_limit + 1)}]
        response = post(body_prefix + compact(oversized_file) + b"}")
        assert response.status_code == 400
        assert response.json()["error"]["code"] == "invalid_attachments"
        response = client.post(
            "/jobs", content=b" " * 65_537, headers={**OWNER_A, "Content-Type": "application/json"}
        )
        assert response.status_code == 413
        assert not list(out.iterdir()) and not svc.audit_rows() and not fake.calls
        assert svc._store.get_start("alice", REQ) is None

        accepted = post(raw)
        assert accepted.status_code == 201, accepted.text
        (private,) = (out / accepted.json()["run_id"]).glob(".ui-attachments-*")
        assert (private / ".documents" / "d01").read_bytes() == attachments[0]["text"].encode()
        detail = client.get("/runs/" + accepted.json()["run_id"], headers=OWNER_A)
        assert detail.json()["attachments"] == fields(attachments)
        twenty = [{"name": "same", "text": str(i)} for i in range(20)]
        response = start(client, twenty, req="req-attachment-20")
        assert response.status_code == 201
        detail = client.get("/runs/" + response.json()["run_id"], headers=OWNER_A)
        assert detail.json()["attachments"] == fields(twenty)


@pytest.mark.parametrize("recover", [False, True])
def test_close_drains_start_and_recovery(local, monkeypatch, recover):
    out, _, fake, service = local
    entered, release = threading.Event(), threading.Event()

    def pause(*_args, **_kwargs):
        entered.set()
        assert release.wait(5)

    with service() as (svc, client), ThreadPoolExecutor() as pool:
        if recover:
            run = "fixture-recover"
            svc._store.reserve_start("alice", REQ, "fixture", run)
            svc._store.mark_started("alice", REQ, "fixture", run, out / run, "fixture")
            harness = fake(None)
            manager = harness.create_manager(out_dir=out)
            manager.recover_run = pause
            prepared = SimpleNamespace(
                harness=harness, model=None, spec=None, effective_sha256="", judge_model=None
            )
            monkeypatch.setattr(svc, "_rebuild_for_recovery", lambda *a, **kw: (prepared, None))
            monkeypatch.setattr(svc, "_create_run_manager", lambda *_: manager)
            monkeypatch.setattr(svc, "_get_run_snapshot", lambda _: {"run_id": run})
            future = pool.submit(svc.recover_run, "alice", run)
        else:
            monkeypatch.setattr(fake, "on_start", staticmethod(pause))
            future = pool.submit(start, client, None)
        try:
            assert entered.wait(4)
            closing_future = pool.submit(svc.close)
            deadline = time.monotonic() + 2
            while not svc._closed and time.monotonic() < deadline:
                time.sleep(0.005)
            assert svc._closed and not closing_future.done()
            assert start(client, None, req="req-during-close").status_code == 503
            assert not svc._store.get_start("alice", "req-during-close")
        finally:
            release.set()
        if recover:
            assert future.result(5)["run_id"] == run
        else:
            assert future.result(5).status_code == 201 and len(fake.calls) == 1
        closing_future.result(5)
        assert not svc._managers and not svc._harnesses
        assert fake.closed == [("manager", True), "harness"]
        assert start(client, None, req="req-after-close").status_code == 503
        with pytest.raises(ui_jobs.UiJobApiError) as closed:
            svc.recover_run("alice", "fixture-recover")
        assert closed.value.status == 503


@pytest.mark.parametrize("fault", ["audit", "owner", "after_commit"])
def test_registration_rollback_retries_once_and_replays(local, monkeypatch, fault):
    _, _, fake, service = local
    audit = ui_start_store._insert_audit
    failed = False

    def fail_once(conn, row):
        nonlocal failed
        if fault == "audit" and row[4] == "started" and not failed:
            failed = True
            raise sqlite3.OperationalError("audit unavailable")
        audit(conn, row)

    monkeypatch.setattr(ui_start_store, "_insert_audit", fail_once)
    with service() as (svc, client):
        connect = svc._store._connect

        def owner_insert():
            nonlocal failed
            if not failed:
                failed = True
                raise sqlite3.OperationalError("owner unavailable")
            return 1

        @contextmanager
        def inject(*, write=False):
            nonlocal failed
            with connect(write=write) as conn:
                if write and fault == "owner":
                    conn.create_function("check_insert", 0, owner_insert)
                    conn.execute(
                        "CREATE TEMP TRIGGER fail_owner BEFORE INSERT ON run_owners "
                        "BEGIN SELECT check_insert(); END"
                    )
                yield conn
                committed = write and conn.execute("SELECT 1 FROM run_owners").fetchone()
            if committed and fault == "after_commit" and not failed:
                failed = True
                raise sqlite3.OperationalError("ambiguous commit")

        monkeypatch.setattr(svc._store, "_connect", inject)
        first = start(client, None)
        assert failed and first.status_code == 201
        run = first.json()["run_id"]
        assert svc._store.get_run_owner(run)["start_request_id"] == REQ
        assert [(a["outcome"], a["run_id"]) for a in svc.audit_rows()] == [("started", run)]
        assert client.get(f"/starts/{REQ}", headers=OWNER_A).json()["run_id"] == run
        assert start(client, None).status_code == 200
        assert len(fake.calls) == 1 and not fake.cancellations
    assert not svc._managers and not svc._harnesses


def test_failed_cancellation_still_joins_and_retries_on_lookup(local, monkeypatch):
    _, _, fake, service = local
    with service() as (svc, client):
        create = svc._create_run_manager

        def fail(*a, **kw):
            raise sqlite3.OperationalError("temporary")

        def manager(*args):
            result = create(*args)
            result.cancel_run = fail
            return result

        with monkeypatch.context() as patch:
            patch.setattr(svc, "_create_run_manager", manager)
            patch.setattr(svc._store, "mark_started", fail)
            assert start(client).json()["error"]["code"] == "start_record_failed"
        assert fake.closed == [("manager", True), "harness"]
        assert not svc._managers and not svc._harnesses
        run, _ = fake.calls[0]
        assert client.get(f"/starts/{REQ}", headers=OWNER_A).json()["run_id"] == run
        assert start(client).status_code == 200 and len(fake.calls) == 1
        assert svc._store.get_run_owner(run)["start_request_id"] == REQ


def _writer_process(root, role, pipe):
    service = UiJobService(experiments_dir=root / "jobs", out_dir=root / "out")
    try:
        if role == "writer":
            service._store.reserve_start("alice", REQ, "fixture", "fixture-live")
            pipe.send("reserved")
            pipe.recv()
        elif role == "reader":
            try:
                service.start_job("alice", "fixture", "req-nonwriter")
            except ui_jobs.UiJobApiError as exc:
                pipe.send((
                    exc.status, service._store.get_start("alice", "req-nonwriter"),
                    service.lookup_start("alice", REQ)[1]["status"],
                ))
            pipe.recv()
            pipe.send(service._store.get_start("alice", REQ)["status"])
        else:
            pipe.send([a["outcome"] for a in service.audit_rows()])
    finally:
        service.close()


def test_only_lock_owner_reserves_or_reconciles(tmp_path):
    ctx = multiprocessing.get_context("spawn")
    children = []

    def launch(role):
        parent, child = ctx.Pipe()
        process = ctx.Process(target=_writer_process, args=(tmp_path, role, child))
        process.start()
        children.append(process)
        assert parent.poll(15)
        return parent, process

    try:
        writer, first = launch("writer")
        assert writer.recv() == "reserved"
        reader, second = launch("reader")
        assert reader.recv() == (503, None, "pending")
        writer.send("stop")
        first.join(5)
        assert first.exitcode == 0
        recovery, third = launch("recovery")
        assert recovery.recv() == ["reconciled_failed"]
        reader.send("check")
        assert reader.poll(5) and reader.recv() == "failed_before_start"
        for child in (second, third):
            child.join(5)
            assert child.exitcode == 0
    finally:
        for child in children:
            if child.is_alive():
                child.terminate()
            child.join(5)


def test_plain_reconciliation_checks_archive_and_owner_before_audit(local, tmp_path):
    out, _, _, service = local
    with service() as (svc, _):
        for name in ("valid", "empty", "wrong", "busy", "conflict", "absent"):
            svc._store.reserve_start("alice", "request-" + name, "fixture", name)
            run_dir = out / name
            run_dir.mkdir()
            if name == "absent":
                continue
            source = tmp_path / ("original-" + name)
            source.mkdir()
            db = source / NAME
            if name == "empty":
                db.touch()
            else:
                RunDB(db).initialize("other" if name == "wrong" else name)
            if name == "valid":
                SettlementStore(db).start(name, Criteria())
                reference = {
                    "run_id": "valid", "snapshot_id": "snap-001", "transaction_id": "tx-009",
                    "worker_run_id": "worker-7", "intent_id": "intent-table",
                }
                expected = _publish_v2_revision(
                    db, run_id=name, revision=0, evidence=(reference,),
                )
            shutil.copyfile(db, run_dir / NAME)
        svc._store.reserve_start(
            "alice", "request-wrong-dir", "fixture", "moved", run_dir=tmp_path / "other" / "moved"
        )
        (out / "moved").mkdir()
        RunDB(out / "moved" / NAME).initialize("moved")
        svc._store.reserve_start("bob", "request-other", "other", "conflict")
        svc._store.mark_started("bob", "request-other", "other", "conflict", out / "conflict", "")
    with closing(sqlite3.connect(out / "busy" / NAME)) as lock:
        lock.execute("PRAGMA journal_mode=DELETE")
        lock.execute("BEGIN EXCLUSIVE")
        with service() as (svc, _):
            store = svc._store
            assert [
                a["run_id"] for a in svc.audit_rows() if a["outcome"] == "reconciled_started"
            ] == ["valid"]
            for name in ("wrong", "busy", "conflict"):
                assert store.get_start("alice", "request-" + name)["status"] == "pending"
            assert store.get_start("alice", "request-absent")["status"] == "failed_before_start"
            assert not store.get_run_owner("empty")
            for name, reason in (
                ("wrong", "archive_unverified"), ("busy", "archive_busy"),
                ("wrong-dir", "archive_unverified"),
                ("conflict", "start_state_changed"), ("empty", "archive_unverified"),
            ):
                lookup = svc.lookup_start("alice", "request-" + name)[1]
                assert lookup["status"] == "pending" and lookup["reason_code"] == reason
            assert store.get_run_owner("conflict")["owner"] == "bob"
            for fmt, data in zip(("json", "markdown"), expected, strict=True):
                assert svc.get_published_report("alice", "valid", 0, fmt)[0] == data
            restored = json.loads(svc.get_published_report("alice", "valid", 0, "json")[0])
            assert restored["evidence_snapshots"] == [reference]
            before = svc.audit_rows()
            store.mark_denied("alice", "request-valid", "fixture", "late", "valid")
            store.mark_failed_before_start("alice", "request-valid", "fixture", "late", "valid")
            store.mark_denied("alice", "request-wrong", "fixture", "late", "other")
            assert svc.audit_rows() == before
            assert store.get_start("alice", "request-valid")["status"] == "started"
            lock.rollback()
            assert svc.lookup_start("alice", "request-busy")[1]["run_id"] == "busy"
            assert svc.lookup_start("alice", "request-busy")[1]["run_id"] == "busy"
            assert sum(a["run_id"] == "busy" for a in svc.audit_rows()) == 1


def test_flock_lifetime_duplicate_and_shutdown_admission(local, monkeypatch):
    out, _, fake, service = local
    started, release = threading.Event(), threading.Event()

    def pause(stage, *_):
        if stage == "before":
            started.set()
            assert release.wait(5)

    monkeypatch.setattr(fake, "on_start", staticmethod(pause))
    with service() as (p1, client), service() as (p2, other), ThreadPoolExecutor() as pool:
        future = pool.submit(start, client)
        try:
            assert started.wait(4)
            row = p1._store.get_start("alice", REQ)
            (p1_pin,) = (out / row["run_id"]).glob(".ui-attachments-*")
            original = (p1_pin / "manifest.json").read_bytes()
            assert start(client).json()["error"]["code"] == "start_in_progress"
            assert (
                start(client, list(reversed(ATTACHMENTS))).json()["error"]["code"]
                == "start_request_conflict"
            )
            assert start(other).json()["error"]["code"] == "attachment_writer_unavailable"
            rejected = start(other, req="req-non-writer")
            assert rejected.status_code == 503
            assert p2._store.get_start("alice", "req-non-writer") is None
            assert list(out.iterdir()) == [out / row["run_id"]]

            closing_future = pool.submit(p1.close)
            deadline = time.monotonic() + 3
            while not p1._closed and time.monotonic() < deadline:
                threading.Event().wait(0.005)
            assert p1._closed and not closing_future.done()
            assert start(client, req="req-during-close").status_code == 503
            assert p1._store.get_start("alice", "req-during-close") is None
            with service() as (p3, third):
                assert start(third, req="req-third-writer").status_code == 503
                assert p3._store.get_start("alice", REQ)["status"] == "pending"
                assert (p1_pin / "manifest.json").read_bytes() == original
        finally:
            release.set()
        accepted = future.result(5)
        assert accepted.status_code == 201, accepted.text
        closing_future.result(5)
        detail = other.get("/runs/" + accepted.json()["run_id"], headers=OWNER_A)
        assert detail.status_code == 200 and detail.json()["attachments"] == fields()
        assert start(other).status_code == 503
        assert start(other, req="req-other-after").status_code == 503
        with service() as (_, new_writer):
            assert start(new_writer).status_code == 200
            assert start(new_writer, req="req-after-close").status_code == 201
        assert len(fake.calls) == 2


@pytest.mark.parametrize(
    "damage", ["manifest", "missing", "pin", "pin-symlink", "manifest-symlink"]
)
def test_detail_damaged_attachments_stays_an_existing_run(local, damage):
    out, _, fake, service = local
    with service() as (svc, client):
        response = start(client)
        assert response.status_code == 201
        run_id = response.json()["run_id"]
        path = "/runs/" + run_id
        assert client.get(path, headers=OWNER_A).json()["attachments"] == fields()
        (private,) = (out / run_id).glob(".ui-attachments-*")
        manifest = private / "manifest.json"
        pin = private / ".documents" / "d01"
        sentinel = out / "unrelated"
        sentinel.write_text("sentinel")
        if damage == "missing":
            manifest.unlink()
        elif damage == "manifest":
            manifest.write_text("{}")
        elif damage == "pin":
            pin.write_bytes(b"a" * pin.stat().st_size)
        else:
            target = pin if damage == "pin-symlink" else manifest
            target.unlink()
            target.symlink_to(sentinel)
        detail = client.get(path, headers=OWNER_A)
        assert detail.status_code == 200 and detail.json()["attachments"] is None
        assert "file-marker" not in detail.text and sentinel.read_text() == "sentinel"
        assert svc._store.get_start("alice", REQ)["status"] == "started"
        assert "attachments" not in start(client).json()["run"]
        assert "attachments" not in client.get(f"/starts/{REQ}", headers=OWNER_A).json()["run"]
        assert len(fake.calls) == 1


@pytest.mark.parametrize("mode", ["second-pin", "manifest", "before-db", "empty-db"])
def test_failed_start_removes_only_reserved_attachment_files(local, monkeypatch, mode):
    out, _, fake, service = local
    with service() as (svc, client):
        bob = start(client, headers=OWNER_B)
        assert bob.status_code == 201
        bob_dir = out / bob.json()["run_id"]
        bob_contents = {p: p.read_bytes() for p in bob_dir.rglob("*") if p.is_file()}
        if mode == "second-pin":
            original = ui_attachments.pin_document

            def pin(directory, identifier, data, **kwargs):
                if identifier == "d02":
                    raise OSError("injected second pin failure")
                return original(directory, identifier, data, **kwargs)

            monkeypatch.setattr(ui_attachments, "pin_document", pin)
        elif mode == "manifest":
            original_replace = ui_attachments.os.replace

            def replace(src, dst, **kwargs):
                if dst == "manifest.json":
                    raise OSError("injected manifest publish failure")
                return original_replace(src, dst, **kwargs)

            monkeypatch.setattr(ui_attachments.os, "replace", replace)
        else:

            def fail_before_db(stage, db, _):
                if stage == "before":
                    if mode == "empty-db":
                        db.touch()
                    raise RuntimeError("injected initializer failure")

            monkeypatch.setattr(fake, "on_start", staticmethod(fail_before_db))
        response = start(client)
        assert response.status_code == 500 and response.json()["error"]["code"] == "start_failed"
        row = svc._store.get_start("alice", REQ)
        assert row["status"] == "failed_before_start" and row["run_id"] is None
        assert row["attachment_cleanup"] is None
        run_dir = out / row["attachment_run_id"]
        assert list(run_dir.glob(".ui-attachments-*")) == []
        assert (run_dir / EFFECTIVE_CONFIG_NAME).is_file()
        assert (run_dir / NAME).exists() is (mode == "empty-db")
        assert len(fake.calls) == (1 if mode in {"second-pin", "manifest"} else 2)
        assert {p: p.read_bytes() for p in bob_contents} == bob_contents
        assert (
            client.get(f"/starts/{REQ}", headers=OWNER_A).json()["status"] == "failed_before_start"
        )
        assert start(client).json()["error"]["code"] == "start_failed"
        assert start(client, []).json()["error"]["code"] == "start_request_conflict"


@pytest.mark.parametrize("mode", ["initialized-error", "registration-error", "damaged-recovery"])
def test_pending_actual_run_is_recovered_without_restarting_it(local, monkeypatch, mode):
    out, _, fake, service = local
    with service() as (svc, client):
        if mode == "initialized-error":

            def fail_after_db(stage, *_):
                if stage == "initialized":
                    raise RuntimeError("injected submit failure")

            monkeypatch.setattr(fake, "on_start", staticmethod(fail_after_db))
        else:

            def fail_registration(*_, **kwargs):
                raise sqlite3.OperationalError("injected registration failure")

            monkeypatch.setattr(svc._store, "mark_started", fail_registration)
        response = start(client)
        assert response.status_code == 500
        assert response.json()["error"]["code"] == (
            "start_failed" if mode == "initialized-error" else "start_record_failed"
        )
        lookup = client.get(f"/starts/{REQ}", headers=OWNER_A).json()
        if mode == "initialized-error":
            assert lookup["status"] == "created"
            assert start(client).status_code == 200
        else:
            assert lookup["status"] == "pending"
            assert start(client).json()["error"]["code"] == "start_in_progress"
        row = svc._store.get_start("alice", REQ)
        run_id = row["run_id"]
        assert fake.cancellations == (
            [] if mode == "initialized-error" else [(run_id, "start registration failed")]
        )
        (private,) = (out / run_id).glob(".ui-attachments-*")
        pin = private / ".documents" / "d01"
        assert pin.read_bytes() == ATTACHMENTS[0]["text"].encode()
        if mode == "damaged-recovery":
            (private / "manifest.json").unlink()

    with service() as (svc, client):
        lookup = client.get(f"/starts/{REQ}", headers=OWNER_A)
        assert lookup.status_code == 200 and lookup.json()["status"] == "created", lookup.text
        assert lookup.json()["run_id"] == run_id and "attachments" not in lookup.json()["run"]
        assert start(client).status_code == 200 and len(fake.calls) == 1
        assert pin.read_bytes() == ATTACHMENTS[0]["text"].encode()
        detail = client.get("/runs/" + run_id, headers=OWNER_A)
        assert detail.json()["attachments"] == (None if mode == "damaged-recovery" else fields())


def interrupted(svc, out, run_id, request_id=REQ):
    items = Attachments.parse(ATTACHMENTS)
    _, row = svc._store.reserve_start("alice", request_id, "fixture", run_id, items)
    run_dir = out / run_id
    run_dir.mkdir()
    reservation = AttachmentReservation.from_row(out, row)
    reservation.write(items)
    (private,) = run_dir.glob(".ui-attachments-*")
    return run_dir, private


def test_cleanup_resumes_after_two_interruptions(local, monkeypatch):
    out, _, fake, service = local
    sentinel = b"unrelated duplicate-name data"
    with service() as (svc, client):
        other = start(client, headers=OWNER_B).json()["run_id"]
        (other_pin,) = (out / other).glob(".ui-attachments-*/.documents/d01")
        other_pin.write_bytes(sentinel)
        run_dir, private = interrupted(svc, out, "fixture-interrupted")
        ledger = run_dir / "unrelated-ledger"
        ledger.write_bytes(sentinel)
        assert not (run_dir / NAME).exists()

    def partially_clean(reservation):
        (private / ".documents" / "d01").unlink()
        raise OSError("injected cleanup interruption")

    with monkeypatch.context() as changes:
        changes.setattr(AttachmentReservation, "cleanup", partially_clean)
        with service() as (svc, _):
            row = svc._store.get_start("alice", REQ)
            assert row["status"] == "failed_before_start" and row["run_id"] is None
            assert row["attachment_cleanup"] == "pending"
            assert (private / ".documents" / "d02").exists()
            assert other_pin.read_bytes() == ledger.read_bytes() == sentinel
            assert not (run_dir / NAME).exists()

    def interrupt_clear(*_):
        raise OSError("injected interruption after file cleanup")

    with monkeypatch.context() as changes:
        changes.setattr(ui_jobs._StartStore, "clear_attachment_cleanup", interrupt_clear)
        with service() as (svc, _):
            assert not private.exists()
            assert svc._store.get_start("alice", REQ)["attachment_cleanup"] == "pending"

    with service() as (svc, client):
        assert svc._store.get_start("alice", REQ)["attachment_cleanup"] is None
        assert (
            client.get(f"/starts/{REQ}", headers=OWNER_A).json()["status"] == "failed_before_start"
        )
        assert not private.exists() and not (run_dir / NAME).exists()
        assert other_pin.read_bytes() == ledger.read_bytes() == sentinel
        assert len(fake.calls) == 1


def test_recovery_defers_busy_wrong_identity_and_wrong_marker(local):
    out, _, fake, service = local
    with service() as (svc, _):
        busy, busy_private = interrupted(svc, out, "fixture-busy", "req-busy-archive")
        wrong, wrong_private = interrupted(svc, out, "fixture-wrong", "req-wrong-archive")
        marker, marker_private = interrupted(svc, out, "fixture-marker", "req-wrong-marker")
        RunDB(wrong / NAME).initialize("other-identity")
        RunDB(marker / NAME).initialize("fixture-marker")
        marker_private = marker_private.rename(marker / (".ui-attachments-" + "0" * 32))
        wal, _ = interrupted(svc, out, "fixture-wal", "req-wal-archive")

    with (
        closing(sqlite3.connect(busy / NAME)) as lock,
        closing(sqlite3.connect(wal / NAME)) as reader,
    ):
        lock.execute("BEGIN EXCLUSIVE")
        reader.execute("PRAGMA journal_mode=WAL")
        reader.execute("BEGIN")
        reader.execute("SELECT count(*) FROM sqlite_schema").fetchone()
        RunDB(wal / NAME).initialize("fixture-wal")
        with closing(sqlite3.connect((wal / NAME).as_uri() + "?immutable=1", uri=True)) as ignored:
            assert not ignored.execute(
                "SELECT 1 FROM sqlite_schema WHERE name='archive'"
            ).fetchone()
        with service() as (svc, client):
            for req, private in (
                ("req-busy-archive", busy_private),
                ("req-wrong-archive", wrong_private),
                ("req-wrong-marker", marker_private),
            ):
                assert svc._store.get_start("alice", req)["status"] == "pending"
                assert (private / ".documents" / "d01").read_bytes() == ATTACHMENTS[0][
                    "text"
                ].encode()
            recovered = client.get("/starts/req-wal-archive", headers=OWNER_A).json()
            assert recovered["status"] == "created" and recovered["run_id"] == "fixture-wal"
        lock.rollback()
        RunDB(busy / NAME).initialize("fixture-busy")

    with service() as (_, client):
        assert client.get("/starts/req-busy-archive", headers=OWNER_A).json()["status"] == "created"
        assert (
            client.get("/starts/req-wrong-archive", headers=OWNER_A).json()["status"] == "pending"
        )
        assert client.get("/starts/req-wrong-marker", headers=OWNER_A).json()["status"] == "pending"
        assert not fake.calls


def test_idempotency_conflicts_denial_and_absent_lookup_fence(local):
    out, _, fake, service = local
    with service(start_authorizer=lambda owner, *_: (owner == "alice", "fixture_denied")) as (
        svc,
        client,
    ):
        response = start(client)
        assert response.status_code == 201
        owner_dir = out / response.json()["run_id"]
        initial_files = {p: p.read_bytes() for p in owner_dir.rglob("*") if p.is_file()}
        for items, job in (
            ([{**ATTACHMENTS[0], "name": "changed"}, *ATTACHMENTS[1:]], "fixture"),
            ([{**ATTACHMENTS[0], "text": "changed"}, *ATTACHMENTS[1:]], "fixture"),
            (list(reversed(ATTACHMENTS)), "fixture"),
            (ATTACHMENTS[:-1], "fixture"),
            ([], "fixture"),
            (ATTACHMENTS, "other"),
        ):
            conflict = start(client, items, job=job)
            assert conflict.status_code == 409
            assert conflict.json()["error"]["code"] == "start_request_conflict"

        denied = start(client, headers=OWNER_B)
        assert denied.status_code == 403 and denied.json()["error"]["code"] == "fixture_denied"
        assert start(client, headers=OWNER_B).status_code == 403
        assert (
            start(client, [], headers=OWNER_B).json()["error"]["code"] == "start_request_conflict"
        )
        assert svc._store.get_start("bob", REQ)["run_id"] is None
        assert client.get("/starts/req-not-arrived", headers=OWNER_A).status_code == 404
        for items in (None, [], ATTACHMENTS):
            fenced = start(client, items, req="req-not-arrived", job="other")
            assert fenced.status_code == 409
            assert fenced.json()["error"]["code"] == "start_request_abandoned"
        assert list(out.iterdir()) == [owner_dir] and len(fake.calls) == 1
        assert {p: p.read_bytes() for p in initial_files} == initial_files
        conflicts = [row for row in svc.audit_rows() if row["outcome"] == "conflict"]
        assert len(conflicts) == 7 and {row["reason_code"] for row in conflicts} == {
            "start_request_conflict"
        }


def test_start_schema_migrates_old_rows_and_preserves_replay_status(local):
    out, state, fake, service = local
    state.mkdir()
    run_dir = out / "fixture-old"
    run_dir.mkdir(parents=True)
    RunDB(run_dir / NAME).initialize("fixture-old")
    states = (
        ("started", "fixture-old", None, 200),
        ("denied", None, "fixture_denied", 403),
        ("failed_before_start", None, "fixture_failed", 409),
        ("abandoned", None, "lookup_confirmed_absent", 409),
    )
    with closing(sqlite3.connect(state / "ui_job_starts.sqlite3")) as db, db:
        db.execute(
            "CREATE TABLE start_requests(owner TEXT, start_request_id TEXT, "
            "job_id TEXT, status TEXT,"
            "run_id TEXT, reason_code TEXT, created_at TEXT, PRIMARY KEY(owner,start_request_id))"
        )
        db.execute(
            "CREATE TABLE run_owners(run_id TEXT PRIMARY KEY, owner TEXT, job_id TEXT, "
            "start_request_id TEXT, run_dir TEXT, created_at TEXT)"
        )
        db.execute(
            "INSERT INTO run_owners VALUES "
            "('fixture-old','alice','fixture','req-old-0',?,'created')",
            (str(run_dir),),
        )
        db.executemany(
            "INSERT INTO start_requests VALUES ('alice',?,'fixture',?,?,?,'created')",
            [
                (f"req-old-{i}", status, run, reason)
                for i, (status, run, reason, _) in enumerate(states)
            ],
        )
    with ThreadPoolExecutor(max_workers=2) as pool:
        barrier = threading.Barrier(2)

        def migrate():
            barrier.wait(timeout=3)
            return ui_jobs._StartStore(state / "ui_job_starts.sqlite3")

        futures = [pool.submit(migrate), pool.submit(migrate)]
        for future in futures:
            store = future.result(5)
            assert store.get_start("alice", "req-old-0")["attachment_fingerprint"] == "none-v1"
    for _ in range(2):
        with service() as (svc, client):
            for i, (status, _, _, code) in enumerate(states):
                request = f"req-old-{i}"
                for empty in (None, []):
                    assert start(client, empty, req=request).status_code == code
                different = start(client, req=request)
                assert different.status_code == 409
                assert different.json()["error"]["code"] == (
                    "start_request_abandoned" if status == "abandoned" else "start_request_conflict"
                )
                assert svc._store.get_start("alice", request)["attachment_fingerprint"] == "none-v1"
            assert client.get("/runs/fixture-old", headers=OWNER_A).json()["attachments"] == []
        assert not fake.calls


def test_empty_attachments_cannot_create_a_private_reservation(tmp_path):
    empty = Attachments.parse([])
    nonce = "a" * 32
    reservation = AttachmentReservation(tmp_path, "run", nonce, empty.fingerprint(nonce))
    reservation.run_dir.mkdir()
    with pytest.raises(ValueError, match="empty"):
        reservation.write(empty)
    assert list(reservation.run_dir.iterdir()) == []


@pytest.mark.parametrize("mixed", [False, True])
def test_attachment_restore_at_name_and_total_byte_limits(tmp_path, mixed):
    import base64

    name = "한" * 85
    first = b"x" * (1 << 20)
    second = b"%PDF-" + b"y" * (len(first) - 5)
    raw = [
        {"name": name, "text": first.decode()},
        {"name": "b", "text": second.decode()},
    ]
    if mixed:
        raw[1] = {"name": "b", "media_type": "application/pdf",
                  "data_base64": base64.b64encode(second).decode()}
    with pytest.raises(ValueError):
        Attachments.parse([{**raw[0], "name": name + "x"}])
    with pytest.raises(ValueError):
        Attachments.parse([*raw, {"name": "c", "text": "!"}])
    parsed = Attachments.parse(raw)
    nonce = "b" * 32
    fingerprint = parsed.fingerprint(nonce)
    (tmp_path / "run").mkdir()
    AttachmentReservation(tmp_path, "run", nonce, fingerprint).write(parsed)
    restored = AttachmentReservation.from_row(tmp_path, {
        "attachment_run_id": "run", "attachment_nonce": nonce,
        "attachment_fingerprint": fingerprint,
    })
    summaries = restored.read()
    private = restored.run_dir / f".ui-attachments-{nonce}"
    manifest = json.loads((private / "manifest.json").read_bytes())
    assert manifest["version"] == (2 if mixed else 1)
    assert len(summaries) == 2
    for i, data in enumerate((first, second)):
        assert summaries[i]["name"] == raw[i]["name"]
        assert summaries[i]["size_bytes"] == len(data)
        assert (private / ".documents" / f"d0{i+1}").read_bytes() == data
        assert manifest["items"][i]["sha256"] == sha256(data).hexdigest()
    if mixed:
        assert restored.read_pdf("d02") == second
