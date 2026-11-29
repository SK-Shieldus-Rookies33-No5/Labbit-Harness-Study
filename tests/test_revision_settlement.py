"""Contract tests for selecting a published settlement from a detached SQLite archive."""

import io
import json
import shutil
import sqlite3
from contextlib import closing, contextmanager
from zipfile import ZipFile

import httpx
import pytest
from test_artex_published_report import portable_reader
from test_ui_existing_jobs import _publish_v2_revision, _snapshot_archive

from base_harness.errors import RevisionReadError, TrafficStoreBusy
from base_harness.report import revision_view
from base_harness.report.exporter import EXPORT_SCHEMA_VERSION
from base_harness.report.reporter import REPORT_HISTORY_SCHEMA_VERSION
from base_harness.report.revision_export import export_report_revision
from base_harness.run_db import NAME, RunDB

_RUN = "fixed-run"
_LIMIT = 1 << 20


@pytest.fixture
def published(tmp_path):
    source = _snapshot_archive(tmp_path / "source", _RUN)
    fixed = {
        0: _publish_v2_revision(source.path, run_id=_RUN, revision=0, outcome="incomplete"),
        1: _publish_v2_revision(source.path, run_id=_RUN, revision=1, outcome="achieved"),
    }
    destination = tmp_path / "restored" / _RUN
    destination.mkdir(parents=True)
    source.backup(destination / NAME)
    shutil.rmtree(source.path.parent)
    return destination, fixed


def _view(folder, rev, **options):
    return revision_view.load_revision_view(folder, _RUN, rev, None, False, **options)


def _check_error(exc, status, code):
    assert (exc.value.status, exc.value.code) == (status, code)


@pytest.mark.parametrize(
    ("empty_patch", "other", "state", "other_check"),
    [
        ({"masked_transaction": {}}, None, "legacy_unknown", None),
        ({"masked_transaction": {}}, "observation", "observation_only", "observation_only"),
        ({"masked_transaction": None}, "observation", "observation_only", "observation_only"),
        ({"transaction_id": ""}, "verified", "quote_verified", "verified"),
        ({"masked_transaction": {}}, "legacy", "legacy_unknown", "legacy_unknown"),
        ({"masked_transaction": {}}, "request-only", "observation_only", "observation_only"),
    ],
)
def test_detached_revision_excludes_only_empty_snapshot_slots(
    published, empty_patch, other, state, other_check
):
    run_dir, fixed = published
    doc = json.loads(fixed[1][0])
    scope = {"run_id": _RUN, "worker_run_id": "worker-a", "intent_id": "intent-a"}
    valid = {
        **scope,
        "snapshot_id": "observed",
        "transaction_id": "tx-observed",
        "masked_transaction": {"response": {"body": {"text": "example"}}},
        "field": "/response/body/text",
        "quote": "example",
        "quote_span": {"start": 0, "end": 7, "unit": "codepoint", "source": "explicit"},
    }
    empty = {**valid, "snapshot_id": "empty", "transaction_id": "tx-empty", **empty_patch}
    doc["evidence_snapshots"] = [empty]
    if other == "legacy":
        del valid["quote"]
        doc["evidence_snapshots"].append({**valid, "snapshot_id": "legacy"})
        valid = {**valid, "quote": ""}
    if other in ("observation", "request-only"):
        valid["quote"] = ""
    if other == "request-only":
        valid["masked_transaction"] = {"request": {"method": "GET", "url": "https://example.test/"}}
    if other is not None:
        doc["evidence_snapshots"].append(valid)
    ids = [snapshot["snapshot_id"] for snapshot in doc["evidence_snapshots"]]
    doc["vulnerabilities"] = [
        {**scope, "vulnerability_id": "v", "snapshot_ids": ids, "finding": {"verdict": "review"}}
    ]
    data = json.dumps(doc).encode()
    with closing(sqlite3.connect(run_dir / NAME)) as db, db:
        db.execute("UPDATE public_reports SET json=? WHERE revision=1", (data,))

    result = _view(run_dir, 1, expand_items=True)
    assert result["schema_version"] == doc["schema_version"]
    item = result["items"][0]
    assert item["evidence_state"] == state
    assert item["snapshot_ids"] == ids
    assert [s["snapshot_id"] for s in result["report"]["evidence_snapshots"]] == ids
    cited = item["snapshots"]
    assert [(s["snapshot_id"], s["transaction_id"]) for s in cited] == [
        (s["snapshot_id"], s["transaction_id"]) for s in doc["evidence_snapshots"]
    ]
    assert (cited[0]["quote_check"], cited[0]["quote_span"], cited[0]["excerpt"]) == (
        "legacy_unknown", None, "",
    )
    if other == "legacy":
        assert cited[1]["quote_check"] == other_check
        assert cited[2]["quote_check"] == "observation_only"
    elif other is not None:
        assert cited[1]["quote_check"] == other_check
    with closing(sqlite3.connect(run_dir / NAME)) as db:
        assert db.execute("SELECT json FROM public_reports WHERE revision=1").fetchone() == (data,)


@pytest.mark.parametrize(
    ("sql", "status", "code"),
    [
        ("DELETE FROM decisions WHERE id=(SELECT current FROM runs)", 422, "revision_unreadable"),
        (
            "UPDATE runs SET current=(SELECT id FROM decisions WHERE parent='')",
            422,
            "revision_unreadable",
        ),
        (
            "UPDATE decisions SET run='foreign' WHERE id=(SELECT current FROM runs)",
            409,
            "revision_identity_mismatch",
        ),
        (
            "UPDATE decisions SET id='wrong' WHERE id=(SELECT current FROM runs);"
            "UPDATE runs SET current='wrong'",
            422,
            "revision_unreadable",
        ),
        (
            "UPDATE public_reports SET meta=json_set(meta,'$.revision',0) WHERE revision=1",
            409,
            "revision_identity_mismatch",
        ),
        ("UPDATE archive SET head=0", 422, "revision_unreadable"),
    ],
)
def test_selected_settlement_failure_precedes_trace_publication(published, sql, status, code):
    run_dir, fixed = published
    trace = export_report_revision(run_dir, _RUN, 1, "json", _LIMIT, False)
    assert json.loads(trace)["report"]["settlement"] == json.loads(fixed[1][0])["settlement"]
    folder = run_dir / "exports" / "rev-0001"
    target = folder / f"{_RUN}.rev-0001.json"
    assert target.read_bytes() == trace
    existing = target.stat().st_mtime_ns
    path = run_dir / NAME
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript(sql)
    archive_bytes = path.read_bytes()
    for item in (None, "missing-finding"):
        with pytest.raises(RevisionReadError) as exc:
            revision_view.load_revision_view(run_dir, _RUN, 1, item, False)
        _check_error(exc, status, code)
    for fmt in ("json", "evidence_zip"):
        with pytest.raises(RevisionReadError) as exc:
            export_report_revision(run_dir, _RUN, 1, fmt, _LIMIT, False)
        _check_error(exc, status, code)
    assert list(folder.iterdir()) == [target]
    assert target.read_bytes() == trace and target.stat().st_mtime_ns == existing
    assert path.read_bytes() == archive_bytes
    if sql != "UPDATE archive SET head=0":
        historical = _view(run_dir, 0)
        assert historical["conclusion"]["objective_outcome"] == "incomplete"
        assert historical["report"]["settlement"] == json.loads(fixed[0][0])["settlement"]
        zipped = export_report_revision(run_dir, _RUN, 0, "evidence_zip", _LIMIT, False)
        with ZipFile(io.BytesIO(zipped)) as opened:
            trace_name = next(
                name for name in opened.namelist() if name.endswith(".json") and "trace" in name
            )
            assert json.loads(opened.read(trace_name))["revision"] == 0


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("status", "failed"),
        ("stop_reason", "planner_aborted"),
        ("objective_outcome", "incomplete"),
        ("exit_code", False),
        ("completed", 1),
        ("summary", {"objective_outcome": "incomplete"}),
    ],
)
def test_selected_visible_verdict_compared_with_ledger(published, key, value):
    run_dir, fixed = published
    doc = json.loads(fixed[1][0])
    doc[key] = value
    with closing(sqlite3.connect(run_dir / NAME)) as db, db:
        db.execute("UPDATE public_reports SET json=? WHERE revision=1", (json.dumps(doc).encode(),))
    with pytest.raises(RevisionReadError) as exc:
        _view(run_dir, 1)
    _check_error(exc, 422, "revision_unreadable")

    for optional in (
        "status",
        "stop_reason",
        "objective_outcome",
        "exit_code",
        "completed",
        "summary",
    ):
        doc.pop(optional, None)
    with closing(sqlite3.connect(run_dir / NAME)) as db, db:
        db.execute("UPDATE public_reports SET json=? WHERE revision=1", (json.dumps(doc).encode(),))
    result = _view(run_dir, 1)
    assert result["conclusion"]["objective_outcome"] == "legacy_unknown"
    assert result["report"]["settlement"]["objective_outcome"] == "achieved"


@pytest.mark.parametrize("ledger", ["none", "receipts", "alerts", "legacy", "invalid-legacy"])
def test_selected_revision_classifies_ledger_with_storage_and_embedded_markers(
    published,
    ledger,
):
    run_dir, fixed = published
    path = run_dir / NAME
    head = json.loads(fixed[1][0])
    if ledger in ("none", "receipts", "alerts"):
        # A current detailed report can omit its verdict and embedded accounting.
        del head["settlement"]
        head["schema_version"] = "base-harness-report-rev-1"
    if ledger == "invalid-legacy":
        head["settlement"]["version"] = "other"
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            "UPDATE public_reports SET json=? WHERE revision=1", (json.dumps(head).encode(),)
        )
        if ledger in ("none", "receipts", "alerts"):
            for table in ("runs", "decisions", "receipts", "alerts"):
                if table != ledger:
                    db.execute(f"DROP TABLE {table}")
            first = json.loads(fixed[0][0])
            first["settlement"] = None
            db.execute(
                "UPDATE public_reports SET json=? WHERE revision=0", (json.dumps(first).encode(),)
            )
        else:
            db.execute("ALTER TABLE runs DROP COLUMN version")
        if ledger == "invalid-legacy":
            db.execute(
                "UPDATE decisions SET body=json_set(body,'$.version','other')"
                " WHERE id=(SELECT current FROM runs)"
            )
    if ledger in ("none", "legacy"):
        assert _view(run_dir, 1)["conclusion"]["objective_outcome"] == "achieved"
        if ledger == "none":
            assert "settlement" not in _view(run_dir, 1)["report"]
            first = _view(run_dir, 0)
            assert first["report"]["settlement"] is None
            assert first["conclusion"]["objective_outcome"] == "incomplete"
    else:
        with pytest.raises(RevisionReadError) as exc:
            _view(run_dir, 1)
        _check_error(exc, 422, "revision_unreadable")


def test_sqlite_listing_only_reads_registration_from_one_snapshot(published, monkeypatch):
    run_dir, _ = published
    with closing(sqlite3.connect(run_dir / NAME)) as db, db:
        db.execute("UPDATE archive SET head=NULL")
        db.execute("UPDATE public_reports SET json=x'00'")
        db.execute("DELETE FROM decisions")
    original = RunDB.connect
    opened = []

    @contextmanager
    def watch(self, **options):
        with original(self, **options) as db:
            opened.append(options)
            yield db

    monkeypatch.setattr(RunDB, "connect", watch)
    view = _view(run_dir, None)
    assert [(row["revision"], row["readable"]) for row in view["revisions"]] == [
        (0, None),
        (1, None),
    ]
    assert opened == [{"private_read": True}]


def test_selected_snapshot_keeps_registration_document_and_decision_in_one_generation(
    published,
    monkeypatch,
):
    run_dir, fixed = published
    path = run_dir / NAME
    decode = revision_view._decode_json
    connect = RunDB.connect
    old_doc = json.loads(fixed[1][0])
    new_doc = {**old_doc, "note": "generation two"}
    new_doc["settlement"]["reason"] = "generation two"
    opened = []

    @contextmanager
    def watch(self, **options):
        if self.path == path:
            opened.append(options)
        with connect(self, **options) as db:
            yield db

    with closing(sqlite3.connect(path)) as writer:
        assert writer.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
        with writer:
            writer.execute("UPDATE archive SET ended_at='warm-wal'")
        seen = []

        def correct(data):
            doc = decode(data)
            if data != fixed[1][0]:
                return doc
            with writer:
                writer.execute(
                    "UPDATE public_reports SET json=? WHERE revision=1",
                    (json.dumps(new_doc).encode(),),
                )
                writer.execute(
                    "UPDATE decisions SET body=json_set(body,'$.reason','generation two')"
                    " WHERE id=(SELECT current FROM runs)"
                )
            seen.append(doc["settlement"]["reason"])
            return doc

        monkeypatch.setattr(revision_view, "_decode_json", correct)
        monkeypatch.setattr(RunDB, "connect", watch)
        first = _view(run_dir, 1)
        assert seen == ["rev 1 reason"]
        assert first["report"]["settlement"]["reason"] == "rev 1 reason"
        assert opened == [{"private_read": True}]
    monkeypatch.setattr(revision_view, "_decode_json", decode)
    second = _view(run_dir, 1)
    assert second["report"]["settlement"]["reason"] == second["note"] == "generation two"


def test_mounted_revision_resolves_trusted_parent_alias_and_never_uses_local_history(
    published,
    tmp_path,
):
    from base_harness.engine import RunManager

    run_dir, fixed = published
    path = run_dir / NAME
    alias = tmp_path / "alias"
    alias.symlink_to(run_dir.parent, target_is_directory=True)
    manager = RunManager(
        lambda *_: pytest.fail("the report reader started an engine"),
        out_dir=tmp_path / "local",
        revision_view=revision_view.load_revision_view,
        _revision_export=export_report_revision,
    )
    legacy = run_dir / "revisions"
    legacy.mkdir()
    history = {
        "schema_version": REPORT_HISTORY_SCHEMA_VERSION,
        "run_id": _RUN,
        "revisions": [{"run_id": _RUN, "revision": 0, "json_path": "run-report-rev-0000.json"}],
    }
    (legacy / "report.history.json").write_text(json.dumps(history))
    (legacy / "run-report-rev-0000.json").write_bytes(fixed[0][0])
    try:
        assert manager.mount_archive(alias / _RUN / NAME) == _RUN
        assert manager.read_report_revision(_RUN, 0)["conclusion"]["objective_outcome"] == (
            "incomplete"
        )
        trace = manager.export_report_revision(_RUN, 0, "json", _LIMIT)
        assert json.loads(trace)["revision"] == 0 and not (run_dir / "exports").exists()
        path.unlink()
        for revision in (None, 0):
            with pytest.raises(RevisionReadError) as exc:
                manager.read_report_revision(_RUN, revision)
            _check_error(exc, 404, "run_not_found")
        assert _view(run_dir, 0)["conclusion"]["objective_outcome"] == "incomplete"
    finally:
        manager.shutdown()


def test_selected_path_disappearing_before_open_keeps_loaded_404(published, monkeypatch):
    folder, _ = published

    @contextmanager
    def missing(*args, **kwargs):
        raise RevisionReadError(404, "run_not_found")
        yield

    monkeypatch.setattr(RunDB, "revision_snapshot", missing)
    with pytest.raises(RevisionReadError) as exc:
        revision_view.load_revision_view(folder, _RUN, 0, None, True)
    _check_error(exc, 404, "revision_not_found")


def test_selected_archive_replacement_before_trace_return_is_transient(published, monkeypatch):
    folder, fixed = published
    path = folder / NAME
    replacement = folder / "replacement.sqlite3"
    shutil.copyfile(path, replacement)
    decode = revision_view._decode_json

    def replace_on_read(data):
        if data == fixed[1][0]:
            replacement.replace(path)
        return decode(data)

    monkeypatch.setattr(revision_view, "_decode_json", replace_on_read)
    with pytest.raises(TrafficStoreBusy):
        export_report_revision(folder, _RUN, 1, "json", _LIMIT, False)
    assert not (folder / "exports").exists()


def test_portable_wrong_row_key_is_422_and_legacy_head_omission_serves_original(
    published,
):
    folder, fixed = published
    path = folder / NAME
    # The portable route independently validates summary Markdown identity.
    markdown = (
        f"# 반복 탐색 보고서\n\n- **실행 ID:** `{_RUN}`\n- **목표 결과:** `incomplete`\n"
    ).encode()
    first = json.loads(fixed[0][0])
    first.pop("settlement")
    saved = json.dumps(first).encode()
    assert first["schema_version"] == EXPORT_SCHEMA_VERSION
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("DELETE FROM public_reports WHERE revision=1")
        db.execute("UPDATE archive SET head=0")
        db.execute("UPDATE runs SET current=?", (f"{0:064x}",))
        db.execute("ALTER TABLE runs DROP COLUMN version")
        db.execute("UPDATE public_reports SET json=?,markdown=?", (saved, markdown))
    base = f"/runs/{_RUN}/report/revisions/0/published"
    with portable_reader(folder.parent) as (url, _):
        with httpx.Client(base_url=url, trust_env=False) as client:
            for fmt, expected in (("json", saved), ("markdown", markdown)):
                response = client.get(f"{base}/{fmt}")
                assert (response.status_code, response.content) == (200, expected)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE decisions SET id='wrong-key' WHERE id=(SELECT current FROM runs)")
            db.execute("UPDATE runs SET current='wrong-key'")
        before = path.read_bytes()
        with httpx.Client(base_url=url, trust_env=False) as client:
            for fmt in ("json", "markdown"):
                response = client.get(f"{base}/{fmt}")
                assert response.status_code == 422
                assert response.json()["error"]["code"] == "revision_unreadable"
                assert "content-disposition" not in response.headers
        assert path.read_bytes() == before
