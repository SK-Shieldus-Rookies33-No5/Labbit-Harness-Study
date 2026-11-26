import hashlib
import json
import shutil
import sqlite3
from contextlib import closing
from dataclasses import replace

import pytest
from test_approval_candidate import _entries, _rewrite
from test_approval_initialization import (
    _fixed_work_projection,
    _registered_run,
    _seed_published_head,
)
from test_approval_publication import _candidate_with_two_rows
from test_approval_publication_roundtrip import _build_public_copies

from base_harness.errors import RevisionReadError, TrafficStoreBusy
from base_harness.report.revision_view import load_revision_view


@pytest.fixture(scope="module")
def published_archive(tmp_path_factory):
    copies, initial, correction, _ = _build_public_copies(tmp_path_factory.mktemp("approved"))
    return copies[1], initial, correction


def _load(path, run, revision, item=None):
    return load_revision_view(path.parent, run, revision, item, False)


def _assert_error(path, run, revision, status, code, *, item=None):
    before = _entries(path.parent)
    with pytest.raises(RevisionReadError) as error:
        _load(path, run, revision, item)
    assert (error.value.status, error.value.code) == (status, code)
    assert _entries(path.parent) == before


def _rewrite_envelope(db, revision, damage):
    raw_meta, raw_report = db.execute(
        "SELECT meta,json FROM public_reports WHERE revision=?", (revision,),
    ).fetchone()
    meta, report = json.loads(raw_meta), json.loads(raw_report)
    if damage == "cross-mode":
        report["schema_version"] = "base-harness-reviewed-evidence-rev-1"
    elif damage == "missing-schema":
        del report["schema_version"]
    elif damage == "metadata-owner":
        meta["run_id"] = "another-run"
    elif damage == "wrong-revision":
        report["revision"] = 0
    elif damage == "missing-revision":
        del report["revision"]
    elif damage == "wrong-run-type":
        report["run_id"] = 123
    elif damage == "embedded-decision":
        report["settlement"]["reason"] = "another reason"
    elif damage == "snapshot":
        report["reviewed_evidence_supply"]["snapshot"]["items"][0]["data"]["run_id"] = "foreign"
    elif damage == "worker-summary":
        report["reviewed_evidence_supply"]["worker_summary"]["items"][0]["data"]["count"] = 99
    elif damage == "timestamp":
        report["generated_at"] = "2026-11-27T00:01:00Z"
    else:
        raise AssertionError(damage)
    encoded = json.dumps(report).encode()
    meta["json_sha256"] = hashlib.sha256(encoded).hexdigest()
    db.execute("UPDATE public_reports SET json=?,meta=? WHERE revision=?", (
        encoded, json.dumps(meta), revision,
    ))


@pytest.mark.parametrize(("damage", "status", "code"), [
    ("cross-mode", 422, "revision_schema_unsupported"),
    ("missing-schema", 422, "revision_schema_unsupported"),
    ("metadata-owner", 409, "revision_identity_mismatch"),
    ("wrong-revision", 409, "revision_identity_mismatch"),
    ("missing-revision", 422, "revision_unreadable"),
    ("wrong-run-type", 422, "revision_unreadable"),
    ("embedded-decision", 422, "revision_unreadable"),
    ("snapshot", 422, "revision_unreadable"),
    ("worker-summary", 422, "revision_unreadable"),
    ("timestamp", 422, "revision_unreadable"),
])
def test_approval_detail_rejects_rehashed_envelope(
    published_archive, tmp_path, damage, status, code,
):
    source, initial, correction = published_archive
    path = tmp_path / source.name
    shutil.copyfile(source, path)
    with closing(sqlite3.connect(path)) as db, db:
        _rewrite_envelope(db, correction.revision, damage)
    _assert_error(path, initial.run, correction.revision, status, code)
    before = _entries(path.parent)
    assert _load(path, initial.run, 0)["settlement"] == json.loads(initial.decision_body)
    assert _entries(path.parent) == before


@pytest.mark.parametrize(("sql", "historical_readable"), [
    ("UPDATE public_reports SET markdown=x'2320' WHERE revision=1", True),
    ("UPDATE runs SET current='bad-head'", True),
    ("DELETE FROM public_reports WHERE revision=1", True),
    ("UPDATE public_reports SET meta='{}' WHERE revision=0", False),
    ("DELETE FROM decisions WHERE parent=''", False),
    ("UPDATE decisions SET parent='foreign-parent' WHERE parent<>''", True),
    ("UPDATE runs SET cutoff=cutoff+1", False),
    ("UPDATE runs SET run='foreign-run'", False),
    ("UPDATE runs SET criteria=CAST(criteria AS BLOB)", False),
    ("UPDATE public_reports SET meta=printf('%.*c',1048577,'x') WHERE revision=1", True),
    ("UPDATE traffic_entries SET record_json='{}'", False),
    ("UPDATE traffic_entries SET worker_run_id='other-worker'", False),
    ("DROP TABLE capture_script_elements", False),
])
def test_approval_detail_bounds_validation_to_selected_revision_and_parents(
    published_archive, tmp_path, sql, historical_readable,
):
    source, initial, correction = published_archive
    path = tmp_path / source.name
    shutil.copyfile(source, path)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(sql)
    _assert_error(path, initial.run, correction.revision, 422, "revision_unreadable")
    if historical_readable:
        before = _entries(path.parent)
        assert _load(path, initial.run, 0)["settlement"] == json.loads(initial.decision_body)
        assert _entries(path.parent) == before
    else:
        _assert_error(path, initial.run, 0, 422, "revision_unreadable")


def test_approval_metadata_list_does_not_read_blobs_and_ignores_unreferenced_traffic(
    published_archive, tmp_path,
):
    source, initial, correction = published_archive
    path = tmp_path / source.name
    shutil.copyfile(source, path)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            "INSERT INTO traffic_entries "
            "(run_id,transaction_id,worker_run_id,created_at,record_json) "
            "VALUES (?,'not-selected','worker','fixed-time','{}')", (initial.run,),
        )
    before = _entries(tmp_path)
    assert _load(path, initial.run, 1)["settlement"] == json.loads(correction.decision_body)
    _assert_error(path, initial.run, 2, 404, "revision_not_found")
    assert _entries(tmp_path) == before
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE public_reports SET markdown=x'00' WHERE revision=1")
    assert _load(path, initial.run, None)["schema_version"] == 2
    _assert_error(path, initial.run, 1, 422, "revision_unreadable")
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            "UPDATE public_reports SET meta=json_set(meta,'$.decision_id',?) WHERE revision=1",
            (initial.decision_id,),
        )
    _assert_error(path, initial.run, None, 422, "revision_unreadable")
    _assert_error(path, initial.run, 0, 422, "revision_unreadable")


def test_approval_item_lookup_and_empty_history(tmp_path):
    private, public = tmp_path / "private", tmp_path / "public"
    private.mkdir(mode=0o700)
    public.mkdir()
    path = public / "run.sqlite3"
    objective = {"goal": "public goal", "required_work": {"item-1": {}}}
    work = _fixed_work_projection()
    _registered_run((private, public), public_objective=objective)
    assert _load(path, "run-1", None)["revisions"] == []
    _assert_error(path, "run-1", 0, 404, "revision_not_found")
    with closing(sqlite3.connect(path)) as db:
        _seed_published_head(db, traffic=False, objective=objective, work=work)
        with db:
            db.execute("UPDATE public_reports SET json=CAST(json_set(json,'$.generated_at',"
                       "'2026-11-27T00:00:00Z') AS BLOB)")
            raw, = db.execute("SELECT json FROM public_reports").fetchone()
            db.execute(
                "UPDATE public_reports SET meta=json_set(meta,'$.created_at',"
                "'2026-11-27T00:00:00Z','$.json_sha256',?)", (hashlib.sha256(raw).hexdigest(),),
            )
    before = _entries(public)
    assert _load(path, "run-1", 0, "item-1")["items"] == work[0]["work_items"]
    _assert_error(path, "run-1", 0, 404, "revision_item_not_found", item="missing")
    assert _entries(public) == before


def test_approval_detail_reads_private_wal_snapshot_and_preserves_source(
    published_archive, tmp_path, monkeypatch,
):
    source, initial, correction = published_archive
    path = tmp_path / source.name
    shutil.copyfile(source, path)
    from base_harness.report import approval_revision_read

    read_report = approval_revision_read._report
    with closing(sqlite3.connect(path)) as driver:
        assert driver.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
        with driver:
            driver.execute("UPDATE archive SET ended_at='warm-wal'")
        after_writer = None

        def change_after_mode_selection(db, run, revision, limit):
            nonlocal after_writer
            if after_writer is None:
                with driver:
                    driver.execute("DELETE FROM decisions WHERE parent=''")
                after_writer = _entries(tmp_path)
            return read_report(db, run, revision, limit)

        with monkeypatch.context() as patch:
            patch.setattr(approval_revision_read, "_report", change_after_mode_selection)
            assert _load(path, initial.run, 1)["settlement"] == json.loads(correction.decision_body)
        assert after_writer is not None and _entries(tmp_path) == after_writer
        _assert_error(path, initial.run, 1, 422, "revision_unreadable")
    path.with_name(path.name + "-journal").write_bytes(b"pending journal")
    before = _entries(tmp_path)
    with pytest.raises(TrafficStoreBusy):
        _load(path, initial.run, 1)
    assert _entries(tmp_path) == before


def test_approval_detail_rejects_rehashed_markdown_display(published_archive, tmp_path):
    source, initial, correction = published_archive
    path = tmp_path / source.name
    shutil.copyfile(source, path)
    changed = correction.markdown_blob.replace(b"`incomplete`", b"`achieved`", 1)
    assert changed != correction.markdown_blob
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            "UPDATE public_reports SET markdown=?,meta=json_set(meta,'$.markdown_sha256',?) "
            "WHERE revision=1", (changed, hashlib.sha256(changed).hexdigest()),
        )
    _assert_error(path, initial.run, 1, 422, "revision_unreadable")


@pytest.mark.parametrize("statement", [
    "UPDATE archive SET version=99",
    "UPDATE runs SET version='unsupported'",
    "UPDATE runs SET version='reviewed-evidence-v1'",
])
def test_approval_structured_read_rejects_unsupported_ruleset_or_container(
    published_archive, tmp_path, statement,
):
    source, initial, _ = published_archive
    path = tmp_path / source.name
    shutil.copyfile(source, path)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(statement)
    for revision in (None, 0, 1):
        _assert_error(path, initial.run, revision, 422, "revision_schema_unsupported")


def _fixed_item_candidate():
    preliminary = _candidate_with_two_rows()
    run = preliminary.run
    item_ids = ("review-alpha", "review-beta")
    objective = {
        "goal": "fixed approval item projections", "required_work": dict.fromkeys(item_ids),
    }
    document = json.loads(preliminary.json_blob)
    document["objective"] = objective
    decision = document["settlement"]

    def encode(value):
        return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode()

    def sha(value):
        return hashlib.sha256(encode(value)).hexdigest()

    fixed_items = []
    for item_id in item_ids:
        projection, records, refs = _fixed_work_projection(
            run=run, item_id=item_id, request=f"request-{item_id}",
        )
        item, = projection["work_items"]
        evidence, = records[item_id]["evidence"]
        assert item["evidence"] == [{"key": "evidence-1", "sha256": sha(evidence["data"])}]
        fixed_items.append(item)
        document["work_records"].update(records)
        document["work_record_refs"].update(refs)
    criteria_hash = sha(objective)
    first_id = sha([
        "approval-workflow-v1", "initial", run, criteria_hash, preliminary.cutoff,
        "completed", "planner_completed", None,
    ])
    decision.update(id=first_id, criteria_hash=criteria_hash, work_items=fixed_items)
    # Freeze independent expectations before calling either publisher.
    expected_items = encode(fixed_items)
    request_id = "01" * 16
    second_id = sha(["approval-workflow-v1", "correction", run, first_id, request_id])
    candidate = _rewrite(
        preliminary, document=document, decision_id=first_id, decision_body=encode(decision),
        criteria=encode(objective), criteria_hash=criteria_hash,
        markdown=preliminary.markdown_blob.replace(
            preliminary.decision_id.encode(), first_id.encode(),
        ),
    )
    metadata = json.loads(candidate.metadata)
    metadata["decision_id"] = first_id
    return replace(candidate, metadata=encode(metadata)), expected_items, second_id


def test_approval_detail_returns_fixed_nonempty_items_for_each_detached_revision(tmp_path):
    candidate, expected_items, second_id = _fixed_item_candidate()
    run = candidate.run
    first_id = candidate.decision_id
    copies, _, _, request = _build_public_copies(tmp_path, candidate)
    assert request.request_id == "01" * 16
    for path in copies:
        before = _entries(path.parent)
        for revision, expected_id, parent_id, outcome in (
            (0, first_id, "", "achieved"), (1, second_id, first_id, "incomplete"),
        ):
            detail = _load(path, run, revision)
            assert detail["run_id"] == run
            assert detail["revision"] == detail["decision_revision"] == revision
            assert detail["settlement"]["id"] == detail["metadata"]["decision_id"] == expected_id
            assert detail["settlement"]["parent"] == parent_id
            assert detail["settlement"]["objective_outcome"] == outcome
            assert [item["id"] for item in detail["items"]] == ["review-alpha", "review-beta"]
            assert detail["items"] == json.loads(expected_items)
            selected = _load(path, run, revision, "review-beta")
            assert selected["metadata"]["decision_id"] == expected_id
            assert selected["items"] == [json.loads(expected_items)[1]]
        assert _entries(path.parent) == before
