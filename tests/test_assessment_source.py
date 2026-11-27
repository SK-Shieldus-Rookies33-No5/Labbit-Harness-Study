import hashlib
import json
import shutil
import sqlite3
from contextlib import closing
from dataclasses import asdict, replace

import pytest
from test_approval_publication_roundtrip import _build_public_copies
from test_approval_revision_view import _fixed_item_candidate
from test_retrospective_accounting import RUN, decision, report, snapshot, with_worker
from test_run_db_cli import snapshot as directory_snapshot

from base_harness.report import assessment_input_audit as audit
from base_harness.report import assessment_source
from base_harness.report.assessment_scope import (
    AssessmentEvidenceScope,
    AssessmentScopePoint,
    AssessmentSourceScope,
    select_assessment_source,
)
from base_harness.report.assessment_source import AssessmentSourceError, read_assessment_source
from base_harness.report.assessment_source_store import freeze_assessment_source
from base_harness.run_db import RunDB
from base_harness.settlement import Criteria, SettlementStore
from base_harness.traffic.store import prepare_traffic_schema
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    ExplorationState,
    ObjectiveSpec,
    RunLifecycleStatus,
)


def _canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode()


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _read(path, run, revision, expected=None):
    return read_assessment_source(
        path, run_id=run, revision=revision,
        expected_sha256=_sha(path.read_bytes()) if expected is None else expected,
    )


def _assert_invalid(path, run, revision, expected=None):
    before = directory_snapshot(path.parent)
    with pytest.raises(AssessmentSourceError, match="^assessment_source_invalid$") as error:
        _read(path, run, revision, expected)
    assert error.value.code == "assessment_source_invalid"
    assert directory_snapshot(path.parent) == before


@pytest.fixture(scope="module")
def approved(tmp_path_factory):
    candidate, _, expected_correction = _fixed_item_candidate()
    copies, first, corrected, request = _build_public_copies(
        tmp_path_factory.mktemp("assessment-approval"), candidate,
    )
    return copies, first, corrected, expected_correction, request


def test_approval_sources_restore_selected_decisions_and_partial_evidence(approved):
    copies, first, corrected, expected_correction, request = approved
    markers = (
        request.note.strip().encode(), json.dumps(request.note.strip())[1:-1].encode(),
        request.subject.encode(), request.nonce, request.nonce.hex().encode(),
    )
    parked_private = copies[0].parent.parent / "parked-private"
    before_private = directory_snapshot(parked_private)
    expected = []
    for kind, group in json.loads(first.frozen_supply).items():
        for item in group["items"]:
            if kind == "traffic":
                row, = [row for row in first.traffic_rows if row.transaction_id == item["id"]]
                data = json.loads(row.record_json)
            else:
                data = item["data"]
            encoded = _canonical(data)
            expected.append((kind, item["id"], item["worker_run_id"], _sha(encoded), encoded))
            assert item["sha256"] == _sha(encoded)
    order = ("traffic", "snapshot", "worker_summary")
    expected.sort(key=lambda row: (order.index(row[0]), row[1], row[2] or ""))

    for path in copies:
        before = directory_snapshot(path.parent)
        digest = _sha(before[path.name][0])
        for number, candidate, decision_id in (
            (0, first, first.decision_id), (1, corrected, expected_correction),
        ):
            result = _read(path, candidate.run, number, digest)
            assert (result.run_id, result.revision, result.snapshot_sha256) == (
                candidate.run, number, digest,
            )
            assert (result.version, result.decision_id, result.status, result.stop_reason) == (
                "approval-workflow-v1", decision_id, "completed", "planner_completed",
            )
            assert result.required_work_ids == ("review-alpha", "review-beta")
            assert result.unfinished == ()
            assert result.omitted_kinds == ("snapshot",)
            assert [tuple(asdict(row).values()) for row in result.evidence] == expected
            assert all(marker not in row.data for marker in markers for row in result.evidence)
            assert all(key not in asdict(result) for key in ("approved", "evaluation_status"))
        assert directory_snapshot(path.parent) == before
    assert directory_snapshot(parked_private) == before_private


def test_approval_input_keeps_prior_revision_independent_of_later_decision(approved, tmp_path):
    paths, first, _, _, _ = approved
    copy = tmp_path / "source.db"
    shutil.copyfile(paths[1], copy)
    with closing(sqlite3.connect(copy)) as db, db:
        db.execute("UPDATE runs SET current='bad'")
        db.execute("DELETE FROM decisions WHERE parent<>''")
    assert _read(copy, first.run, 0).decision_id == first.decision_id
    _assert_invalid(copy, first.run, 1)


@pytest.mark.parametrize("sql", [
    "UPDATE runs SET version='reviewed-evidence-v1'",
    "UPDATE runs SET version='unregistered'",
    "ALTER TABLE runs DROP COLUMN version",
    "UPDATE archive SET version=17",
    "DELETE FROM decisions WHERE parent=''",
    "DELETE FROM traffic_entries",
    "UPDATE traffic_entries SET record_json='{}'",
    "UPDATE traffic_entries SET run_id='wrong'",
    "UPDATE public_reports SET markdown=zeroblob(33554433)",
    "UPDATE public_reports SET json=x'7b'",
])
def test_approval_import_rejects_structural_damage_even_with_matching_file_hash(
    approved, tmp_path, sql,
):
    copies, first, _, _, _ = approved
    path = tmp_path / "damaged.db"
    shutil.copyfile(copies[1], path)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(sql)
    _assert_invalid(path, first.run, 0)


def test_approval_import_rejects_advertised_copy_damage_with_rehashed_report(approved, tmp_path):
    copies, first, _, _, _ = approved
    path = tmp_path / "damaged.db"
    shutil.copyfile(copies[1], path)
    with closing(sqlite3.connect(path)) as db, db:
        doc = json.loads(first.json_blob)
        doc["reviewed_evidence_supply"]["snapshot"]["items"][0]["data"]["run_id"] = "foreign"
        body = _canonical(doc)
        db.execute(
            "UPDATE public_reports SET json=?,meta=json_set(meta,'$.json_sha256',?) "
            "WHERE revision=0",
            (body, _sha(body)),
        )
    _assert_invalid(path, first.run, 0)


def test_approval_import_rejects_unbound_path_or_snapshot(approved, tmp_path):
    copies, first, _, _, _ = approved
    path = tmp_path / "source.db"
    shutil.copyfile(copies[1], path)
    _assert_invalid(path, first.run, 0, "0" * 64)
    _assert_invalid(path, "unrelated-run", 0)
    _assert_invalid(path, first.run, 2)
    _assert_invalid(path, first.run, True)
    link = tmp_path / "alias.db"
    link.symlink_to(path)
    _assert_invalid(link, first.run, 0)
    path.with_name(path.name + "-wal").write_bytes(b"leave the sidecar intact")
    _assert_invalid(path, first.run, 0)


def test_hash_is_checked_again_after_selection(approved, tmp_path, monkeypatch):
    copies, first, _, _, _ = approved
    path = tmp_path / "source.db"
    shutil.copyfile(copies[1], path)
    expected = _sha(path.read_bytes())
    original = assessment_source._read_source
    changed = None

    def replace_after_read(*args):
        nonlocal changed
        source = original(*args)
        path.rename(path.with_suffix(".parked"))
        shutil.copyfile(copies[0], path)
        changed = directory_snapshot(tmp_path)
        return source

    monkeypatch.setattr(assessment_source, "_read_source", replace_after_read)
    with pytest.raises(AssessmentSourceError):
        _read(path, first.run, 0, expected)
    assert changed is not None and directory_snapshot(tmp_path) == changed


def _v2_case(path, *, revision=0, shape="full", status="completed", completed=True,
             explicit=False, declared=True):
    stop = {"completed": "planner_completed", "failed": "planner_error",
            "cancelled": "cancelled"}[status]
    reason = "verified" if completed and status == "completed" else "required_work_unfinished"
    body = decision(
        "v2-first" if revision == 0 else "v2-next", reason=reason, version="csv-summary-v2",
    )
    body.update(status=status, stop_reason=stop)
    if revision:
        body["parent"] = "v2-first"
    if status != "completed":
        body["objective_outcome"] = status
    doc = report(body, revision)
    doc["status"] = status
    doc["stop_reason"] = stop
    doc["objective_outcome"] = body["objective_outcome"]
    if declared:
        doc["objective"]["required_work"] = {"review": ["not-selected", "intent-a"]}
    else:
        doc["objective"].pop("required_work", None)
    if explicit:
        body["unfinished"] = ["review"]
        doc["settlement"] = body
    traffic = {"transaction_id": "public-tx", "worker_run_id": "worker-a", "run_id": RUN}
    if shape == "receipt":
        doc["state"] = {"run_id": RUN}
        del doc["worker_summaries"], doc["exports"]
    else:
        row = with_worker(doc)
        row.update(tool_error_count=0, transaction_ids=["public-tx"])
        if revision == 0:
            doc["worker_summaries"]["intent-a"]["stop_reason"] = "completed"
        if not completed:
            row["tool_calls"] = 2
            if revision == 0:
                doc["worker_summaries"]["intent-a"]["tool_calls"] = 2
        doc["evidence_snapshots"] = [snapshot("public-tx", bound=traffic)]
    archive = RunDB(path)
    if not path.exists():
        archive.initialize(RUN)
        SettlementStore(path).start(RUN, Criteria())
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("BEGIN")
        db.execute("INSERT INTO decisions VALUES(?,?,?,?)", (
            body["id"], RUN, body.get("parent", ""), _canonical(body).decode(),
        ))
        db.execute("UPDATE runs SET current=?,cutoff=0", (body["id"],))
        meta = {"run_id": RUN, "revision": revision}
        if shape == "receipt":
            meta["note"] = "Terminal accounting summary"
        db.execute("INSERT INTO public_reports VALUES(?,?,?,?)", (
            revision, json.dumps(meta), _canonical(doc), b"# Synthetic public report",
        ))
        db.execute("UPDATE archive SET head=?", (revision,))
        if shape == "full":
            prepare_traffic_schema(db)
            db.execute(
                "INSERT OR IGNORE INTO traffic_entries"
                "(run_id,transaction_id,worker_run_id,created_at,record_json) VALUES(?,?,?,?,?)",
                (RUN, "public-tx", "worker-a", "fixed", _canonical(traffic).decode()),
            )
    return body, doc, traffic


def test_v2_full_formats_use_selected_history_and_public_copy_keys(tmp_path):
    root = tmp_path / "original"
    root.mkdir()
    db = root / "run.sqlite3"
    first, first_doc, traffic = _v2_case(db)
    head, _, _ = _v2_case(db, revision=1, completed=False, explicit=True)
    detached = tmp_path / "detached"
    detached.mkdir()
    path = detached / "source.db"
    RunDB(db).backup(path)
    closed = detached / "closed.db"
    with closing(sqlite3.connect(db)) as writer:
        assert writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone() == (0, 0, 0)
    shutil.copyfile(db, closed)
    root.rename(tmp_path / "parked")
    before = directory_snapshot(detached)
    early = _read(path, RUN, 0)
    latest = _read(path, RUN, 1)
    for number, expected in ((0, early), (1, latest)):
        closed_read = _read(closed, RUN, number)
        assert closed_read.snapshot_sha256 == _sha(before[closed.name][0])
        assert closed_read.decision_id == expected.decision_id
        assert closed_read.unfinished == expected.unfinished
        assert closed_read.evidence == expected.evidence
    assert (early.decision_id, latest.decision_id) == (first["id"], head["id"])
    assert early.required_work_ids == latest.required_work_ids == ("review",)
    assert (early.unfinished, latest.unfinished) == ((), ("review",))
    assert (early.omitted_kinds, latest.omitted_kinds) == (("traffic",), ())
    assert [(row.kind, row.id, row.worker_run_id) for row in early.evidence] == [
        ("traffic", "public-tx", "worker-a"),
        ("snapshot", "snap-public-tx", "worker-a"),
        ("worker_summary", "worker-a", "worker-a"),
    ]
    expected = [traffic, first_doc["evidence_snapshots"][0], first_doc["state"]["summaries"][0]]
    assert [(item.data, item.sha256) for item in early.evidence] == [
        (_canonical(data), _sha(_canonical(data))) for data in expected
    ]
    assert directory_snapshot(detached) == before


@pytest.mark.parametrize(("shape", "status", "completed", "explicit", "declared", "unfinished"), [
    ("receipt", "completed", True, False, False, ()),
    ("receipt", "completed", True, False, True, None),
    ("receipt", "failed", False, False, True, ("review",)),
    ("receipt", "cancelled", False, False, True, ("review",)),
    ("full", "completed", False, False, True, None),
    ("full", "completed", False, True, True, ("review",)),
    ("full", "completed", True, True, True, None),
    ("full", "failed", False, False, True, ("review",)),
])
def test_v2_counts_unfinished_using_only_selected_declared_alternatives(
    tmp_path, shape, status, completed, explicit, declared, unfinished,
):
    path = tmp_path / "source.db"
    _v2_case(
        path, shape=shape, status=status, completed=completed, explicit=explicit, declared=declared,
    )
    if unfinished is None:
        _assert_invalid(path, RUN, 0)
        return
    result = _read(path, RUN, 0)
    assert (result.status, result.unfinished) == (status, unfinished)
    if shape == "receipt":
        assert result.evidence == ()
        assert result.omitted_kinds == ("traffic", "snapshot", "worker_summary")


def test_v2_failed_receipt_from_existing_publisher_is_valid_partial_input(tmp_path):
    path = tmp_path / "source.db"
    archive = RunDB(path)
    archive.initialize(RUN)
    settlement = SettlementStore(path)
    settlement.start(RUN, Criteria())
    saved = settlement.settle(RUN, "failed", "planner_error")
    archive.publish_summary(EngineRunResult(
        RUN, ObjectiveSpec("Read a local fixture", required_work={"review": ("intent-a",)}),
        RunLifecycleStatus.FAILED, EngineStopReason.PLANNER_ERROR, ExplorationState(run_id=RUN),
        settlement=saved,
    ))
    before = directory_snapshot(tmp_path)
    source = _read(path, RUN, 0)
    assert (source.decision_id, source.status, source.stop_reason) == (
        saved["id"], "failed", "planner_error",
    )
    assert source.required_work_ids == source.unfinished == ("review",)
    assert not source.evidence and source.omitted_kinds == ("traffic", "snapshot", "worker_summary")
    assert directory_snapshot(tmp_path) == before


@pytest.mark.parametrize("sql", [
    "DELETE FROM decisions",
    "UPDATE runs SET current='bad-current'",
    "UPDATE decisions SET body=json_set(body,'$.stop_reason','no_progress')",
    "UPDATE public_reports SET json=zeroblob(33554433)",
    "UPDATE public_reports SET meta=json_set(meta,'$.note','Terminal accounting summary')",
    """UPDATE public_reports SET json=CAST(json_set(
        json,'$.evidence_snapshots[0].run_id','foreign') AS BLOB)""",
    """UPDATE public_reports SET json=CAST(json_set(
        json,'$.evidence_snapshots[0].worker_run_id','foreign-worker') AS BLOB)""",
    """UPDATE public_reports SET json=CAST(json_set(
        json,'$.evidence_snapshots[0].worker_run_id','foreign-worker',
        '$.evidence_snapshots[0].intent_id','foreign-intent') AS BLOB)""",
    "UPDATE traffic_entries SET record_json='{}'",
    """UPDATE traffic_entries SET record_json=json_set(record_json,'$.worker_run_id','other')""",
    "CREATE TABLE private_notes(raw TEXT)",
])
def test_v2_rejects_misbound_or_oversized_selected_data(tmp_path, sql):
    path = tmp_path / "source.db"
    _v2_case(path)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(sql)
    _assert_invalid(path, RUN, 0)


def test_v2_unavailable_traffic_preserves_remaining_selected_evidence(tmp_path):
    path = tmp_path / "source.db"
    _v2_case(path)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("DELETE FROM traffic_entries")
    before = directory_snapshot(tmp_path)
    result = _read(path, RUN, 0)
    assert result.omitted_kinds == ("traffic",)
    assert [item.kind for item in result.evidence] == ["snapshot", "worker_summary"]
    assert directory_snapshot(tmp_path) == before


_ALLOWED = AssessmentScopePoint("a.example.test:443", "/requested")
_ORIGIN_ONLY = AssessmentScopePoint("a.example.test:443", "/other")
_REQUEST_ONLY = AssessmentScopePoint("b.example.test:443", "/requested")
_FILE = AssessmentScopePoint(None, "/fixture/log.txt")


def _approved_scope(candidate, revision, sha256):
    supply = json.loads(candidate.frozen_supply)
    first, second = supply["traffic"]["items"]
    snapshot_item, = supply["snapshot"]["items"]
    summary, = supply["worker_summary"]["items"]
    scopes = (
        ("traffic", first, {_ALLOWED}), ("traffic", second, {_ORIGIN_ONLY}),
        ("snapshot", snapshot_item, {_FILE}),
        ("worker_summary", summary, {_ALLOWED, _REQUEST_ONLY}),
    )
    return AssessmentSourceScope(
        candidate.run, revision, sha256, frozenset({_ALLOWED, _ORIGIN_ONLY, _FILE}),
        tuple(
            AssessmentEvidenceScope(kind, row["id"], row["worker_run_id"], row["sha256"],
                                    frozenset(points))
            for kind, row, points in scopes
        ),
    )


def _select(path, scope, requested):
    return select_assessment_source(
        path, run_id=scope.run_id, revision=scope.revision, expected_sha256=scope.snapshot_sha256,
        approved_scope=scope, requested_scope=requested,
    )


def test_scope_selection_from_frozen_approval_preserves_source_and_audit(approved, tmp_path):
    paths, first, _, second_id, request = approved
    fixture_supply = json.loads(first.frozen_supply)
    traffic, _ = fixture_supply["traffic"]["items"]
    snapshot_item, = fixture_supply["snapshot"]["items"]
    row, = [row for row in first.traffic_rows if row.transaction_id == traffic["id"]]
    expected_bytes = [_canonical(json.loads(row.record_json)), _canonical(snapshot_item["data"])]
    for copy_index, original in enumerate(paths):
        private = tmp_path / f"private-{copy_index}"
        private.mkdir(mode=0o700)
        public_before = directory_snapshot(original.parent)
        sha = _sha(public_before[original.name][0])
        fixed = []
        for revision in (0, 1):
            source_copy = freeze_assessment_source(
                original, private, key=str(revision), run_id=first.run, revision=revision,
                expected_sha256=sha,
            )
            fixed.append(source_copy)
        binding = audit.AssessmentInputBinding(
            "0", first.run, 0, sha, "fixture-operator", "fixture-grant", _sha(b"fixture scope"),
        )
        audit._record_assessment_input_audit(
            private, binding, phase="source_fixed", verify_operator_authority=lambda _: True,
        )
        restored = tmp_path / f"restored-{copy_index}"
        private.rename(restored)
        protected = [directory_snapshot(folder) for folder in sorted(restored.iterdir())]
        for revision, decision_id in ((0, first.decision_id), (1, second_id)):
            path = restored / fixed[revision].path.relative_to(private)
            scope = _approved_scope(first, revision, sha)
            result = _select(path, scope, frozenset({_ALLOWED, _REQUEST_ONLY, _FILE}))
            assert result.points == frozenset({_ALLOWED, _FILE})
            assert result.source.decision_id == decision_id
            assert result.source.omitted_kinds == ("snapshot",)
            assert [(entry.kind, entry.id) for entry in result.source.evidence] == [
                ("traffic", traffic["id"]), ("snapshot", snapshot_item["id"]),
            ]
            assert [(entry.data, entry.sha256) for entry in result.source.evidence] == [
                (data, _sha(data)) for data in expected_bytes
            ]
            assert all(request.nonce not in entry.data for entry in result.source.evidence)
        assert [directory_snapshot(folder) for folder in sorted(restored.iterdir())] == protected
        assert directory_snapshot(original.parent) == public_before


def test_scope_empty_intersection_is_empty_and_unknown_attribution_is_omitted(approved):
    copies, first, *_ = approved
    path = copies[0]
    before = directory_snapshot(path.parent)
    scope = _approved_scope(first, 0, _sha(before[path.name][0]))
    for requested in (frozenset(), frozenset({_REQUEST_ONLY})):
        empty = _select(path, scope, requested)
        assert not empty.points and not empty.source.evidence
        assert empty.source.omitted_kinds == ("snapshot",)
    no_approved_points = _select(path, replace(scope, points=frozenset()), frozenset({_ALLOWED}))
    assert not no_approved_points.points and not no_approved_points.source.evidence

    missing = replace(scope, evidence=scope.evidence[:-1])
    result = _select(path, missing, frozenset({_ALLOWED}))
    assert [(row.kind, row.id) for row in result.source.evidence] == [("traffic", "tx-1")]
    assert result.source.omitted_kinds == ("snapshot", "worker_summary")
    assert directory_snapshot(path.parent) == before


@pytest.mark.parametrize("damage", [
    "no-approved-scope", "no-request-scope", "run", "revision", "file-hash",
    "foreign-worker", "wrong-evidence-hash", "duplicate", "empty-binding", "unknown-key",
])
def test_scope_rejects_malformed_or_misbound_authority_even_with_empty_selection(approved, damage):
    copies, first, *_ = approved
    path = copies[0]
    before = directory_snapshot(path.parent)
    sha = _sha(before[path.name][0])
    scope = _approved_scope(first, 0, sha)
    requested = frozenset()
    row, *other = scope.evidence
    if damage == "no-approved-scope":
        scope = None
    elif damage == "no-request-scope":
        requested = None
    elif damage == "run":
        scope = replace(scope, run_id="other")
    elif damage == "revision":
        scope = replace(scope, revision=1)
    elif damage == "file-hash":
        scope = replace(scope, snapshot_sha256="b" * 64)
    elif damage == "duplicate":
        scope = replace(scope, evidence=(*scope.evidence, row))
    else:
        changes = {
            "foreign-worker": {"worker_run_id": "other"},
            "wrong-evidence-hash": {"sha256": "b" * 64},
            "empty-binding": {"points": frozenset()},
            "unknown-key": {"id": "other"},
        }
        scope = replace(scope, evidence=(replace(row, **changes[damage]), *other))
    with pytest.raises(AssessmentSourceError, match="^assessment_source_invalid$"):
        select_assessment_source(
            path, run_id=first.run, revision=0, expected_sha256=sha,
            approved_scope=scope, requested_scope=requested,
        )
    assert directory_snapshot(path.parent) == before


def test_scope_checks_fixed_v2_selected_revision_and_structural_damage(tmp_path):
    path = tmp_path / "source.db"
    first, _, traffic = _v2_case(path)
    _v2_case(path, revision=1, completed=False, explicit=True)
    fixed_traffic = _canonical(traffic)
    before = directory_snapshot(tmp_path)
    sha = _sha(before[path.name][0])
    scope = AssessmentSourceScope(
        RUN, 0, sha, frozenset({_ALLOWED}),
        (AssessmentEvidenceScope("traffic", "public-tx", "worker-a", _sha(fixed_traffic),
                                 frozenset({_ALLOWED})),),
    )
    result = _select(path, scope, frozenset({_ALLOWED}))
    assert (result.source.decision_id, result.source.unfinished) == (first["id"], ())
    entry, = result.source.evidence
    assert (entry.data, entry.sha256) == (fixed_traffic, _sha(fixed_traffic))
    assert result.source.omitted_kinds == ("traffic", "snapshot", "worker_summary")
    assert directory_snapshot(tmp_path) == before

    with closing(sqlite3.connect(path)) as db, db:
        db.execute("DELETE FROM decisions WHERE parent=''")
    damaged = directory_snapshot(tmp_path)
    scope = replace(scope, snapshot_sha256=_sha(damaged[path.name][0]))
    with pytest.raises(AssessmentSourceError, match="^assessment_source_invalid$"):
        _select(path, scope, frozenset())
    assert directory_snapshot(tmp_path) == damaged
