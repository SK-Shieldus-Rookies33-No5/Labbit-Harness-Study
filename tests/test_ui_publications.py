"""Publication registration and detail must agree on a detached archive."""

import json
import sqlite3
from contextlib import closing

import pytest

from base_harness.run_db import NAME
from base_harness.ui_jobs import UiJobApiError
from tests.test_ui_existing_jobs import (
    _publish_v2_revision,
    _register_snapshot_run,
    _snapshot_archive,
    _snapshot_service,
)

_RUN = "registered-run"


@pytest.fixture
def publications(tmp_path):
    archive = _snapshot_archive(tmp_path / "source", _RUN)
    expected = [
        _publish_v2_revision(archive.path, run_id=_RUN, revision=i, markdown_body=f"본문 {i}")
        for i in (0, 1)
    ]
    # Seed distinct public references before detaching. Keep the original input bytes.
    with closing(sqlite3.connect(archive.path)) as db, db:
        for i, (body, markdown) in enumerate(expected):
            report = json.loads(body)
            report["evidence_snapshots"] = [
                {"run_id": _RUN, "snapshot_id": f"s{i}", "transaction_id": f"tx{i}"}
            ]
            payload = json.dumps(report, ensure_ascii=False).encode()
            db.execute(
                "UPDATE public_reports SET json=?, meta=json_set(meta, "
                "'$.evidence_snapshots_count',1,'$.added_snapshot_ids',json_array(?)) "
                "WHERE revision=?",
                (payload, f"s{i}", i),
            )
            expected[i] = payload, markdown
    dest = tmp_path / "copy" / _RUN
    dest.mkdir(parents=True)
    archive.backup(dest / NAME)
    with closing(_snapshot_service(dest.parent)) as service:
        _register_snapshot_run(service, _RUN, dest)
        yield service, dest / NAME, expected


def test_registered_revisions_and_request_boundaries(publications):
    service, _, expected = publications
    listing = service.list_report_revisions("alice", _RUN)
    assert [(r["revision"], r["registered"]) for r in listing["revisions"]] == [
        (1, True),
        (0, True),
    ]
    for revision, (body, md) in enumerate(expected):
        payload = service.get_published_report("alice", _RUN, revision, "json")[0]
        assert payload == body
        assert json.loads(payload)["evidence_snapshots"] == [
            {"run_id": _RUN, "snapshot_id": f"s{revision}", "transaction_id": f"tx{revision}"}
        ]
        assert service.get_published_report("alice", _RUN, revision, "markdown")[0] == md
    for rev, status, code in (
        (2, 404, "revision_not_found"),
        (True, 400, "invalid_query_param"),
        (0.0, 400, "invalid_query_param"),
        ("1", 400, "invalid_query_param"),
    ):
        with pytest.raises(UiJobApiError) as err:
            service.get_published_report("alice", _RUN, rev, "json")
        assert (err.value.status, err.value.code) == (status, code)


@pytest.mark.parametrize(
    ("mutation", "expected"),
    [
        ("UPDATE archive SET head=0", (422, "revision_unreadable")),
        ("DELETE FROM public_reports WHERE revision=1", (422, "revision_unreadable")),
        ("UPDATE public_reports SET meta='[]'", (422, "revision_unreadable")),
        ("UPDATE public_reports SET meta='{'", (422, "revision_unreadable")),
        (
            "UPDATE public_reports SET meta=json_set(meta,'$.revision',json('true')) "
            "WHERE revision=1",
            (409, "revision_identity_mismatch"),
        ),
    ],
)
def test_bad_registration_is_not_an_unpublished_revision(publications, mutation, expected):
    service, path, _ = publications
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(mutation)
    for read, args in (
        (service.list_report_revisions, ()),
        (service.get_published_report, (1, "json")),
        (service.get_published_report, (1, "markdown")),
    ):
        with pytest.raises(UiJobApiError) as err:
            read("alice", _RUN, *args)
        assert (err.value.status, err.value.code) == expected
