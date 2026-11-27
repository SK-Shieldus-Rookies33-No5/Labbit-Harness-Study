"""Read-only attachment contracts for detached approval-workflow publications."""

import hashlib
import json
import sqlite3
from contextlib import ExitStack, closing

import httpx
import pytest
from test_approval_publication_roundtrip import _build_public_copies
from test_approval_revision_view import _fixed_item_candidate
from test_artex_published_report import portable_reader
from test_read_runs import NODE, audit_codes, read_service, request, snapshot, web_service

from base_harness.server import ServerConfig


def _move_into_root(copy, root, run_id):
    folder = root / run_id
    folder.mkdir(parents=True)
    return copy.rename(folder / "run.sqlite3")


def _decoded_json_contains(value, marker):
    if isinstance(value, dict):
        return any(
            marker in key or _decoded_json_contains(item, marker) for key, item in value.items()
        )
    if isinstance(value, list):
        return any(_decoded_json_contains(item, marker) for item in value)
    return isinstance(value, str) and marker in value


@pytest.mark.parametrize(
    "gateway",
    [
        False,
        pytest.param(
            True,
            marks=pytest.mark.skipif(
                NODE is None,
                reason="Node.js is required for the gateway",
            ),
        ),
    ],
)
def test_approval_attachments_match_frozen_bytes(tmp_path, gateway):
    copies, initial, correction, private = _build_public_copies(tmp_path)
    for index, copy in enumerate(copies):
        root = tmp_path / f"reader-{index}"
        if index == 0:
            _move_into_root(copy, root, initial.run)
            mount_args = ()
        else:
            root.mkdir()
            mount_args = ("--mount", str(copy))
        before = snapshot(tmp_path)
        with ExitStack() as stack:
            api, backend = stack.enter_context(read_service(root, *mount_args))
            origin, listener = stack.enter_context(web_service(api)) if gateway else (api, backend)
            prefix = "/api" if gateway else ""
            path = f"{prefix}/runs/{initial.run}/report/revisions"
            with httpx.Client(base_url=origin, trust_env=False) as client:
                for candidate in (initial, correction):
                    for fmt, mime, suffix, expected in (
                        ("json", "application/json", "json", candidate.json_blob),
                        ("markdown", "text/markdown", "md", candidate.markdown_blob),
                    ):
                        resource = f"{path}/{candidate.revision}/published/{fmt}"
                        response = client.get(resource)
                        assert response.status_code == 200, response.text
                        assert response.content == expected
                        assert response.headers["content-type"] == f"{mime}; charset=utf-8"
                        filename = f"{initial.run}.rev-{candidate.revision:04d}.{suffix}"
                        assert response.headers["content-disposition"] == (
                            f'attachment; filename="{filename}"'
                        )
                        assert response.headers["content-length"] == str(len(expected))
                        assert response.headers["x-content-type-options"] == "nosniff"
                        assert response.headers["cache-control"] == "no-store"
                        for secret in (
                            private.note.strip().encode(),
                            private.nonce,
                            private.subject.encode(),
                        ):
                            assert secret not in response.content
                            if fmt == "json":
                                assert not _decoded_json_contains(response.json(), secret.decode())

                missing = client.get(f"{path}/9/published/json")
                assert missing.status_code == 404
                assert missing.json()["error"]["code"] == "revision_not_found"

            endpoint = f"{path}/0/published/json"
            for method, target, options, status, code in (
                ("POST", endpoint, {"body": b"{}"}, 405, "method_not_allowed"),
                ("GET", endpoint, {"hosts": ["invalid.example"]}, 403, "invalid_host"),
                ("GET", endpoint + "?format=json", {}, 400, "invalid_query_param"),
                ("GET", f"{path}/00/published/json", {}, 404, "not_found"),
                ("GET", f"{path}/%30/published/json", {}, 404, "not_found"),
                ("GET", f"{path}/0/exports/json", {}, 404, "not_found"),
                ("GET", f"{path}/0/published/zip", {}, 404, "not_found"),
            ):
                received, body = request(origin, method, target, **options)
                assert received == status
                assert json.loads(body)["error"]["code"] == code
        assert audit_codes(listener) >= {
            "method_not_allowed",
            "invalid_host",
            "invalid_query_param",
            "not_found",
        }
        assert snapshot(tmp_path) == before


def test_portable_reader_verifies_approval_head_and_attachments(tmp_path):
    copies, initial, correction, _ = _build_public_copies(tmp_path)
    root = tmp_path / "reader"
    root.mkdir()
    database = _move_into_root(copies[0], root, initial.run)
    path = f"/runs/{initial.run}/report/revisions"
    before = snapshot(tmp_path)
    with portable_reader(root) as (api, _), httpx.Client(base_url=api, trust_env=False) as client:
        listing = client.get(path).json()
        assert listing["latest_only"] is True
        assert [row["revision"] for row in listing["revisions"]] == [correction.revision]
        formats = {"json": correction.json_blob, "markdown": correction.markdown_blob}
        for fmt, expected in formats.items():
            response = client.get(f"{path}/{correction.revision}/published/{fmt}")
            assert response.status_code == 200, response.text
            assert response.content == expected
    assert snapshot(tmp_path) == before

    with closing(sqlite3.connect(database)) as db, db:
        db.execute("UPDATE archive SET head=NULL")
        db.execute("DELETE FROM public_reports")
    before = snapshot(tmp_path)
    with portable_reader(root) as (api, _), httpx.Client(base_url=api, trust_env=False) as client:
        for suffix in ("", "/1/published/json", "/1/published/markdown"):
            response = client.get(path + suffix)
            assert response.status_code == 422
            assert response.json()["error"]["code"] == "revision_unreadable"
    assert snapshot(tmp_path) == before

    with closing(sqlite3.connect(database)) as db, db:
        db.execute("UPDATE runs SET current=NULL, cutoff=NULL")
        db.execute("DELETE FROM decisions")
    with portable_reader(root) as (api, _), httpx.Client(base_url=api, trust_env=False) as client:
        response = client.get(path)
        assert response.status_code == 200
        assert response.json() == {"run_id": initial.run, "latest_only": True, "revisions": []}


@pytest.mark.parametrize(
    ("damage", "fmt", "status", "code"),
    [
        ("hash", "json", 422, "revision_unreadable"),
        ("private_table", "json", 422, "revision_unreadable"),
        ("credential", "json", 500, "invalid_export"),
        ("credential", "markdown", 500, "invalid_export"),
        ("private_report_field", "json", 500, "invalid_export"),
        ("private_note", "json", 422, "revision_unreadable"),
        ("private_note", "markdown", 500, "invalid_export"),
        ("oversized", "json", 413, "export_too_large"),
        ("oversized", "markdown", 413, "export_too_large"),
    ],
)
def test_approval_attachments_reject_invalid_or_private_publications(
    tmp_path,
    damage,
    fmt,
    status,
    code,
):
    (copy, _), initial, correction, private = _build_public_copies(tmp_path)
    root = tmp_path / "reader"
    archive = _move_into_root(copy, root, initial.run)
    # Initial Markdown goes through redaction independently of the correction footer check.
    candidate = initial if (damage, fmt) == ("credential", "markdown") else correction
    revision = candidate.revision
    marker = private.note.strip().encode()
    with closing(sqlite3.connect(archive)) as db, db:
        if damage == "private_table":
            db.execute("CREATE TABLE private_notes (body BLOB)")
            db.execute("INSERT INTO private_notes VALUES (?)", (marker,))
        else:
            blob = getattr(candidate, f"{fmt}_blob")
            metadata = json.loads(candidate.metadata)
            if damage == "hash":
                blob += b" "
            elif damage == "credential":
                if fmt == "json":
                    blob = json.dumps(json.loads(blob) | {"api_key": "fixture-secret"}).encode()
                else:
                    blob += b"Authorization: Bearer fixture-secret\r\n"
                marker = b"fixture-secret"
            elif damage == "private_report_field":
                blob = json.dumps(json.loads(blob) | {"note": private.note.strip()}).encode()
            elif damage == "private_note":
                if fmt == "json":
                    document = json.loads(blob)
                    decision = document["settlement"]
                    decision["correction"]["note"] = private.note.strip()
                    # Match the stored decision as well so a hash or embedding mismatch
                    # cannot hide an omission of the private-field guard.
                    db.execute(
                        "UPDATE decisions SET body=? WHERE id=?",
                        (json.dumps(decision), candidate.decision_id),
                    )
                    blob = json.dumps(document).encode()
                else:
                    blob += marker + b"\r\n"
            elif damage == "oversized":
                blob = blob.ljust(ServerConfig().max_export_bytes + 1, b" ")
            if damage != "hash":
                metadata[f"{fmt}_sha256"] = hashlib.sha256(blob).hexdigest()
            db.execute(
                f"UPDATE public_reports SET {fmt}=?, meta=? WHERE revision=?",
                (blob, json.dumps(metadata), revision),
            )
    before = snapshot(tmp_path)
    with read_service(root) as (api, _):
        path = f"{api}/runs/{initial.run}/report/revisions/{revision}/published/{fmt}"
        response = httpx.get(path, trust_env=False)
        assert response.status_code == status, response.text
        error = response.json()
        assert error["error"]["code"] == code
        assert not _decoded_json_contains(error, marker.decode())
        assert "content-disposition" not in response.headers
        assert marker not in response.content
    assert snapshot(tmp_path) == before


@pytest.mark.parametrize("location", ["report", "settlement", "work_item", "summary"])
def test_initial_approval_attachments_reject_rehashed_private_fields(tmp_path, location):
    candidate, _, _ = _fixed_item_candidate()
    (copy, _), initial, correction, private = _build_public_copies(tmp_path, candidate)
    root = tmp_path / "reader"
    path = _move_into_root(copy, root, initial.run)
    endpoint = f"/runs/{initial.run}/report/revisions"
    marker = private.note.strip()
    before = snapshot(tmp_path)
    with read_service(root) as (api, _), httpx.Client(base_url=api, trust_env=False) as client:
        for publication in (initial, correction):
            response = client.get(f"{endpoint}/{publication.revision}/published/json")
            assert response.status_code == 200
            assert response.content == publication.json_blob
            assert not _decoded_json_contains(response.json(), marker)
    assert snapshot(tmp_path) == before

    # Keep both report hashes and embedded decision bodies consistent. For the correction,
    # inherit the same injected field so that inheritance alone cannot detect it.
    with closing(sqlite3.connect(path)) as db, db:
        for publication in (initial, correction):
            document = json.loads(publication.json_blob)
            targets = {
                "report": document,
                "settlement": document["settlement"],
                "work_item": document["settlement"]["work_items"][0],
            }
            if location == "summary":
                targets[location] = document["summary"] = {
                    "objective_outcome": document["settlement"]["objective_outcome"],
                }
            targets[location]["note"] = marker
            payload = json.dumps(document, ensure_ascii=True).encode()
            assert marker.encode() not in payload
            assert _decoded_json_contains(json.loads(payload), marker)
            db.execute(
                "UPDATE public_reports SET json=?,meta=json_set(meta,'$.json_sha256',?) "
                "WHERE revision=?",
                (payload, hashlib.sha256(payload).hexdigest(), publication.revision),
            )
            db.execute(
                "UPDATE decisions SET body=? WHERE id=?",
                (json.dumps(document["settlement"]), publication.decision_id),
            )
    before = snapshot(tmp_path)
    with read_service(root) as (api, _), httpx.Client(base_url=api, trust_env=False) as client:
        for revision in (0, 1):
            for fmt in ("json", "markdown"):
                response = client.get(f"{endpoint}/{revision}/published/{fmt}")
                error = response.json()
                assert not _decoded_json_contains(error, marker)
                assert response.status_code == 500
                assert error["error"]["code"] == "invalid_export"
                assert "content-disposition" not in response.headers
    assert snapshot(tmp_path) == before


def test_approval_attachment_preserves_known_public_outcome_mirrors(tmp_path):
    (copy, _), initial, correction, _ = _build_public_copies(tmp_path)
    root = tmp_path / "reader"
    path = _move_into_root(copy, root, initial.run)
    expected = {}
    with closing(sqlite3.connect(path)) as db, db:
        for publication, outcome, exit_code in (
            (initial, "achieved", 0),
            (correction, "incomplete", 2),
        ):
            document = json.loads(publication.json_blob)
            document.update(
                status="completed",
                stop_reason="planner_completed",
                objective_outcome=outcome,
                exit_code=exit_code,
                summary={"objective_outcome": outcome},
            )
            payload = json.dumps(document, ensure_ascii=False, indent=1).encode() + b"\r\n"
            expected[publication.revision] = payload
            db.execute(
                "UPDATE public_reports SET json=?,meta=json_set(meta,'$.json_sha256',?) "
                "WHERE revision=?",
                (payload, hashlib.sha256(payload).hexdigest(), publication.revision),
            )
    before = snapshot(tmp_path)
    with read_service(root) as (api, _), httpx.Client(base_url=api, trust_env=False) as client:
        for revision, payload in expected.items():
            response = client.get(f"/runs/{initial.run}/report/revisions/{revision}/published/json")
            assert response.status_code == 200
            assert response.content == payload
    assert snapshot(tmp_path) == before


@pytest.mark.parametrize("damaged_revision", [0, 1])
def test_approval_attachment_integrity_depends_on_selected_revision_and_ancestors(
    tmp_path,
    damaged_revision,
):
    (copy, _), initial, correction, _ = _build_public_copies(tmp_path)
    root = tmp_path / "reader"
    path = _move_into_root(copy, root, initial.run)
    publications = (initial, correction)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            "UPDATE public_reports SET markdown=? WHERE revision=?",
            (publications[damaged_revision].markdown_blob + b" ", damaged_revision),
        )
    before = snapshot(tmp_path)
    with read_service(root) as (api, _), httpx.Client(base_url=api, trust_env=False) as client:
        for publication in publications:
            for fmt in ("json", "markdown"):
                response = client.get(
                    f"/runs/{initial.run}/report/revisions/{publication.revision}/published/{fmt}"
                )
                if publication.revision < damaged_revision:
                    assert response.status_code == 200
                    assert response.content == getattr(publication, f"{fmt}_blob")
                else:
                    assert response.status_code == 422
                    assert response.json()["error"]["code"] == "revision_unreadable"
                    assert "content-disposition" not in response.headers
    assert snapshot(tmp_path) == before
