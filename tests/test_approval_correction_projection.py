import json
import sqlite3
from contextlib import closing
from dataclasses import replace

import pytest
from test_approval_candidate import _entries, _raw, _sha
from test_approval_correction_store import _correct, _prepared
from test_approval_publication_confirmation import _publish

from base_harness import approval_correction_store as corrections
from base_harness.approval_candidate import ApprovalCandidateError
from base_harness.approval_candidate_store import _payload_hash
from base_harness.approval_correction_store import (
    restore_approval_correction_candidate,
    store_approval_correction_candidate,
)

_JSON = "publication_projection_mismatch"
_MARKDOWN = "publication_markdown_invalid"
_METADATA = "publication_metadata_invalid"


def _artifacts(candidate, *, document=None, markdown=None, metadata=None, escaped=False):
    original = json.loads(candidate.metadata)
    original.update(metadata or {})
    if document is not None:
        raw = json.dumps(document, ensure_ascii=escaped, indent=2).encode() + b"\n"
        candidate = replace(candidate, json_blob=raw)
    if markdown is not None:
        candidate = replace(candidate, markdown_blob=markdown)
    original.update(
        json_sha256=_sha(candidate.json_blob), markdown_sha256=_sha(candidate.markdown_blob),
    )
    return replace(candidate, metadata=_raw(original))


def _leak(candidate, note, channel):
    private = note.strip()
    if channel.startswith("json"):
        document = json.loads(candidate.json_blob)
        document["extension"] = {"text": private}
        return _artifacts(candidate, document=document, escaped=channel.endswith("ascii"))
    if channel == "metadata":
        return _artifacts(candidate, metadata={"diagnostic": {"private": private}})
    if channel == "timestamp":
        document = json.loads(candidate.json_blob)
        date = "2026-11-27" + private + "00:00:00Z"
        document["generated_at"] = date
        return _artifacts(candidate, document=document, metadata={"created_at": date})
    if channel == "markdown-html":
        private = "".join(f"&#{ord(char)};" for char in private)
    raw = private.encode()
    if channel == "markdown-body":
        markdown = candidate.markdown_blob.replace(
            "## 공개 근거\r\n".encode(), "## 공개 근거\r\n".encode() + raw + b"\r\n",
        )
    else:
        markdown = candidate.markdown_blob + b"\r\n<!-- " + raw + b" -->\r\n"
    return _artifacts(candidate, markdown=markdown)


@pytest.mark.parametrize(("channel", "code"), [
    ("json-utf8", _JSON), ("json-ascii", _JSON), ("metadata", _METADATA),
    ("markdown-body", _MARKDOWN), ("markdown-html", _MARKDOWN), ("timestamp", _METADATA),
])
def test_correction_rejects_rehashed_leak_from_private_note(tmp_path, channel, code):
    store, private, public, initial, request, candidate = _prepared(tmp_path)
    if channel == "timestamp":
        request = replace(request, note="가")
        candidate = _correct(initial.candidate, request)
    leak = _leak(candidate, request.note, channel)
    before = _entries(private.parent), _entries(public)
    with store._transaction() as db:
        with pytest.raises(ApprovalCandidateError, match=f"^{code}$"):
            store_approval_correction_candidate(store, db, request, leak)
        assert restore_approval_correction_candidate(db, request.run, request.request_id) is None
    assert (_entries(private.parent), _entries(public)) == before


@pytest.mark.parametrize("note", ["a", "이전에 공개된 한 줄"])
def test_correction_preserves_public_parent_extensions_and_supported_encoding(tmp_path, note):
    store, _, public, initial, request, _ = _prepared(tmp_path)
    parent = initial.candidate
    document = json.loads(parent.json_blob)
    document.update(
        objective_outcome="achieved", exit_code=0, summary={"objective_outcome": "achieved"},
        extension={"display": note},
    )
    old_markdown = parent.markdown_blob + note.encode() + b"\r\n"
    parent = _artifacts(
        parent, document=document, markdown=old_markdown, metadata={"public_label": note},
    )
    with closing(sqlite3.connect(public / "run.sqlite3")) as db, db:
        db.execute(
            "UPDATE public_reports SET json=?,markdown=?,meta=?",
            (parent.json_blob, parent.markdown_blob, parent.metadata.decode()),
        )
    request = replace(request, note=note)
    candidate = _correct(parent, request)
    child = json.loads(candidate.json_blob)
    child.update(
        objective_outcome="incomplete", exit_code=2, summary={"objective_outcome": "incomplete"},
    )
    decision = child["settlement"]["correction"]
    heading = f"## 운영자 정정 · {candidate.revision}\n".encode()
    head = candidate.markdown_blob.replace(b"\r\n", b"\n").split(heading, 1)[0]
    markdown = head + note.encode() + b"\n\n" + heading + (
        f"- 정정 종류: `{decision['kind']}`\n"
        f"- 요청 ID: `{decision['request_id']}`\n"
        f"- 메모 해시: `{decision['note_sha256']}`\n"
    ).encode()
    candidate = _artifacts(
        candidate, document=child, markdown=markdown, metadata={"public_label": note}, escaped=True,
    )
    with store._transaction() as db:
        record = store_approval_correction_candidate(store, db, request, candidate)
        assert restore_approval_correction_candidate(db, request.run, request.request_id) == record
    assert record.candidate == candidate


def _model_legacy_row(private, candidate):
    # Model a v10 candidate with a consistent old payload checksum.
    with closing(sqlite3.connect(private)) as db, db:
        keys = corrections._LEGACY_PAYLOAD
        values = dict(zip(
            keys, db.execute(f"SELECT {', '.join(keys)} FROM approval_corrections").fetchone(),
            strict=True,
        ))
        values.update(json_blob=candidate.json_blob, markdown_blob=candidate.markdown_blob,
                      metadata=candidate.metadata)
        db.execute(
            "UPDATE approval_corrections "
            "SET json_blob=?,markdown_blob=?,metadata=?,payload_sha256=?",
            (candidate.json_blob, candidate.markdown_blob, candidate.metadata,
             _payload_hash(values, keys)),
        )
        db.execute("DROP TABLE approval_correction_request_audit")
        db.execute("DROP TABLE approval_correction_recoveries")
        db.execute("DROP TABLE approval_correction_reservations")
        db.execute("ALTER TABLE approval_corrections DROP COLUMN parent_metadata")
        db.execute("ALTER TABLE approval_corrections DROP COLUMN parent_markdown")
        db.execute("PRAGMA user_version=10")


def test_restore_revalidates_a_self_consistent_saved_candidate(tmp_path):
    store, private, public, _, request, candidate = _prepared(tmp_path)
    with store._transaction() as db:
        store_approval_correction_candidate(store, db, request, candidate)
    leaked = _leak(candidate, request.note, "markdown-html")
    with closing(sqlite3.connect(private)) as db, db:
        keys = corrections._PAYLOAD
        values = dict(zip(
            keys, db.execute(f"SELECT {', '.join(keys)} FROM approval_corrections").fetchone(),
            strict=True,
        ))
        values.update(markdown_blob=leaked.markdown_blob, metadata=leaked.metadata)
        db.execute(
            "UPDATE approval_corrections SET markdown_blob=?,metadata=?,payload_sha256=?",
            (leaked.markdown_blob, leaked.metadata, _payload_hash(values, keys)),
        )
    before = _entries(private.parent), _entries(public)
    with store._transaction() as db:
        with pytest.raises(ApprovalCandidateError, match=f"^{_MARKDOWN}$"):
            restore_approval_correction_candidate(db, request.run, request.request_id)
        with pytest.raises(ApprovalCandidateError, match=f"^{_MARKDOWN}$"):
            store_approval_correction_candidate(store, db, request, leaked)
    assert (_entries(private.parent), _entries(public)) == before


@pytest.mark.parametrize("channel", [None, "json-ascii", "markdown-body", "metadata"])
def test_legacy_correction_requires_verifiable_parent_and_preserves_rejected_row(tmp_path, channel):
    store, private, public, _, request, candidate = _prepared(tmp_path)
    with store._transaction() as db:
        store_approval_correction_candidate(store, db, request, candidate)
    historical = _leak(candidate, request.note, channel) if channel else candidate
    _model_legacy_row(private, historical)
    if not channel:
        # Historical provenance can still be checked after the parent ceases to be the head.
        with closing(sqlite3.connect(public / "run.sqlite3")) as db, db:
            _publish(db, candidate)
    public_before = _entries(public)
    with store._transaction() as db, pytest.raises(ApprovalCandidateError, match=f"^{_JSON}$"):
        restore_approval_correction_candidate(db, request.run, request.request_id)
    before = _entries(private.parent)
    with store._transaction() as db:
        if channel:
            code = {"json-ascii": _JSON, "markdown-body": _MARKDOWN, "metadata": _METADATA}[channel]
            with pytest.raises(ApprovalCandidateError, match=f"^{code}$"):
                store_approval_correction_candidate(store, db, request, historical)
        else:
            restored = store_approval_correction_candidate(store, db, request, historical)
            assert restored.candidate == historical
            assert restore_approval_correction_candidate(
                db, request.run, request.request_id,
            ) == restored
    if channel:
        assert _entries(private.parent) == before
    assert _entries(public) == public_before
