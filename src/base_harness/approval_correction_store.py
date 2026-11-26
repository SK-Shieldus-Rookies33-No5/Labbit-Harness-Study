"""Private preparation records for an approval operator downgrade."""

import re
from dataclasses import dataclass, field

from base_harness.approval_candidate import (
    ApprovalCandidateError,
    ApprovalPublicationCandidate,
    validate_approval_publication_candidate,
)
from base_harness.approval_candidate_store import (
    _ARTIFACTS,
    _decode_traffic,
    _encode_traffic,
    _payload_hash,
    _registered_run,
    _require_private_transaction,
)
from base_harness.approval_initialization import (
    ApprovalInitializationStore,
    _decode_publication,
    _directory,
    _inspect_owned_public,
    _owned_public_file,
    _publication_blobs,
    _PublicPathMismatch,
    _PublicPublicationConflict,
    _sidecars,
    _validate_candidate_traffic,
    _validate_correction_link,
)
from base_harness.approval_publication_reservation import _public_file_binding
from base_harness.errors import RevisionReadError
from base_harness.report.publication_markdown import validate_approval_correction_markdown
from base_harness.report.revision_view import _decode_json, _json_equal
from base_harness.settlement import canonical, digest
from base_harness.types import ObjectiveOutcome, objective_exit_code

_MISMATCH = "publication_projection_mismatch"
_CONTEXT = (
    "run", "request_id", "registration_event_id", "registration_generation", "subject", "nonce",
)
_LEGACY_PAYLOAD = (
    *_CONTEXT, "request_body", "request_sha256", "parent_revision", "parent_json",
    *_ARTIFACTS, "traffic_rows",
)
_PAYLOAD = (*_LEGACY_PAYLOAD, "parent_metadata", "parent_markdown")
_COLUMNS = (*_PAYLOAD, "payload_sha256")


@dataclass(frozen=True, slots=True, kw_only=True)
class ApprovalCorrectionRequest:
    run: str
    registration_event_id: str
    registration_generation: int
    subject: str = field(repr=False)
    request_id: str
    parent_decision_id: str
    kind: str
    note: str = field(repr=False)
    nonce: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class StoredApprovalCorrection:
    request: ApprovalCorrectionRequest
    request_sha256: str
    parent_json: bytes
    candidate: ApprovalPublicationCandidate


def _request_body(request):
    return canonical({
        "parent_decision_id": request.parent_decision_id,
        "correction_request_id": request.request_id,
        "kind": request.kind,
        "note": request.note,
    }).encode()


def _check_request(request):
    if (
        not all(isinstance(value, str) and value for value in (
            request.run, request.registration_event_id, request.subject, request.parent_decision_id,
        ))
        or type(request.registration_generation) is not int or request.registration_generation < 1
        or not isinstance(request.request_id, str)
        or re.fullmatch(r"[0-9a-f]{32}", request.request_id) is None
        or request.kind != "operator_downgrade"
        or not isinstance(request.note, str) or not request.note.strip()
        or not isinstance(request.nonce, bytes) or len(request.nonce) != 32
    ):
        raise ApprovalCandidateError("invalid_transition")
    try:
        if len(request.note.encode("utf-8")) > 4096:
            raise ApprovalCandidateError("invalid_transition")
    except UnicodeEncodeError as exc:
        raise ApprovalCandidateError("invalid_transition") from exc


def _validate_request_candidate(db, request, candidate):
    _check_request(request)
    validate_approval_publication_candidate(candidate)
    if (
        candidate.run != request.run or candidate.parent_id != request.parent_decision_id
        or candidate.previous_revision is None
        or _registered_run(
            db, request.run, request.registration_event_id, request.registration_generation,
        ) != (candidate.criteria, candidate.criteria_hash)
    ):
        raise ApprovalCandidateError(_MISMATCH)
    correction = _decode_json(candidate.decision_body)["correction"]
    if correction != {
        "kind": request.kind, "request_id": request.request_id,
        "note_sha256": digest(request.nonce + canonical(request.note).encode()),
    }:
        raise ApprovalCandidateError(_MISMATCH)


def _check_parent(request, candidate, parent_artifacts):
    parent_metadata, parent_json, parent_markdown = parent_artifacts
    try:
        old_meta, parent = _decode_publication(
            request.run, candidate.previous_revision, parent_metadata, parent_json, parent_markdown,
        )
        child = _decode_json(candidate.json_blob)
        if parent["settlement"]["objective_outcome"] != "achieved":
            raise ApprovalCandidateError("invalid_transition")
        if parent["run_id"] != request.run or parent["revision"] != candidate.previous_revision:
            raise _PublicPathMismatch
        _validate_correction_link(request.parent_decision_id, parent, child)
        expected_records = {
            key: record | {"revision": candidate.revision}
            for key, record in parent["work_records"].items()
        }
        expected = parent | {
            "revision": candidate.revision, "generated_at": child["generated_at"],
            "settlement": child["settlement"], "work_records": expected_records,
        }
        outcome = ObjectiveOutcome.INCOMPLETE
        if "objective_outcome" in parent:
            expected["objective_outcome"] = outcome.value
        if "exit_code" in parent:
            expected["exit_code"] = objective_exit_code(outcome)
        if isinstance(summary := parent.get("summary"), dict) and "objective_outcome" in summary:
            expected["summary"] = summary | {"objective_outcome": outcome.value}
        if not _json_equal(child, expected):
            raise _PublicPathMismatch
        metadata = _decode_json(candidate.metadata)
        # The shared candidate validator already binds these values to the actual blobs.
        changed = ("revision", "decision_id", "created_at", "json_sha256", "markdown_sha256")
        if not re.fullmatch(r"[0-9TZ +:.,-]+", metadata["created_at"]) or not _json_equal(
            metadata, old_meta | {key: metadata[key] for key in changed},
        ):
            raise ApprovalCandidateError("publication_metadata_invalid")
    except (RevisionReadError, _PublicPathMismatch, KeyError, TypeError, AttributeError,
            RecursionError) as exc:
        raise ApprovalCandidateError(_MISMATCH) from exc
    try:
        validate_approval_correction_markdown(
            parent_markdown, candidate.markdown_blob, child["settlement"], candidate.revision,
            metadata["created_at"],
        )
    except ValueError as exc:
        raise ApprovalCandidateError("publication_markdown_invalid") from exc


def _read_parent(store, db, candidate, *, legacy_json=None):
    def read(published):
        head, decision = published.execute(
            "SELECT archive.head,runs.current FROM main.archive JOIN main.runs USING (run)",
        ).fetchone()
        revision = candidate.previous_revision
        if legacy_json is None and (head, decision) != (revision, candidate.parent_id):
            raise _PublicPublicationConflict
        if revision > head:
            raise _PublicPublicationConflict
        artifacts = _publication_blobs(published, revision)
        _, parent_json, _ = artifacts
        if legacy_json is not None and parent_json != legacy_json:
            raise _PublicPublicationConflict
        if _decode_json(parent_json)["settlement"]["objective_outcome"] == "achieved":
            _validate_candidate_traffic(published, candidate)
        return artifacts

    try:
        path, file_id, token = _public_file_binding(store, db, candidate.run)
        with (
            _directory(path.parent, public=True) as directory,
            _owned_public_file(directory, path, file_id, token) as fd,
            _inspect_owned_public(
                directory, path, fd, token, _sidecars(directory, path.name),
                candidate.run, candidate.criteria, candidate.criteria_hash,
                defer_published=True, read_published=read,
            ) as (artifacts, _, _),
        ):
            if not isinstance(artifacts, tuple):
                raise _PublicPublicationConflict
    except _PublicPathMismatch as exc:
        raise ApprovalCandidateError(exc.code) from exc
    return artifacts


def restore_approval_correction_candidate(db, run, request_id) -> StoredApprovalCorrection | None:
    """Read a prepared correction and revalidate its stored inputs, without a public DB."""
    loaded = _load_correction(db, run, request_id)
    if loaded is None:
        return None
    stored, artifacts, _ = loaded
    if artifacts is None:
        raise ApprovalCandidateError(_MISMATCH)
    return stored


def _load_correction(db, run, request_id):
    _require_private_transaction(db)
    row = db.execute(
        f"SELECT {', '.join(_COLUMNS)} FROM main.approval_corrections WHERE run=? AND request_id=?",
        (run, request_id),
    ).fetchone()
    if row is None:
        return None
    values = dict(zip(_COLUMNS, row, strict=True))
    body, request_hash = values["request_body"], values["request_sha256"]
    parent_metadata, parent_markdown = values["parent_metadata"], values["parent_markdown"]
    if (parent_metadata is None) != (parent_markdown is None):
        raise ApprovalCandidateError(_MISMATCH)
    legacy = parent_metadata is None
    fields = _LEGACY_PAYLOAD if legacy else _PAYLOAD
    if _payload_hash(values, fields) != values["payload_sha256"] or digest(body) != request_hash:
        raise ApprovalCandidateError(_MISMATCH)
    try:
        document = _decode_json(body)
        request = ApprovalCorrectionRequest(
            **{key: values[key] for key in _CONTEXT},
            parent_decision_id=document["parent_decision_id"], kind=document["kind"],
            note=document["note"],
        )
        if body != _request_body(request):
            raise ApprovalCandidateError(_MISMATCH)
        candidate = ApprovalPublicationCandidate(
            run=run, revision=values["parent_revision"] + 1,
            previous_revision=values["parent_revision"], parent_id=request.parent_decision_id,
            traffic_rows=_decode_traffic(values["traffic_rows"]),
            **{key: values[key] for key in _ARTIFACTS},
        )
    except (RevisionReadError, KeyError, TypeError, ValueError) as exc:
        raise ApprovalCandidateError(_MISMATCH) from exc
    _validate_request_candidate(db, request, candidate)
    parent_json = values["parent_json"]
    artifacts = None if legacy else (parent_metadata, parent_json, parent_markdown)
    if artifacts is not None:
        _check_parent(request, candidate, artifacts)
    stored = StoredApprovalCorrection(request, request_hash, parent_json, candidate)
    return stored, artifacts, values


def store_approval_correction_candidate(
    store: ApprovalInitializationStore, db, request: ApprovalCorrectionRequest,
    candidate: ApprovalPublicationCandidate,
) -> StoredApprovalCorrection:
    """Prepare a correction in the caller's active private write transaction.

    The caller verifies the authenticated operator, current role and authoritative
    settlement inputs. It supplies the fixed request nonce and rendered bytes
    and owns commit/rollback. This row neither reserves nor publishes a revision.
    """
    loaded = _load_correction(db, request.run, request.request_id)
    if loaded is not None:
        existing, artifacts, values = loaded
        if (existing.request, existing.candidate) != (request, candidate):
            raise ApprovalCandidateError("decision_conflict")
        if artifacts is None:
            artifacts = _read_parent(store, db, candidate, legacy_json=existing.parent_json)
            _check_parent(request, candidate, artifacts)
            values.update(parent_metadata=artifacts[0], parent_markdown=artifacts[2])
            db.execute(
                "UPDATE main.approval_corrections "
                "SET parent_metadata=?,parent_markdown=?,payload_sha256=? "
                "WHERE run=? AND request_id=?",
                (artifacts[0], artifacts[2], _payload_hash(values, _PAYLOAD), request.run,
                 request.request_id),
            )
        return existing
    _validate_request_candidate(db, request, candidate)
    artifacts = _read_parent(store, db, candidate)
    _check_parent(request, candidate, artifacts)
    parent_metadata, parent_json, parent_markdown = artifacts
    body = _request_body(request)
    request_hash = digest(body)
    values = {
        **{key: getattr(request, key) for key in _CONTEXT},
        **{key: getattr(candidate, key) for key in _ARTIFACTS},
        "request_body": body, "request_sha256": request_hash, "parent_json": parent_json,
        "parent_revision": candidate.previous_revision,
        "traffic_rows": _encode_traffic(candidate.traffic_rows),
        "parent_metadata": parent_metadata, "parent_markdown": parent_markdown,
    }
    values["payload_sha256"] = _payload_hash(values, _PAYLOAD)
    db.execute(
        f"INSERT INTO main.approval_corrections ({', '.join(_COLUMNS)}) "
        f"VALUES ({', '.join('?' for _ in _COLUMNS)})", tuple(values[key] for key in _COLUMNS),
    )
    return StoredApprovalCorrection(request, request_hash, parent_json, candidate)
