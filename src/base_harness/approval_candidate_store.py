"""Persist an initial approval candidate inside the caller's private transaction."""

from dataclasses import asdict, dataclass

from base_harness.approval_candidate import (
    ApprovalCandidateError,
    ApprovalCandidateTrafficRow,
    ApprovalPublicationCandidate,
    validate_approval_publication_candidate,
)
from base_harness.approval_initialization import (
    _APPLICATION_ID,
    _PRIVATE_VERSION,
    ApprovalInitializationStore,
    _sha256_text,
)
from base_harness.errors import RevisionReadError
from base_harness.report.revision_view import _decode_json
from base_harness.settlement import canonical, digest, identity
from base_harness.traffic.store import APPROVAL_WORKFLOW_VERSION

_MISMATCH = "publication_projection_mismatch"
_CONTEXT = (
    "run", "registration_event_id", "registration_generation", "event_id", "state_version",
    "input_sha256", "renderer_version",
)
_ARTIFACTS = (
    "cutoff", "decision_id", "criteria", "criteria_hash", "frozen_supply",
    "decision_body", "metadata", "json_blob", "markdown_blob",
)
_COLUMNS = (*_CONTEXT, *_ARTIFACTS, "traffic_rows", "preparation_id", "payload_sha256")
_SELECT = f"SELECT {', '.join(_COLUMNS)} FROM main.approval_candidates WHERE run=?"
_INSERT = (
    f"INSERT INTO main.approval_candidates ({', '.join(_COLUMNS)}) "
    f"VALUES ({', '.join('?' for _ in _COLUMNS)})"
)


@dataclass(frozen=True, slots=True, kw_only=True)
class ApprovalCandidatePreparation:
    """Inputs the caller has checked under the private write lock."""

    run: str
    registration_event_id: str
    registration_generation: int
    event_id: str
    state_version: int
    input_sha256: str
    renderer_version: str
    cutoff: int
    frozen_supply: bytes
    traffic_rows: tuple[ApprovalCandidateTrafficRow, ...]


@dataclass(frozen=True, slots=True)
class StoredApprovalCandidate:
    preparation_id: str
    preparation: ApprovalCandidatePreparation
    candidate: ApprovalPublicationCandidate


def _require_private_transaction(db):
    if not db.in_transaction:
        raise ValueError("approval candidate storage requires an active private transaction")
    if (
        db.execute("PRAGMA main.application_id").fetchone()[0] != _APPLICATION_ID
        or db.execute("PRAGMA main.user_version").fetchone()[0] != _PRIVATE_VERSION
    ):
        raise ValueError("approval candidate storage requires the current private schema")


def _check_binding(db, preparation, candidate):
    if (
        type(preparation.registration_generation) is not int
        or preparation.registration_generation < 1
        or type(preparation.state_version) is not int or preparation.state_version < 0
        or type(preparation.cutoff) is not int or preparation.cutoff < 0
        or not _sha256_text(preparation.input_sha256)
        or any(not isinstance(value, str) or not value for value in (
            preparation.run, preparation.registration_event_id, preparation.event_id,
            preparation.renderer_version,
        ))
        or candidate.run != preparation.run
        or type(candidate.revision) is not int or candidate.revision != 0
        or candidate.previous_revision is not None or candidate.parent_id != ""
        or type(candidate.cutoff) is not int or candidate.cutoff != preparation.cutoff
        or not isinstance(preparation.frozen_supply, bytes)
        or candidate.frozen_supply != preparation.frozen_supply
        or not isinstance(preparation.traffic_rows, tuple)
        or candidate.traffic_rows != preparation.traffic_rows
        or any(
            not isinstance(row, ApprovalCandidateTrafficRow)
            or not isinstance(row.record_json, bytes)
            or (row.status_code is not None and type(row.status_code) is not int)
            for row in preparation.traffic_rows
        )
    ):
        raise ApprovalCandidateError(_MISMATCH)
    row = db.execute(
        "SELECT version,public_criteria,public_criteria_hash,state,registration_event_id,"
        "owner_event_id FROM main.approval_runs WHERE run=?", (preparation.run,),
    ).fetchone()
    if row is None or row[:5] != (
        APPROVAL_WORKFLOW_VERSION, candidate.criteria, candidate.criteria_hash,
        "registered", preparation.registration_event_id,
    ):
        raise ApprovalCandidateError(_MISMATCH)
    try:
        ApprovalInitializationStore._check_registration_event(
            db, preparation.run, preparation.registration_event_id,
            preparation.registration_generation, row[5],
        )
    except ValueError as exc:
        raise ApprovalCandidateError(_MISMATCH) from exc


def _preparation_id(preparation, candidate):
    return identity([
        APPROVAL_WORKFLOW_VERSION, "candidate-prepare", preparation.run, candidate.criteria_hash,
        preparation.cutoff, preparation.state_version, preparation.event_id,
        preparation.input_sha256, preparation.renderer_version,
    ])


def _encode_traffic(rows):
    encoded = []
    for row in rows:
        public = asdict(row)
        public["record_json"] = row.record_json.decode("utf-8")
        encoded.append(public)
    return canonical({"rows": encoded}).encode()


def _decode_traffic(raw):
    data = _decode_json(raw)
    if data.keys() != {"rows"} or not isinstance(data["rows"], list):
        raise ApprovalCandidateError(_MISMATCH)
    return tuple(
        ApprovalCandidateTrafficRow(**(row | {"record_json": row["record_json"].encode("utf-8")}))
        for row in data["rows"]
    )


def _payload_hash(values):
    return identity([digest(values[key]) if isinstance(values[key], bytes) else values[key]
                     for key in _COLUMNS[:-1]])


def _restore(db, row):
    values = dict(zip(_COLUMNS, row, strict=True))
    if _payload_hash(values) != values["payload_sha256"]:
        raise ApprovalCandidateError(_MISMATCH)
    try:
        rows = _decode_traffic(values["traffic_rows"])
    except (RevisionReadError, KeyError, TypeError, AttributeError, ValueError) as exc:
        raise ApprovalCandidateError(_MISMATCH) from exc
    preparation = ApprovalCandidatePreparation(
        **{key: values[key] for key in _CONTEXT},
        cutoff=values["cutoff"], frozen_supply=values["frozen_supply"], traffic_rows=rows,
    )
    candidate = ApprovalPublicationCandidate(
        run=preparation.run, revision=0, previous_revision=None, parent_id="", traffic_rows=rows,
        **{key: values[key] for key in _ARTIFACTS},
    )
    _check_binding(db, preparation, candidate)
    preparation_id = _preparation_id(preparation, candidate)
    if preparation_id != values["preparation_id"]:
        raise ApprovalCandidateError(_MISMATCH)
    validate_approval_publication_candidate(candidate)
    return StoredApprovalCandidate(preparation_id, preparation, candidate)


def restore_initial_approval_candidate(db, run: str) -> StoredApprovalCandidate | None:
    """Read a saved candidate in the caller's private read or write snapshot."""
    _require_private_transaction(db)
    row = db.execute(_SELECT, (run,)).fetchone()
    return None if row is None else _restore(db, row)


def store_initial_approval_candidate(
    db, preparation: ApprovalCandidatePreparation, candidate: ApprovalPublicationCandidate,
) -> StoredApprovalCandidate:
    """Join a private write transaction after the caller verifies the final event.

    The caller obtains the write lock and reads the authoritative event, state,
    cutoff and selected evidence in that transaction. It owns commit, rollback
    and any audit or transition. The row records only a publication candidate.
    """
    _require_private_transaction(db)
    if not isinstance(candidate, ApprovalPublicationCandidate):
        raise ApprovalCandidateError(_MISMATCH)
    existing = restore_initial_approval_candidate(db, preparation.run)
    if existing is not None and (
        existing.preparation != preparation or existing.candidate != candidate
    ):
        raise ApprovalCandidateError("decision_conflict")
    _check_binding(db, preparation, candidate)
    validate_approval_publication_candidate(candidate)
    if existing is not None:
        return existing

    preparation_id = _preparation_id(preparation, candidate)
    values = {
        **{key: getattr(preparation, key) for key in _CONTEXT},
        **{key: getattr(candidate, key) for key in _ARTIFACTS},
        "traffic_rows": _encode_traffic(candidate.traffic_rows),
        "preparation_id": preparation_id,
    }
    values["payload_sha256"] = _payload_hash(values)
    db.execute(_INSERT, tuple(values[key] for key in _COLUMNS))
    return StoredApprovalCandidate(preparation_id, preparation, candidate)
