"""Internal SQLite writer for a previously reserved approval correction."""

import sqlite3
from collections.abc import Callable
from contextlib import contextmanager

from base_harness import approval_correction_reservation as corrections
from base_harness.approval_candidate import ApprovalCandidateError
from base_harness.approval_correction_reservation import (
    CorrectionPublicationFinalization,
    CorrectionPublicationReservation,
)
from base_harness.approval_initialization import ApprovalInitializationStore, _PublicPathMismatch
from base_harness.approval_publication import (
    _ApprovalPublication,
    _confirm_public_rollback,
    _initial_publication_transaction,
    _publication_deadline,
    _publication_result,
    _publication_state,
    _reserved_publication_writer,
    _RolledBackPublication,
    _stage_decision,
)
from base_harness.approval_publication_reservation import (
    _check_confirmation_clock,
    _clock_value,
    _publication_audit_code,
)
from base_harness.errors import TrafficStoreBusy
from base_harness.run_db import RunDB


@contextmanager
def _correction_publication_transaction(store: ApprovalInitializationStore):
    """Hold the private writer for authority checks and the shared lock budget."""
    try:
        with _initial_publication_transaction(store) as db:
            yield db
    except TrafficStoreBusy as exc:
        if isinstance(exc.__cause__, (sqlite3.Error, BlockingIOError)):
            raise ApprovalCandidateError("publication_busy") from exc
        raise


def _publish_approval_correction(
    store: ApprovalInitializationStore, db, expected: CorrectionPublicationReservation,
    *, process_id: str, boot_id: str, clock_ns: Callable[[], int],
) -> _ApprovalPublication:
    """Commit or replay a correction from an unchanged private transaction.

    The caller checks the current operator role and authoritative settlement
    state under the private lock, and supplies its actual owner identity.
    Candidate inputs are restored from the committed reservation's binding.
    The caller can finalize success after leaving this private write scope.
    """
    deadline = _publication_deadline(store, db, "correction")
    current, candidate, parent, recovered = corrections._confirmation_inputs(
        db, expected, process_id, boot_id,
    )
    if current.resolution == "published" and not recovered and (
        corrections._matches_finalized_correction(current, expected, recovered)
    ):
        return _publication_result(candidate, replayed=True)
    if current != expected or current.requires_confirmation or current.resolution is not None:
        raise ApprovalCandidateError("publication_conflict")
    started = _clock_value(clock_ns)
    _check_confirmation_clock(current, started, current.reserved_ns)
    if (prior := _publication_audit_code(db, current, correction=True)) is not None:
        raise ApprovalCandidateError(prior)
    with _reserved_publication_writer(
        store, db, current, started, clock_ns, deadline, guard_wal=True,
    ) as public_db:
        with _confirm_public_rollback(public_db, during_staging=False):
            replayed = _correction_state(public_db, candidate, parent) == "matching_publication"
        if not replayed:
            with _confirm_public_rollback(public_db, during_staging=True):
                _stage_correction(public_db, candidate)
                if _correction_state(public_db, candidate, parent) != "matching_publication":
                    raise _PublicPathMismatch
    return _publication_result(candidate, replayed=replayed)


def _publish_approval_correction_with_failure_audit(
    store: ApprovalInitializationStore, expected: CorrectionPublicationReservation,
    *, process_id: str, boot_id: str, clock_ns: Callable[[], int],
    check_settlement: Callable[[sqlite3.Connection], None],
) -> _ApprovalPublication:
    """Run the authorized write and audit only an actual, confirmed public rollback."""
    with _correction_publication_transaction(store) as db:
        check_settlement(db)
        try:
            return _publish_approval_correction(
                store, db, expected, process_id=process_id, boot_id=boot_id, clock_ns=clock_ns,
            )
        except _RolledBackPublication as error:
            failure = error

    try:
        with _correction_publication_transaction(store) as db:
            current, candidate, parent, recovered = corrections._confirmation_inputs(
                db, expected, process_id, boot_id,
            )
            if recovered:
                raise ApprovalCandidateError("publication_conflict")
            if current.resolution == "published" and corrections._matches_finalized_correction(
                current, expected, recovered,
            ):
                return _publication_result(candidate, replayed=True)
            if current != expected or current.resolution is not None:
                raise ApprovalCandidateError("publication_conflict")
            observed = corrections._confirm_correction_locked(
                store, db, current, candidate, parent, clock_ns, mode="success",
                rolled_back=(failure.code, failure.during_staging),
            )
            if observed.state == "matching_publication":
                return _publication_result(candidate, replayed=True)
    except Exception as audit_error:
        raise audit_error from failure
    raise failure


def _finalize_current_approval_correction(
    store: ApprovalInitializationStore, expected: CorrectionPublicationReservation,
    *, process_id: str, boot_id: str, clock_ns: Callable[[], int],
) -> CorrectionPublicationFinalization:
    """Confirm the current owner's correction after the publication scope ends.

    Replay can recover a lost public commit response using the same reservation.
    A non-match leaves the attempt pending, with no failure audit.
    """
    with _correction_publication_transaction(store) as db:
        return corrections._finalize_correction_under_lock(
            store, db, expected, process_id, boot_id, clock_ns, recovery=False,
        )


def _correction_state(db, candidate, parent):
    if _publication_state(db, candidate, match_initial_candidate=False) != (
        "published_validation_required"
    ):
        raise _PublicPathMismatch
    return corrections._observe_corrected_revision(db, candidate, parent)


def _stage_correction(db, candidate):
    _stage_decision(db, candidate)
    updated = db.execute(
        "UPDATE main.runs SET current=? WHERE run=? AND current=? AND cutoff=?",
        (candidate.decision_id, candidate.run, candidate.parent_id, candidate.cutoff),
    )
    if updated.rowcount != 1:
        raise _PublicPathMismatch
    RunDB._stage_public_report(
        db, candidate.run, candidate.revision, candidate.metadata,
        candidate.json_blob, candidate.markdown_blob, previous=candidate.previous_revision,
    )
