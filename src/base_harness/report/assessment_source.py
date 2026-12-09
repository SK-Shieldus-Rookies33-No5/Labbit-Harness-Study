"""Read and validate a fixed public source archive for an offline assessment."""

import csv
import hashlib
import io
import json
import os
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar

from base_harness.errors import RevisionReadError, TrafficStoreBusy
from base_harness.run_db import APPROVAL_WORKFLOW_VERSION, MAX_REPORT, VERSION, RunDB
from base_harness.settlement import (
    CONTRACT_ARTIFACTS,
    CONTRACT_COUNT_KEYS,
    CONTRACT_PRODUCER,
    COVERAGE_OPEN_STATES,
    COVERAGE_PRODUCER,
    Criteria,
    canonical,
    contract_facts,
    coverage_check,
    coverage_ledger_status,
    digest,
    settled_objective_outcome,
    unverified_guarded_rules,
)
from base_harness.settlement import VERSION as V2_RULESET
from base_harness.types import EngineStopReason, ToolStatus, normalize_required_work

from .approval_revision_read import _selected_traffic_rows, read_verified_approval_revision
from .approval_validation import _PublicPathMismatch, _read_decision, _sha256_text
from .exporter import EXPORT_SCHEMA_VERSION
from .retrospective_accounting import _offline_fingerprint, _offline_snapshot, _read_report
from .revision_view import _decode_json, _json_equal

_KINDS = ("traffic", "snapshot", "worker_summary")
_TERMINAL = ("completed", "cancelled", "failed")
_STOPS = frozenset(reason.value for reason in EngineStopReason)
_ACTIVITY = frozenset(status.value for status in ToolStatus)
# The six reasons under which the engine reports a legacy BOLA item (engine/runtime.py).
_LEGACY_BOLA_REASONS = frozenset({
    "bola_candidate_unassessed", "bola_post_lead_review", "bola_inventory_unfinished",
    "bola_inventory_partial", "bola_candidate_limit", "bola_inventory_secret_blocked",
})
_VERIFIED = ("valid", "valid_empty")
_MAX_CHAIN = 10000
_MAX_REASON = 4096
_MAX_RECEIPT = 1 << 20
# A correction copies its parent's body and changes only id, parent, reason, assessment and
# (for a completed run) objective_outcome; every other field must stay equal at every link.
_CORRECTION_KEPT = (
    "unfinished", "coverage_unfinished", "file_download_unfinished", "coverage", "validations",
    "selected", "status", "stop_reason", "criteria_hash", "cutoff", "version", "run", "receipts",
    "contract", "contract_unfinished", "planner_claim",
)
_CONTRACT_COUNT_KEYS = frozenset(CONTRACT_COUNT_KEYS)
_MISSING = object()


class AssessmentSourceError(ValueError):
    code = "assessment_source_invalid"

    def __init__(self):
        super().__init__(self.code)


@dataclass(frozen=True, slots=True)
class AssessmentSourceEvidence:
    """Canonical source bytes for later scope and masking checks."""

    kind: str
    id: str
    worker_run_id: str | None
    sha256: str
    data: bytes
    # The default reader preserves its public dataclass serialization.
    source: ClassVar[str | None] = None
    intent_id: ClassVar[str | None] = None


@dataclass(frozen=True, slots=True)
class _AttributedEvidence(AssessmentSourceEvidence):
    source: str | None = None
    intent_id: str | None = None


@dataclass(frozen=True, slots=True)
class AssessmentSource:
    run_id: str
    revision: int
    snapshot_sha256: str
    version: str
    decision_id: str
    status: str
    stop_reason: str
    objective_outcome: str
    required_work_ids: tuple[str, ...]
    unfinished: tuple[str, ...]
    evidence: tuple[AssessmentSourceEvidence, ...]
    omitted_kinds: tuple[str, ...]
    # Unfinished coverage items (unit or gap IDs of a verifiable ledger, the generic
    # `coverage:coverage_<check>:unverified` marker, and the record-backed BOLA intent IDs of a
    # run without the bola ledger, declared or not) and file-download work, kept apart from
    # `unfinished`, which stays the required_work keys.
    coverage_unfinished: tuple[str, ...] = ()
    file_download_unfinished: tuple[str, ...] = ()
    # Checks whose individual item IDs were replaced by the generic marker because the receipt
    # data cannot prove which ledger supplied them.
    coverage_identities_unverified: tuple[str, ...] = ()
    # Contract runs only: open catalog items (`contract:<item id>`) and the
    # `contract:<artifact>:unverified` marker, kept apart from `unfinished` like coverage.
    contract_unfinished: tuple[str, ...] = ()
    contract_run: bool = False
    # Selected-revision planner assignments, when retained by the publisher.
    intent_assignments: tuple[tuple[str, str, str], ...] = ()
    # Provenance reads of a v2 archive only: the workers owning a traffic row of this run that
    # no summary or snapshot names, so `evidence` does not hold it (a capture made after the
    # summary, a summary rebuilt without its transaction list, a row past the selected
    # revision). Read in the same verified transaction as `evidence`. None means unknown:
    # not a provenance read, an approval-workflow or abbreviated archive, no traffic table, or
    # a row whose run, worker or transaction ID is not text.
    unlisted_traffic_owners: frozenset[str] | None = None


def _require(condition):
    if not condition:
        raise AssessmentSourceError()


def _text(value):
    return isinstance(value, str) and bool(value)


def _file_hash(file, size):
    file.seek(0)
    state = hashlib.sha256()
    while size:
        chunk = file.read(min(size, 1 << 20))
        _require(bool(chunk))
        state.update(chunk)
        size -= len(chunk)
    _require(not file.read(1))
    return state.hexdigest()


def _fingerprint(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _terminal(document, decision):
    status, stop = decision.get("status"), decision.get("stop_reason")
    _require(status in _TERMINAL and _text(stop) and stop in _STOPS)
    for key in ("status", "stop_reason", "objective_outcome"):
        _require(key not in document or _json_equal(document[key], decision.get(key)))
    return status, stop


def _evidence(kind, identifier, worker, data):
    encoded = canonical(data).encode()
    return AssessmentSourceEvidence(kind, identifier, worker, digest(encoded), encoded)


def _intent_assignments(document):
    assignments = []
    decisions = document.get("state", {}).get("decisions", [])
    _require(isinstance(decisions, list))
    for decision in decisions:
        _require(isinstance(decision, dict) and isinstance(decision.get("intents", []), list))
        for task in decision.get("intents", []):
            _require(isinstance(task, dict))
            intent = task.get("id")
            if _text(intent):
                label, profile = task.get("intent", ""), task.get("profile_id", "")
                assignments.append((intent, label if isinstance(label, str) else "",
                                    profile if isinstance(profile, str) else ""))
    return tuple(assignments)


def _approval(db, run, revision, with_provenance):
    _, document, _ = read_verified_approval_revision(db, run, revision)
    decision = document["settlement"]
    _terminal(document, decision)
    evidence = []
    omitted = []
    supply = document["reviewed_evidence_supply"]
    for kind in _KINDS:
        group = supply[kind]
        if group["status"] != "complete":
            omitted.append(kind)
        items = group["items"]
        if kind == "traffic":
            refs = [(item["id"], item["worker_run_id"]) for item in items]
            evidence.extend(
                _evidence(kind, identifier, worker, _decode_json(data))
                for _, identifier, worker, data in _selected_traffic_rows(db, run, refs)
            )
        else:
            evidence.extend(
                _evidence(kind, item["id"], item["worker_run_id"], item["data"]) for item in items
            )
    declarations = document["objective"]["required_work"]
    return decision, declarations, decision["unfinished"], evidence, omitted, ((), (), ()), (
        _intent_assignments(document) if with_provenance else ()
    )


def _v2_summary_receipt(report, run, revision):
    document = report.doc
    marked = report.meta.get("note") == "Terminal accounting summary"
    shape = (
        revision == 0 and document["schema_version"] == EXPORT_SCHEMA_VERSION
        and document["state"] == {"run_id": run}
        and "worker_summaries" not in document and "exports" not in document
        and document.get("vulnerabilities") == document.get("evidence_snapshots") == []
    )
    _require(marked == shape)
    return marked


def _v2_summaries(document, run):
    state = document["state"]
    _require(state.get("run_id") == run)
    rows = state.get("summaries")
    _require(isinstance(rows, list))
    by_intent = {}
    workers = set()
    for summary in rows:
        _require(isinstance(summary, dict) and summary.get("run_id", run) == run)
        intent, worker = summary.get("intent_id"), summary.get("worker_run_id")
        _require(
            _text(intent) and _text(worker) and intent not in by_intent and worker not in workers
        )
        by_intent[intent] = summary
        workers.add(worker)
    if document["schema_version"] == EXPORT_SCHEMA_VERSION:
        projections = document.get("worker_summaries")
        _require(isinstance(projections, dict) and projections.keys() == by_intent.keys())
        for intent, summary in by_intent.items():
            projection = projections[intent]
            _require(isinstance(projection, dict) and all(
                _json_equal(projection.get(key), summary.get(key))
                for key in ("intent_id", "worker_run_id", "stop_reason", "tool_calls")
            ))
    return by_intent


def _confirmed_complete(summary):
    activities = summary.get("tool_activities", [])
    calls = summary.get("tool_calls")
    errors = summary.get("tool_error_count")
    _require(type(calls) is int and calls >= 0 and isinstance(activities, list))
    _require(errors is None or (type(errors) is int and errors >= 0))
    _require(all(
        isinstance(row, dict) and _text(row.get("status")) and row["status"] in _ACTIVITY
        for row in activities
    ))
    return (
        summary.get("stop_reason") == "completed" and summary.get("error", "") == ""
        and type(errors) is int and errors == 0
        and calls == len(activities) and all(row["status"] == "ok" for row in activities)
    )


def _incomplete_records(document):
    records = []
    for block in (document, document["state"]):
        rows = block.get("incomplete_work", [])
        _require(isinstance(rows, list))
        for record in rows:
            _require(isinstance(record, dict) and _text(record.get("intent_id")))
            records.append(record)
    return records


def _v2_unfinished(records, decision, declarations, summaries, abbreviated, supplied):
    explicitly_listed = "unfinished" in decision
    _require(
        isinstance(supplied, list) and all(_text(key) and key in declarations for key in supplied)
    )
    incomplete_intents = {record["intent_id"] for record in records}
    declared_intents = {intent for alternatives in declarations.values() for intent in alternatives}
    completed = {
        intent for intent, summary in summaries.items()
        if intent in declared_intents and _confirmed_complete(summary)
        and intent not in incomplete_intents
    }
    unconfirmed = {
        key for key, alternatives in declarations.items() if completed.isdisjoint(alternatives)
    }
    if decision["status"] == "completed":
        _require(not (abbreviated and declarations))
        _require(set(supplied) == unconfirmed if explicitly_listed else not unconfirmed)
    return tuple(sorted(unconfirmed.union(supplied)))


def _criteria(db, run, decision):
    """The pinned criteria of this run, bound to the stored hash and to the decision."""
    rows = db.execute(
        "SELECT criteria,criteria_hash FROM main.runs WHERE run=? COLLATE BINARY LIMIT 2", (run,)
    ).fetchall()
    _require(len(rows) == 1 and all(isinstance(value, str) for value in rows[0]))
    text, claimed = rows[0]
    _require(digest(text.encode()) == claimed)
    _require("criteria_hash" not in decision or decision["criteria_hash"] == claimed)
    return text, Criteria.parse(json.loads(text)), claimed


def _sorted_unique(value):
    _require(isinstance(value, list) and all(_text(item) for item in value))
    _require(value == sorted(set(value)))
    return value


def _receipt_entries(decision):
    cutoff, entries = decision.get("cutoff"), decision.get("receipts")
    _require(type(cutoff) is int and cutoff >= 0 and isinstance(entries, list))
    seen = set()
    for entry in entries:
        _require(isinstance(entry, dict) and type(entry.get("seq")) is int)
        _require(0 < entry["seq"] <= cutoff and entry["seq"] not in seen)
        seen.add(entry["seq"])
        _require(
            all(
                isinstance(entry.get(key), str)
                for key in ("artifact", "attempt", "origin", "sha256")
            )
            and type(entry.get("performed")) is bool and isinstance(entry.get("validation"), str)
        )
    return entries


def _ledger_receipt(db, run, entry, rule):
    """(state, open items) of a stored ledger receipt, or None when its bytes cannot be proven.

    The row is trusted only when its stored seq, artifact, origin, attempt and claimed digest
    equal the decision's own entry and the bytes hash to that digest. Missing or altered bytes
    (no row, no data, digest mismatch) only make the receipt unprovable; a stored row whose
    metadata contradicts the decision's entry makes the archive inconsistent."""
    rows = db.execute(
        "SELECT artifact,origin,attempt,claimed,completed,"
        "CASE WHEN typeof(data)='blob' AND length(data)<=? THEN data END "
        "FROM main.receipts WHERE run=? COLLATE BINARY AND seq=? LIMIT 2",
        (_MAX_RECEIPT, run, entry["seq"]),
    ).fetchall()
    if len(rows) != 1:
        return None
    artifact, origin, attempt, claimed, completed, data = rows[0]
    _require(
        type(completed) is int
        and completed in (0, 1)
        and (artifact, origin, attempt, claimed, completed == 1)
        == (
            entry["artifact"], entry["origin"], entry["attempt"], entry["sha256"],
            entry["performed"],
        )
    )
    if not isinstance(data, bytes) or digest(data) != claimed:
        return None
    # From here the bytes are proven; bytes that are not a ledger of this check (for SQLi: not
    # one of its two receipt shapes) are `malformed`, which settlement never validates.
    try:
        reader = csv.reader(io.StringIO(data.decode(), newline=""), strict=True)
        if tuple(next(reader, ())) != rule.columns:
            return "malformed", frozenset()
        ledger = [row for row in reader if row]
    except (ValueError, csv.Error):
        return "malformed", frozenset()
    state = coverage_ledger_status(rule, ledger)
    if state == "malformed":
        return "malformed", frozenset()
    check = coverage_check(rule.artifact)
    return state, frozenset(f"{check}:{row[0]}" for row in ledger if row[1] in COVERAGE_OPEN_STATES)


def _eligible(entry, run, rule):
    """`settlement.evaluate`'s receipt eligibility: own run, the pinned attempt, performed."""
    return (
        entry["origin"] == run and bool(entry["attempt"].strip())
        and entry["attempt"] in rule.attempts and entry["performed"]
    )


def _ledger_items(db, run, decision, rule, entries, cu):
    """Items to report for one declared check, and whether its identities were withheld."""
    artifact = rule.artifact
    check = coverage_check(artifact)
    validations, selected = decision.get("validations"), decision.get("selected")
    _require(isinstance(validations, dict) and isinstance(selected, dict))
    marker = f"coverage:{artifact}:unverified"
    items = {item for item in cu if item.startswith(check + ":")}
    flagged = marker in cu
    mine = [entry for entry in entries if entry["artifact"] == artifact]
    # Settlement never validates an ineligible receipt; an entry that claims so is inconsistent.
    _require(all(_eligible(e, run, rule) or e["validation"] not in _VERIFIED for e in mine))
    chosen = selected.get(artifact)
    if chosen is not None:
        # The settlement verified a ledger: its selected receipt is closed and nothing is open.
        _require(validations.get(artifact) in _VERIFIED and isinstance(chosen, str))
        _require(not items and not flagged)
        picked = [e for e in mine if e["sha256"] == chosen and e["validation"] in _VERIFIED]
        _require(picked and all(_eligible(e, run, rule) for e in picked))
        for entry in picked:
            read = _ledger_receipt(db, run, entry, rule)
            _require(read is None or read[0] == "closed")
        return (), False
    _require(not (items and flagged) and (items or flagged))
    eligible = [e for e in mine if _eligible(e, run, rule)]
    reads = [(entry, _ledger_receipt(db, run, entry, rule)) for entry in eligible]
    for entry, read in reads:
        if read is not None:
            _require(
                entry["validation"] in _VERIFIED if read[0] == "closed"
                else entry["validation"] == "invalid"
            )  # open and malformed ledgers never verify the rule
    _require(
        validations.get(artifact) not in _VERIFIED
        or any(entry["validation"] in _VERIFIED for entry in eligible)
    )
    unprovable = any(read is None for _, read in reads)
    open_sets = {read[1] for _, read in reads if read is not None and read[0] == "open"}
    closed = any(read is not None and read[0] == "closed" for _, read in reads)
    if flagged:
        # A marker stands where no item was supplied; one provable open ledger would have
        # supplied its rows.
        _require(unprovable or closed or len(open_sets) != 1)
        return (marker,), False
    if unprovable or len(open_sets) > 1 or not reads:
        return (marker,), True
    _require(len(open_sets) == 1 and next(iter(open_sets)) == items)
    return tuple(sorted(items)), False


def _download_items(decision, criteria, records):
    """File-download items of a run, each backed by a non-required incomplete record."""
    fu = _sorted_unique(decision.get("file_download_unfinished", []))
    has_download = any(rule.producer == "file_download_verifier" for rule in criteria.rules)
    for item in fu:
        _require(has_download and any(
            record["intent_id"] == item and isinstance(record.get("reason"), str)
            and record["reason"] != "required_work_unfinished"
            for record in records
        ))
    return tuple(fu)


def _legacy_bola_items(supplied, declarations, records):
    """Split a run without a coverage_ledger rule: (engine BOLA items, remaining unfinished).

    Such a run's settlement writes no `coverage_unfinished` key, yet the engine still settles
    the open items of a guidance-selected BOLA assessment into `unfinished`. An item is one of
    them only when it is not a declared required_work key and an incomplete-work record of the
    same report carries it under one of the engine's BOLA reasons. Everything else stays in
    the list, where the required_work check refuses any ID it does not know."""
    _require(isinstance(supplied, list) and all(_text(item) for item in supplied))
    backed = {
        record["intent_id"] for record in records
        if isinstance(record.get("reason"), str) and record["reason"] in _LEGACY_BOLA_REASONS
    }
    legacy = {item for item in supplied if item not in declarations and item in backed}
    return tuple(sorted(legacy)), [item for item in supplied if item not in legacy]


def _coverage(db, run, decision, criteria, ledger, records):
    """Split a coverage run's unfinished list into its sources and bind each to evidence."""
    unfinished = decision.get("unfinished", [])
    _require(isinstance(unfinished, list) and all(_text(item) for item in unfinished))
    cu = _sorted_unique(decision.get("coverage_unfinished", []))
    fu = _sorted_unique(decision.get("file_download_unfinished", []))
    _require(set(cu) | set(fu) <= set(unfinished))
    required = [item for item in unfinished if item not in cu and item not in fu]
    reasons = {}
    for record in records:
        reasons.setdefault(record["intent_id"], []).append(record.get("reason"))

    def backed(item, accepted):
        return any(isinstance(reason, str) and accepted(reason) for reason in reasons.get(item, ()))

    has_download = any(rule.producer == "file_download_verifier" for rule in criteria.rules)
    for item in fu:
        _require(has_download and backed(item, lambda reason: reason != "required_work_unfinished"))
    markers = {f"coverage:{rule.artifact}:unverified" for rule in ledger.values()}
    effective = set()
    for item in cu:
        if item in markers or any(item.startswith(check + ":") for check in ledger):
            continue
        # Legacy BOLA item of a run that did not declare the bola ledger.
        _require("bola" not in ledger and backed(item, _LEGACY_BOLA_REASONS.__contains__))
        effective.add(item)
    entries = _receipt_entries(decision)
    withheld = []
    for check, rule in sorted(ledger.items()):
        items, hidden = _ledger_items(db, run, decision, rule, entries, cu)
        effective.update(items)
        if hidden:
            withheld.append(check)
    return required, tuple(sorted(effective)), tuple(fu), tuple(withheld)


def _decision_shape(decision, status):
    outcome = decision.get("objective_outcome")
    _require(decision.get("assessment") in ("complete", "incomplete"))
    _require(outcome in ("achieved", "incomplete") if status == "completed" else outcome == status)


def _lineage(db, run, decision):
    """Bodies from this decision to the first settlement, following parents."""
    bodies = [decision]
    seen = {decision["id"]}
    while bodies[-1].get("parent", "") != "":
        parent_id = bodies[-1]["parent"]
        _require(_text(parent_id) and parent_id not in seen and len(seen) <= _MAX_CHAIN)
        seen.add(parent_id)
        parent, body = _read_decision(db, run, parent_id)
        _require(
            isinstance(body, dict) and body.get("id") == parent_id and body.get("run") == run
            and body.get("parent", "") == parent
        )
        bodies.append(body)
    return bodies


def _settlement_chain(db, run, decision, criteria_text, legacy_bola=()):
    """Reason and correction rules of design 8.3 for a coverage or contract run's decision.

    `legacy_bola` holds the record-backed engine BOLA items of a contract run without a coverage
    ledger (`_legacy_bola_items`). `settle` counts them as coverage when it picks the reason but
    writes no `coverage_unfinished` key for such a run, so they are named here by the caller.
    Only items the root settlement itself lists count; any other ID stays required work."""
    bodies = _lineage(db, run, decision)
    root = bodies[-1]
    unfinished = root.get("unfinished", [])
    legacy = set(legacy_bola) & set(unfinished)
    covered = (
        set(root.get("coverage_unfinished", [])) | set(root.get("file_download_unfinished", []))
        | set(root.get("contract_unfinished", [])) | legacy
    )
    if unfinished:
        required = [item for item in unfinished if item not in covered]
        expected = (
            "required_work_unfinished" if required
            else "file_download_unfinished" if root.get("file_download_unfinished")
            else "coverage_unfinished" if root.get("coverage_unfinished") or legacy
            else "contract_unfinished"
        )
        _require(root.get("reason") == expected)
    if "planner_claim" in root:
        # `settle` records an unapplied planner claim only for an advisory contract run whose
        # assessment was already complete (every list empty, every guarded rule verified).
        _require(
            root["planner_claim"] == "incomplete_not_applied"
            and root.get("assessment") == "complete" and "contract" in root
            and root.get("status") == "completed"
        )
    for child, parent in zip(bodies, bodies[1:], strict=False):
        for key in _CORRECTION_KEPT:
            _require(
                (key in child) == (key in parent)
                and canonical(child.get(key)) == canonical(parent.get(key))
            )
    # The root is validated as the initial settlement it claims to be before any descendant is
    # accepted: a correction copies the root's unfinished lists, so a root whose assessment or
    # outcome contradicts them would otherwise be concealed by a well-formed correction.
    for body in reversed(bodies):
        status = body.get("status")
        _decision_shape(body, status)
        try:
            expected_outcome = settled_objective_outcome(
                status, body["assessment"], body.get("stop_reason"),
            )
        except ValueError:
            raise AssessmentSourceError() from None
        _require(body["objective_outcome"] == expected_outcome)
        lists_empty = not any(
            body.get(key) for key in ("unfinished", "coverage_unfinished",
                                      "file_download_unfinished", "contract_unfinished")
        )
        unverified = unverified_guarded_rules(criteria_text, body)
        if body is root:
            # `settle` lowers the assessment for any unfinished item and for any unverified
            # coverage or contract ledger; the verifier producers are guarded on corrections only.
            if body["assessment"] == "complete":
                _require(lists_empty and not any(
                    artifact.startswith("coverage_") or artifact in CONTRACT_ARTIFACTS
                    for artifact in unverified
                ))
            continue
        reason = body.get("reason")
        _require(_text(reason) and len(reason.encode()) <= _MAX_REASON)
        if body["assessment"] == "complete":
            _require(lists_empty and not unverified)
            _require(body.get("stop_reason") != "planner_round_budget")


def _v2_supply(db, run, document, summaries, historical, provenance=False):
    records = []
    refs = set()
    partial = historical
    for summary in summaries.values():
        worker = summary["worker_run_id"]
        records.append(_evidence("worker_summary", worker, worker, summary))
        transactions = summary.get("transaction_ids")
        if transactions is None:
            partial = True
        else:
            _require(isinstance(transactions, list) and all(_text(key) for key in transactions))
            refs.update((key, worker) for key in transactions)

    snapshots = document.get("evidence_snapshots")
    _require(isinstance(snapshots, list))
    seen = set()
    worker_intents = {row["worker_run_id"]: intent for intent, row in summaries.items()}
    for data in snapshots:
        _require(isinstance(data, dict) and data.get("run_id") == run and "worker_run_id" in data)
        identifier, worker = data.get("snapshot_id"), data["worker_run_id"]
        _require(_text(identifier) and (worker is None or _text(worker)))
        intent = data.get("intent_id")
        if worker is not None:
            _require(_text(intent) and worker_intents.get(worker) == intent)
        _require((identifier, worker) not in seen)
        seen.add((identifier, worker))
        records.append(_evidence("snapshot", identifier, worker, data))
        transaction_id = data.get("transaction_id", "")
        _require(isinstance(transaction_id, str))
        if transaction_id and worker is not None:
            refs.add((transaction_id, worker))
        elif transaction_id:
            partial = True

    if not db.execute(
        "SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name='traffic_entries'",
    ).fetchone():
        return records, ("traffic",), None
    for identifier, worker in sorted(refs):
        matching = db.execute(
            "SELECT CASE WHEN length(CAST(record_json AS BLOB))<=? THEN CAST(record_json AS BLOB) "
            "END FROM main.traffic_entries WHERE run_id=? COLLATE BINARY "
            "AND transaction_id=? COLLATE BINARY AND worker_run_id=? COLLATE BINARY LIMIT 2",
            (MAX_REPORT, run, identifier, worker),
        ).fetchall()
        if not matching:
            partial = True
            continue
        _require(len(matching) == 1 and matching[0][0] is not None)
        data = _decode_json(matching[0][0])
        # The outer row is owned by the engine run; the stored record names the worker run
        # that produced it (`TrafficStore.append` scope), or the engine run for older records.
        _require(data and all(data.get(key, value) == value for key, value in (
            ("transaction_id", identifier), ("worker_run_id", worker),
        )) and data.get("run_id", run) in (run, worker))
        records.append(_evidence("traffic", identifier, worker, data))
    # The archive-wide owner scan serves provenance reads (judge_cli) only.
    unlisted = _unlisted_owners(db, run, refs) if provenance else None
    return records, ("traffic",) if partial else (), unlisted


def _unlisted_owners(db, run, refs):
    """Workers owning a traffic row of the run that no (transaction, worker) reference names.

    traffic_entries is not a STRICT table: a row whose run, worker or transaction ID is not
    text (a BLOB, say) would never equal a text reference nor a text owner, so any such row
    makes the answer unknown (None) rather than letting it pass unnoticed."""
    owners = set()
    for run_type, row_run, worker_type, worker, call_type, call in db.execute(
        "SELECT typeof(run_id),run_id,typeof(worker_run_id),worker_run_id,"
        "typeof(transaction_id),transaction_id FROM main.traffic_entries"
    ):
        if run_type != "text":
            return None
        if row_run != run:
            continue
        if worker_type != "text" or call_type != "text":
            return None
        if (call, worker) not in refs:
            owners.add(worker)
    return frozenset(owners)


def _contract(db, run, decision, criteria):
    """Open contract items of a contract run's decision, reconstructed from the archive.

    The pinned catalog, the archived receipts at the decision's cutoff and the run's traffic up
    to the ledger's high-water mark must reproduce the receipts (`contract_facts`, the same
    function `settle` uses); the decision's counts, open items and planner claim must then equal
    that reconstruction. A run without contract rules never carries the contract keys."""
    rules = [rule for rule in criteria.rules if rule.producer == CONTRACT_PRODUCER]
    if not rules:
        _require(not any(
            key in decision for key in ("contract", "contract_unfinished", "planner_claim")
        ))
        return ()
    _require(sorted(rule.artifact for rule in rules) == sorted(CONTRACT_ARTIFACTS))
    counts = decision.get("contract")
    _require(isinstance(counts, dict))
    _require(not counts or (
        set(counts) == _CONTRACT_COUNT_KEYS
        and all(type(value) is int and value >= 0 for value in counts.values())
    ))
    _require("contract_unfinished" in decision and "file_download_unfinished" in decision)
    items = _sorted_unique(decision["contract_unfinished"])
    _sorted_unique(decision["file_download_unfinished"])
    _require(all(item.startswith("contract:") for item in items))
    unfinished = decision.get("unfinished", [])
    _require(isinstance(unfinished, list) and set(items) <= set(unfinished))
    _require(set(decision["file_download_unfinished"]) <= set(unfinished))
    if items:
        _require(decision.get("assessment") == "incomplete")
    entries = _receipt_entries(decision)
    cutoff = decision["cutoff"]
    # The decision's cutoff is the one settlement stored for the run, not a later one.
    _require(db.execute(
        "SELECT cutoff FROM main.runs WHERE run=? COLLATE BINARY", (run,)
    ).fetchall() == [(cutoff,)])
    mine = [entry for entry in entries if entry["artifact"] in CONTRACT_ARTIFACTS]
    for entry in mine:
        # Every contract receipt the decision lists is the stored row it names.
        rows = db.execute(
            "SELECT artifact,origin,attempt,claimed,completed FROM main.receipts "
            "WHERE run=? COLLATE BINARY AND seq=? LIMIT 2", (run, entry["seq"]),
        ).fetchall()
        _require(len(rows) == 1 and rows[0] == (
            entry["artifact"], entry["origin"], entry["attempt"], entry["sha256"],
            int(entry["performed"]),
        ))
    facts = contract_facts(db, run, cutoff, criteria)
    _require(
        canonical(counts) == canonical(facts["counts"])
        and items == sorted(facts["unfinished"])
    )
    if "planner_claim" in decision:
        _require(facts["planner_claim"] == "advisory")
    validations, selected = decision.get("validations"), decision.get("selected")
    _require(isinstance(validations, dict) and isinstance(selected, dict))
    if not facts["ok"]:
        _require(all(
            validations.get(artifact) not in _VERIFIED for artifact in CONTRACT_ARTIFACTS
        ))
        _require(not set(selected) & set(CONTRACT_ARTIFACTS))
        return tuple(items)
    for artifact in CONTRACT_ARTIFACTS:
        # The replayed bytes are exactly a receipt the decision listed (and selected, when it
        # selected one): same seq, own run, completed, and the same digest.
        sha, seqs = facts["receipts"][artifact]
        _require(any(
            entry["artifact"] == artifact and entry["seq"] in seqs and entry["sha256"] == sha
            and entry["origin"] == run and entry["performed"]
            for entry in mine
        ))
        _require(selected.get(artifact, sha) == sha)
        if validations.get(artifact) in _VERIFIED:
            _require(selected.get(artifact) == sha)
    return tuple(items)


def _v2(db, run, revision, head, current, with_provenance):
    report = _read_report(db, run, revision)
    _require(report is not None)
    doc = report.doc
    embedded = doc.get("settlement")
    _require(isinstance(embedded, dict) and _text(embedded.get("id")))
    identifier = embedded["id"]
    parent, decision = _read_decision(db, run, identifier)
    _require(
        (revision != head or current == identifier) and _json_equal(decision, embedded)
        and decision.get("id") == identifier and decision.get("run") == run
        and decision.get("parent", "") == parent
        and decision.get("version") == V2_RULESET
    )
    _require(all(key in doc for key in ("status", "stop_reason", "objective_outcome")))
    status, _ = _terminal(doc, decision)
    objective = doc.get("objective")
    _require(isinstance(objective, dict) and isinstance(doc.get("state"), dict))
    _require(_text(objective.get("objective")) and objective["objective"].strip())
    declared = normalize_required_work(objective.get("required_work", {}))
    abbreviated = _v2_summary_receipt(report, run, revision)
    summaries = {} if abbreviated else _v2_summaries(doc, run)
    criteria_text, criteria, _ = _criteria(db, run, decision)
    records = _incomplete_records(doc)
    ledger = {
        coverage_check(rule.artifact): rule for rule in criteria.rules
        if rule.producer == COVERAGE_PRODUCER
    }
    contract_unfinished = _contract(db, run, decision, criteria)
    # Contract items are a source of `unfinished` like coverage: split them off before the
    # coverage and required_work checks, which do not know them.
    view = (
        {**decision, "unfinished": [
            item for item in decision.get("unfinished", []) if item not in contract_unfinished
        ]}
        if contract_unfinished else decision
    )
    coverage, download, withheld = (), (), ()
    if ledger:
        _require("criteria_hash" in decision)
        supplied, coverage, download, withheld = _coverage(
            db, run, view, criteria, ledger, records,
        )
    else:
        # No ledger rule: the coverage keys are never written, and the path is unchanged. A
        # contract run also writes its file-download list (validated in `_contract`).
        _require(
            "coverage_unfinished" not in decision
            and ("file_download_unfinished" not in decision or "contract" in decision)
        )
        supplied = view.get("unfinished", [])
        if "contract" in decision:
            download = _download_items(decision, criteria, records)
            supplied = [item for item in supplied if item not in download]
        coverage, supplied = _legacy_bola_items(supplied, declared, records)
    if ledger or "contract" in decision:
        # A ledger run lists its coverage items in the decision; only a run without one needs
        # the record-backed BOLA split made above.
        _settlement_chain(db, run, decision, criteria_text, () if ledger else coverage)
    unfinished = _v2_unfinished(records, view, declared, summaries, abbreviated, supplied)
    outcome = decision.get("objective_outcome")
    _decision_shape(decision, status)
    if outcome == "achieved":
        _require(
            not unfinished and not coverage and not download and not contract_unfinished
            and decision["assessment"] == "complete"
        )
    extras = (coverage, download, withheld, contract_unfinished)
    assignments = _intent_assignments(doc) if with_provenance else ()
    if abbreviated:
        return decision, declared, unfinished, (), _KINDS, extras, assignments, None
    evidence, omitted, unlisted = _v2_supply(
        db, run, doc, summaries, revision != head, with_provenance
    )
    return decision, declared, unfinished, evidence, omitted, extras, assignments, unlisted


def _attributed_evidence(db, run, evidence):
    columns = {row[1] for row in db.execute("PRAGMA main.table_info(traffic_entries)")}
    for row in evidence:
        if row.kind != "traffic" or not {"source", "intent_id"} <= columns:
            yield row
            continue
        matches = db.execute(
            "SELECT source,intent_id FROM main.traffic_entries WHERE run_id=? COLLATE BINARY "
            "AND worker_run_id=? COLLATE BINARY AND transaction_id=? COLLATE BINARY LIMIT 2",
            (run, row.worker_run_id, row.id),
        ).fetchall()
        _require(len(matches) == 1)
        yield _AttributedEvidence(row.kind, row.id, row.worker_run_id, row.sha256, row.data,
                                  *matches[0])


def _read_source(db, run, revision, expected_hash, with_provenance=False):
    rows = db.execute("SELECT singleton,run,version,head FROM main.archive LIMIT 2").fetchall()
    _require(len(rows) == 1 and rows[0][:3] == (1, run, VERSION))
    head = rows[0][3]
    _require(type(head) is int and revision <= head <= 9999)
    rows = db.execute("SELECT run,version,current FROM main.runs LIMIT 2").fetchall()
    _require(len(rows) == 1 and rows[0][0] == run)
    _, version, current = rows[0]
    unlisted = None
    if version == APPROVAL_WORKFLOW_VERSION:
        decision, declared, unfinished, evidence, omitted, extras, assignments = _approval(
            db, run, revision, with_provenance,
        )
    else:
        _require(version == V2_RULESET)
        RunDB._check_tables(db)
        decision, declared, unfinished, evidence, omitted, extras, assignments, unlisted = _v2(
            db, run, revision, head, current, with_provenance,
        )
    if with_provenance:
        evidence = _attributed_evidence(db, run, evidence)
    ordered = sorted(
        evidence, key=lambda copy: (_KINDS.index(copy.kind), copy.id, copy.worker_run_id or ""),
    )
    coverage, download, withheld, *rest = extras
    return AssessmentSource(
        run, revision, expected_hash, version, decision["id"], decision["status"],
        decision["stop_reason"], decision["objective_outcome"],
        tuple(sorted(declared)), tuple(unfinished), tuple(ordered),
        tuple(omitted), coverage, download, withheld,
        contract_unfinished=tuple(rest[0]) if rest else (), contract_run="contract" in decision,
        intent_assignments=assignments,
        unlisted_traffic_owners=unlisted if with_provenance else None,
    )


def read_assessment_source(path, *, run_id, revision, expected_sha256, with_provenance=False):
    """Check a caller-fixed public copy. The digest is a binding supplied by the caller."""
    try:
        _require(_text(run_id) and type(revision) is int and 0 <= revision <= 9999)
        _require(_sha256_text(expected_sha256))
        path = Path(path).absolute()
        before = _offline_fingerprint(path)
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as file:
            _require(_fingerprint(os.fstat(file.fileno())) == before)
            _require(_file_hash(file, before[2]) == expected_sha256)
            _require(_offline_fingerprint(path) == before)
            with _offline_snapshot(path) as db:
                result = _read_source(db, run_id, revision, expected_sha256, with_provenance)
            _require(_file_hash(file, before[2]) == expected_sha256)
            _require(_fingerprint(os.fstat(file.fileno())) == _offline_fingerprint(path) == before)
        return result
    except (
        OSError, sqlite3.Error, RevisionReadError, TrafficStoreBusy, _PublicPathMismatch,
        ValueError, TypeError, KeyError, RecursionError,
    ):
        raise AssessmentSourceError() from None
