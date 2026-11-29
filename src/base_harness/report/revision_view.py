"""Auditor views over registered immutable report JSON, independent of live run state."""

from __future__ import annotations

import errno
import json
import os
import re
import stat
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path, PureWindowsPath
from typing import Any

from base_harness.errors import RevisionReadError, TrafficStoreBusy
from base_harness.original_receipts import reference_record
from base_harness.redaction import sanitize_output
from base_harness.run_db import (
    APPROVAL_WORKFLOW_VERSION,
    MAX_EVENT,
    MAX_REPORT,
    RunDB,
    _UnsafeRunDatabasePath,
    _validate_json_verdict,
    sqlite_revision_ruleset,
    verified_revision_decision,
)
from base_harness.types import ObjectiveOutcome

from .exporter import EXPORT_SCHEMA_VERSION
from .reporter import (
    REPORT_HISTORY_SCHEMA_VERSION,
    REPORT_REVISION_SCHEMA_VERSION,
    PointerError,
    resolve_revision_pointer,
)

_UNKNOWN = "legacy_unknown"
_PLACEHOLDERS = re.compile(r"\[(?:masked|redacted|path)\]", re.IGNORECASE)
# Match the existing metadata-list response for older sparse manifests.
_META_DEFAULTS = {
    "created_at": "",
    "note": "",
    "vulnerabilities_count": 0,
    "evidence_snapshots_count": 0,
    "added_snapshot_ids": [],
    "binding_outcomes": [],
    "revalidation_statuses": {},
    "vulnerability_outcomes": [],
}


def _invalid() -> RevisionReadError:
    return RevisionReadError(422, "revision_unreadable")


@contextmanager
def open_directory(path: Path, *, parent_fd: int | None = None) -> Iterator[int]:
    """Pin each path component without following links, optionally below an open parent."""
    if not hasattr(os, "O_DIRECTORY") or not hasattr(os, "O_NOFOLLOW"):
        raise RevisionReadError(403, "unsafe_revision_path")
    directory_flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW
    if parent_fd is None:
        path = path.absolute()
    elif path.is_absolute():
        raise RevisionReadError(403, "unsafe_revision_path")
    if ".." in path.parts:
        raise RevisionReadError(403, "unsafe_revision_path")
    fd = os.open(path.anchor, directory_flags) if parent_fd is None else os.dup(parent_fd)
    try:
        for part in path.parts[1:] if parent_fd is None else path.parts:
            child = os.open(part, directory_flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def _read_bytes(directory: int, name: str, limit: int | None = None) -> bytes:
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode):
            raise RevisionReadError(403, "unsafe_revision_path")
        if limit is None:
            with os.fdopen(fd, "rb", closefd=False) as stream:
                return stream.read()
        if metadata.st_size > limit:
            raise RevisionReadError(413, "export_too_large")
        with os.fdopen(fd, "rb", buffering=0, closefd=False) as stream:
            # Read the observed size plus one growth sentinel, never allocating the full
            # configured limit for a small file. Never parse a prefix of a growing file.
            data = stream.read(metadata.st_size + 1)
            final_size = os.fstat(fd).st_size
            if len(data) > limit or final_size > limit:
                raise RevisionReadError(413, "export_too_large")
            if len(data) != metadata.st_size or final_size != metadata.st_size:
                raise _invalid()
            return data
    finally:
        os.close(fd)


def _decode_json(data: bytes) -> dict[str, Any]:
    try:
        obj = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_keys)
        json.dumps(obj, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (ValueError, RecursionError) as exc:
        raise _invalid() from exc
    if not isinstance(obj, dict):
        raise _invalid()
    return obj


def _json_equal(left: object, right: object) -> bool:
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(
            _json_equal(value, right[key]) for key, value in left.items()
        )
    if isinstance(left, list):
        return len(left) == len(right) and all(
            _json_equal(a, b) for a, b in zip(left, right, strict=True)
        )
    return left == right


def _unique_keys(pairs: list) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise _invalid()
    return result


def _strings(row: dict, *keys: str) -> None:
    if any(key in row and not isinstance(row[key], str) for key in keys):
        raise _invalid()


def _objects(value: Any) -> list[dict]:
    if not isinstance(value, list) or not all(isinstance(row, dict) for row in value):
        raise _invalid()
    return value


def _index(rows: list[dict], key: str) -> dict[str, dict]:
    indexed = {}
    for row in rows:
        identity = row.get(key)
        if not isinstance(identity, str) or not identity or identity in indexed:
            raise _invalid()
        indexed[identity] = row
    return indexed


def _filename(run_dir: Path, revision: int, registered: Any) -> str:
    name = f"run-report-rev-{revision:04d}.json"
    if registered == "":
        raise RevisionReadError(410, "revision_file_missing")
    if not isinstance(registered, str):
        raise _invalid()
    path = Path(registered)
    windows = PureWindowsPath(registered)
    if ".." in windows.parts or "\x00" in registered or windows.name != name:
        raise RevisionReadError(403, "unsafe_revision_path")
    if path.is_absolute() and path.is_relative_to(run_dir.absolute()):
        path = path.relative_to(run_dir.absolute())
    elif path.is_absolute() or windows.is_absolute():
        # Relocated legacy registration. Only ever open the matching local archive filename.
        return name
    if path.parts not in ((name,), ("revisions", name)):
        raise RevisionReadError(403, "unsafe_revision_path")
    return name


def _empty_snapshot(snapshot: dict) -> bool:
    transaction = snapshot.get("masked_transaction")
    return snapshot.get("transaction_id") == "" or not isinstance(transaction, dict) or not transaction


def _citation(snapshot: dict, *, empty: bool) -> dict:
    field = snapshot.get("field", "")
    quote = snapshot.get("quote", "")
    if not isinstance(field, str) or not isinstance(quote, str):
        raise _invalid()
    span = snapshot.get("quote_span")
    result = {k: snapshot.get(k, "") for k in ("snapshot_id", "transaction_id", "worker_run_id")}
    result.update(field=field, quote=quote, quote_span=span, excerpt="")
    if "quote" not in snapshot:
        result.update(quote_check=_UNKNOWN, quote_span=None)
        return result
    if isinstance(span, dict):
        if (
            type(span.get("start")) is not int
            or type(span.get("end")) is not int
            or not isinstance(span.get("unit"), str)
        ):
            raise _invalid()
        result["quote_span"] = {k: span.get(k) for k in ("start", "end", "unit")}
    elif span is not None:
        raise _invalid()
    if empty:
        result.update(quote_check=_UNKNOWN, quote_span=None)
        return result
    if not quote:
        result["quote_check"] = "observation_only"
        return result
    try:
        value = resolve_revision_pointer(snapshot.get("masked_transaction", {}), field)
    except PointerError:
        value = None
        check = "mismatch"
    else:
        check = "not_string_field" if not isinstance(value, str) else "mismatch"
    if "quote_span" not in snapshot:
        check = _UNKNOWN
        result["quote_found"] = isinstance(value, str) and quote in value
    elif isinstance(value, str) and isinstance(span, dict):
        start, end = span.get("start"), span.get("end")
        if (
            span.get("unit") == "codepoint"
            and type(start) is int
            and type(end) is int
            and 0 <= start < end <= len(value)
            and value[start:end] == quote
        ):
            check = "verified" if _PLACEHOLDERS.sub("", quote).strip() else "placeholder_only"
            result["excerpt"] = value[max(0, start - 120) : end + 120]
    if (
        "quote_span" in snapshot
        and isinstance(value, str)
        and (
            span is None
            or (check in ("verified", "placeholder_only") and span.get("source") != "explicit")
        )
    ):
        first = value.find(quote)
        if first >= 0 and value.find(quote, first + 1) >= 0:
            result.update(quote_check="ambiguous", quote_span=None, quote_found=True, excerpt="")
            return result
    result["quote_check"] = check
    return result


def _state(
    revision: int, snapshots: list[dict], rejected: list[dict], search: Any, empty_ids: set[str]
) -> tuple[str, str | None]:
    if revision == 0:
        return _UNKNOWN, None
    checks = {s["quote_check"] for s in snapshots if s["snapshot_id"] not in empty_ids}
    if snapshots and not checks:
        return _UNKNOWN, None
    if "verified" in checks:
        return "quote_verified", None
    if checks == {"observation_only"}:
        return "observation_only", None
    if checks:
        return (_UNKNOWN if _UNKNOWN in checks else "unverified"), None
    if rejected:
        return "rejected_only", None
    if not isinstance(search, dict):
        return _UNKNOWN, None
    storage = search.get("storage")
    if storage in ("not_configured", "unreadable", "busy"):
        return "unverified", {
            "not_configured": "storage_not_configured",
            "unreadable": "store_unreadable",
            "busy": "store_busy",
        }[storage]
    if storage != "available":
        return _UNKNOWN, None
    if search.get("candidate_limited") is True:
        return "unverified", "candidate_limited"
    if search.get("coverage") == "scan_limited":
        return "unverified", "scan_limited"
    count = search.get("no_response_count")
    if type(count) is int and count > 0:
        return "unverified", "no_response_only"
    if search.get("coverage") == "not_searched":
        return "not_searched", None
    if (
        search.get("coverage") == "complete"
        and search.get("candidate_limited") is False
        and type(count) is int
        and count == 0
    ):
        return "no_match_complete", None
    return _UNKNOWN, None


def _prepare_owned_records(
    document: dict, run_id: str, *, allow_empty_slots: bool = False
) -> None:
    state = document.get("state")
    if isinstance(state, dict) and state.get("run_id", run_id) != run_id:
        raise RevisionReadError(500, "cross_run_evidence")
    artifacts = document.get("worker_artifacts", {})
    if not isinstance(artifacts, dict):
        raise _invalid()
    for artifact in artifacts.values():
        if not isinstance(artifact, dict) or not isinstance(artifact.get("result"), dict):
            raise _invalid()
        worker = artifact.get("worker_run_id")
        if not isinstance(worker, str) or artifact["result"].get("run_id") != worker:
            raise RevisionReadError(500, "cross_run_evidence")
    for key in (
        "vulnerabilities",
        "evidence_snapshots",
        "revision_history",
        "revalidation_history",
        "binding_outcomes",
    ):
        for row in _objects(document.get(key, [])):
            if row.get("run_id") != run_id:
                raise RevisionReadError(500, "cross_run_evidence")
            _strings(
                row,
                "run_id",
                "worker_run_id",
                "intent_id",
                "snapshot_id",
                "transaction_id",
                "field",
                "quote",
                "vulnerability_id",
            )
            if key == "evidence_snapshots":
                transaction = row.get("masked_transaction", {})
                if not isinstance(transaction, dict):
                    if allow_empty_slots:
                        row["masked_transaction"] = {}
                        continue
                    raise _invalid()
                # Tool records are scoped to the snapshot's worker. Proxy and older
                # records can carry the enclosing run ID or omit the field.
                transaction_run = transaction.get("run_id", run_id)
                worker = row.get("worker_run_id", "")
                if transaction_run != run_id and not (worker.strip() and transaction_run == worker):
                    raise RevisionReadError(500, "cross_run_evidence")
            if key == "revalidation_history" and row.get("fresh_snapshot") is not None:
                _prepare_owned_records({"evidence_snapshots": [row["fresh_snapshot"]]}, run_id)
            if key == "revision_history":
                _prepare_owned_records(row, run_id)
            if key == "binding_outcomes":
                if type(row.get("accepted")) is not bool:
                    raise _invalid()
                if not row["accepted"]:
                    # The legacy record may lack a quote, or echo it in free-form detail.
                    quote = row.get("quote")
                    if quote and isinstance(quote, str) and quote in str(row.get("detail", "")):
                        row.pop("detail", None)
                    row["quote"] = ""


def _archive_bytes(directory: int, run_dir: Path, meta: dict, limit: int | None) -> bytes:
    filename = _filename(run_dir, meta["revision"], meta.get("json_path"))
    try:
        return _read_bytes(directory, filename, limit)
    except FileNotFoundError as exc:
        raise RevisionReadError(410, "revision_file_missing") from exc
    except OSError as exc:
        raise _file_error(exc) from exc


def _validate_revision_identity(raw: dict, run_id: str, revision: int) -> str:
    settlement = raw.get("settlement")
    expected = EXPORT_SCHEMA_VERSION if revision == 0 or (
        isinstance(settlement, dict) and settlement.get("parent")
        and raw.get("schema_version") == EXPORT_SCHEMA_VERSION
    ) else REPORT_REVISION_SCHEMA_VERSION
    if raw.get("schema_version") != expected:
        raise RevisionReadError(422, "revision_schema_unsupported")
    if raw.get("run_id") != run_id or (
        (revision or "revision" in raw)
        and (type(raw.get("revision")) is not int or raw["revision"] != revision)
    ):
        raise RevisionReadError(409, "revision_identity_mismatch")
    return expected


def _verified_original_reference(raw, run_id, receipt_public_key):
    if "original_evidence" not in raw:
        return None
    reference = raw["original_evidence"]
    if not isinstance(reference, dict) or "ids" not in reference:
        raise _invalid()
    try:
        checked = reference_record(
            run_id, reference["ids"], reference.get("reason"), receipt_public_key
        )
    except ValueError as exc:
        raise RevisionReadError(422, "original_reference_unverifiable") from exc
    if reference != checked:
        raise _invalid()
    return checked


def _view(
    raw: dict,
    meta: dict,
    loaded: bool,
    item_id: str | None,
    expand_items: bool,
) -> dict:
    revision, run_id = meta["revision"], meta["run_id"]
    _strings(
        raw,
        "note",
        "status",
        "stop_reason",
        "final_synthesis",
        "objective_outcome",
        "synthesis_status",
        "generated_at",
    )
    if "incomplete_work" in raw:
        _objects(raw["incomplete_work"])
    report = sanitize_output(raw)
    report.setdefault("original_evidence", {"status": "legacy_unknown", "ids": []})
    vulns = _index(_objects(report.get("vulnerabilities")), "vulnerability_id")
    snaps = _index(_objects(report.get("evidence_snapshots")), "snapshot_id")
    empty_ids = {sid for sid, snap in snaps.items() if _empty_snapshot(snap)}
    citations_by_id = {sid: _citation(snap, empty=sid in empty_ids) for sid, snap in snaps.items()}
    ambiguous = {
        sid for sid, citation in citations_by_id.items() if citation["quote_check"] == "ambiguous"
    }
    for sid in ambiguous:
        snaps[sid]["quote_span"] = None
    for entry in report.get("revision_history", []):
        spans = entry.get("quote_spans", {})
        if not isinstance(spans, dict):
            raise _invalid()
        for sid in ambiguous.intersection(spans):
            spans[sid] = None
    outcomes = _index(_objects(report.get("vulnerability_outcomes", [])), "vulnerability_id")
    rejected = {}
    for binding in _objects(report.get("binding_outcomes", [])):
        if not binding["accepted"]:
            record = {k: binding.get(k, "") for k in ("transaction_id", "field", "reason_code")}
            rejected.setdefault(binding.get("vulnerability_id"), []).append(record)

    items = []
    selected = None
    for vid, vuln in vulns.items():
        finding = vuln.get("finding")
        ids = vuln.get("snapshot_ids", [])
        if (
            not isinstance(finding, dict)
            or not isinstance(ids, list)
            or not all(isinstance(i, str) and i in snaps for i in ids)
        ):
            raise _invalid()
        _strings(finding, "check", "verdict", "target", "title", "reason_code", "rationale")
        citations = []
        for sid in ids:
            snap = snaps[sid]
            if any(snap.get(key) != vuln.get(key) for key in ("worker_run_id", "intent_id")):
                raise _invalid()
            for key in ("check", "target"):
                stored = snap.get("finding_" + key)
                if stored and key in finding and stored != finding[key]:
                    raise _invalid()
            citations.append(citations_by_id[sid])
        outcome = outcomes.get(vid, {})
        search = outcome.get("search")
        if search is None:
            search = _UNKNOWN
        elif not isinstance(search, dict):
            raise _invalid()
        refused = rejected.get(vid, [])
        state, reason = _state(revision, citations, refused, search, empty_ids)
        if state == "no_match_complete" and (
            type(outcome.get("discovered_count")) is not int or outcome["discovered_count"] != 0
        ):
            state = _UNKNOWN
        summary = {"vulnerability_id": vid, "evidence_state": state}
        if reason is not None:
            summary["unverified_reason"] = reason
        item = {**summary, "verdict": finding.get("verdict", _UNKNOWN), "snapshot_ids": ids}
        detail = {"finding": finding, "search": search, "snapshots": citations, "rejected": refused}
        if expand_items:
            item.update(detail)
        items.append(item)
        if vid == item_id:
            selected = {
                **summary,
                "run_id": run_id,
                "revision": revision,
                "run_loaded": loaded,
                **detail,
            }
    if item_id is not None:
        if selected is None:
            raise RevisionReadError(404, "vulnerability_not_found")
        return selected
    report.setdefault("binding_outcomes", _UNKNOWN)
    return {
        "run_id": run_id,
        "revision": revision,
        "schema_version": raw["schema_version"],
        "run_loaded": loaded,
        "created_at": report.get("generated_at", sanitize_output(meta.get("created_at", _UNKNOWN))),
        "note": report.get("note", sanitize_output(meta.get("note", _UNKNOWN))),
        "conclusion": {
            k: report.get(k, _UNKNOWN)
            for k in (
                "status",
                "stop_reason",
                "objective_outcome",
                "synthesis_status",
                "final_synthesis",
                "incomplete_work",
            )
        },
        "items": items,
        "report": report,
    }


def _file_error(exc: OSError) -> RevisionReadError:
    if exc.errno in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR, errno.EACCES, errno.EPERM):
        return RevisionReadError(403, "unsafe_revision_path")
    return _invalid()


@contextmanager
def _sqlite_revision_snapshot(archive):
    from base_harness.settlement import VERSION as V2_RULESET

    with archive.connect(private_read=True) as db:
        if not db.in_transaction:
            db.execute("BEGIN")
        ruleset = sqlite_revision_ruleset(db)
        if ruleset not in (None, V2_RULESET, APPROVAL_WORKFLOW_VERSION):
            raise RevisionReadError(422, "revision_schema_unsupported")
        yield db, ruleset


def load_archive_revision_history(archive):
    """Use the structured approval snapshot while preserving the legacy CLI metadata."""
    from .approval_revision_read import read_approval_revision_history

    with _sqlite_revision_snapshot(archive) as (db, ruleset):
        if ruleset == APPROVAL_WORKFLOW_VERSION:
            return read_approval_revision_history(db)
        archive.identity(db)
        rows = _sqlite_revision_metas(db)
    return {"current_revision": rows[-1]["revision"] if rows else None, "revisions": rows}


def _sqlite_revision_metas(db):
    return [
        json.loads(raw)
        for (raw,) in db.execute("SELECT meta FROM main.public_reports ORDER BY revision")
    ]


def _verified_revision_meta(raw_meta, run_id, revision):
    if raw_meta is None:
        raise _invalid()
    meta = _decode_json(raw_meta)
    if meta.get("run_id") != run_id or (
        type(meta.get("revision")) is not int or meta["revision"] != revision
    ):
        raise RevisionReadError(409, "revision_identity_mismatch")
    _strings(meta, "created_at", "note")
    return meta


def _verify_revision_document(raw, run_id, revision, receipt_public_key, *, allow_empty_slots=False):
    _validate_revision_identity(raw, run_id, revision)
    reference = _verified_original_reference(raw, run_id, receipt_public_key)
    _prepare_owned_records(raw, run_id, allow_empty_slots=allow_empty_slots)
    return reference


def verified_archive_report(data, raw_meta, run_id, revision, receipt_public_key):
    """Check the registered SQLite JSON's identity, provenance and original reference."""
    _verified_revision_meta(raw_meta, run_id, revision)
    raw = _decode_json(data)
    return raw, _verify_revision_document(raw, run_id, revision, receipt_public_key)


@contextmanager
def _selected_revision_snapshot(archive, run_id):
    with ExitStack() as stack:
        try:
            snapshot = stack.enter_context(archive.revision_snapshot(run_id))
        except RevisionReadError as exc:
            if exc.code not in ("revision_unreadable", "revision_identity_mismatch"):
                raise
            # Approval reads historically validate the selected revision and its
            # ancestors, even when a later registration or the run row is damaged.
            try:
                path_identity = archive._check_revision_path()
                try:
                    with _sqlite_revision_snapshot(archive) as (db, ruleset):
                        if ruleset != APPROVAL_WORKFLOW_VERSION:
                            raise exc
                        yield db, ruleset, None
                finally:
                    if archive._check_revision_path() != path_identity:
                        raise TrafficStoreBusy("archive replaced during report read")
            except FileNotFoundError as missing:
                raise TrafficStoreBusy("archive replaced during report read") from missing
            except _UnsafeRunDatabasePath as unsafe:
                raise RevisionReadError(403, "unsafe_revision_path") from unsafe
        else:
            yield snapshot


def _selected_sqlite_view(
    archive,
    run_id,
    revision,
    item_id,
    loaded,
    input_limit,
    expand_items,
    receipt_public_key,
):
    from .approval_revision_read import read_approval_revision_view

    try:
        with _selected_revision_snapshot(archive, run_id) as (db, ruleset, head):
            if ruleset == APPROVAL_WORKFLOW_VERSION:
                return read_approval_revision_view(
                    db,
                    run_id,
                    revision,
                    item_id,
                    loaded,
                    input_limit,
                    expand_items=expand_items,
                )
            if head is None or revision > head:
                raise RevisionReadError(404, "revision_not_found")
            limit = MAX_REPORT if input_limit is None else min(input_limit, MAX_REPORT)
            row = db.execute(
                "SELECT CASE WHEN length(CAST(meta AS BLOB))<=? THEN CAST(meta AS BLOB) END, "
                "CASE WHEN typeof(json)='blob' AND length(json)<=? THEN json END, "
                "CASE WHEN typeof(json)='blob' THEN length(json) END "
                "FROM main.public_reports WHERE revision=?",
                (MAX_EVENT, limit, revision),
            ).fetchone()
            if row is None:
                raise RevisionReadError(404, "revision_not_found")
            raw_meta, data, size = row
            if size is not None and size > limit:
                raise RevisionReadError(413, "export_too_large")
            if data is None:
                raise _invalid()
            try:
                meta = _verified_revision_meta(raw_meta, run_id, revision)
                raw = _decode_json(data)
                _verify_revision_document(
                    raw, run_id, revision, receipt_public_key, allow_empty_slots=True
                )
                decision = verified_revision_decision(db, run_id, revision, head, ruleset, raw)
                if decision is not None:
                    outcome = ObjectiveOutcome(decision["objective_outcome"])
                    _validate_json_verdict(raw, decision, outcome)
                    if any(
                        key in raw and raw[key] != decision[key]
                        for key in ("status", "stop_reason")
                    ):
                        raise _invalid()
                return _view(raw, meta, loaded, item_id, expand_items)
            except (ValueError, TypeError, RecursionError) as exc:
                raise _invalid() from exc
    except RevisionReadError as exc:
        if exc.code == "run_not_found":
            raise FileNotFoundError from exc
        raise


def load_revision_view(
    run_dir: Path,
    run_id: str,
    revision: int | None,
    item_id: str | None,
    loaded: bool,
    *,
    run_fd: int | None = None,
    expand_items: bool = False,
    input_limit: int | None = None,
    receipt_public_key: bytes | None = None,
    archive_path: Path | None = None,
    standalone: bool = False,
) -> dict:
    """Read only the manifest and the registered local archive, through pinned directory FDs."""
    try:
        from base_harness.run_db import NAME

        from .approval_revision_read import read_approval_revision_view

        path = Path(".") if run_fd is not None else run_dir
        with ExitStack() as stack:
            parent = stack.enter_context(open_directory(path, parent_fd=run_fd))
            archive = RunDB(archive_path or run_dir / NAME, standalone=standalone)
            legacy_dir = None
            if archive.path.exists() or archive.path.is_symlink():
                if revision is not None:
                    return _selected_sqlite_view(
                        archive,
                        run_id,
                        revision,
                        item_id,
                        loaded,
                        input_limit,
                        expand_items,
                        receipt_public_key,
                    )
                with _sqlite_revision_snapshot(archive) as (db, ruleset):
                    if ruleset == APPROVAL_WORKFLOW_VERSION:
                        return read_approval_revision_view(
                            db,
                            run_id,
                            revision,
                            item_id,
                            loaded,
                            input_limit,
                            expand_items=expand_items,
                        )
                    if archive.identity(db) != run_id:
                        raise RevisionReadError(409, "revision_identity_mismatch")
                    history = {
                        "run_id": run_id,
                        "schema_version": REPORT_HISTORY_SCHEMA_VERSION,
                        "revisions": _sqlite_revision_metas(db),
                    }
            else:
                if archive_path is not None:
                    raise FileNotFoundError
                # Read-only compatibility for previously registered historical files. These
                # bytes are never consumed by publishing or SQLite backup.
                legacy_dir = stack.enter_context(
                    open_directory(Path("revisions"), parent_fd=parent)
                )
                history = _decode_json(_read_bytes(legacy_dir, "report.history.json", input_limit))
            if history.get("run_id") != run_id:
                raise RevisionReadError(409, "revision_identity_mismatch")
            if (
                type(history.get("schema_version")) is not int
                or history["schema_version"] != REPORT_HISTORY_SCHEMA_VERSION
            ):
                raise RevisionReadError(422, "revision_schema_unsupported")
            metas = {}
            for meta in _objects(history.get("revisions")):
                if meta.get("run_id") != run_id:
                    raise RevisionReadError(409, "revision_identity_mismatch")
                _strings(meta, "created_at", "note")
                number = meta.get("revision")
                if type(number) is not int or not 0 <= number <= 9999 or number in metas:
                    raise _invalid()
                metas[number] = meta
            if revision is not None:
                if revision not in metas:
                    raise RevisionReadError(404, "revision_not_found")
                meta = metas[revision]
                raw = _decode_json(_archive_bytes(legacy_dir, run_dir, meta, input_limit))
                _verify_revision_document(
                    raw, run_id, revision, receipt_public_key, allow_empty_slots=True
                )
                return _view(raw, meta, loaded, item_id, expand_items)
            rows = []
            for number in sorted(metas):
                meta = metas[number]
                _prepare_owned_records(meta, run_id)
                row = sanitize_output(
                    {key: meta.get(key, value) for key, value in _META_DEFAULTS.items()}
                )
                row.update(
                    run_id=run_id,
                    revision=number,
                    registered=True,
                    readable=None,
                    unreadable_reason=None,
                )
                rows.append(row)
            return {"run_id": run_id, "run_loaded": loaded, "revisions": rows}
    except FileNotFoundError as exc:
        if loaded and revision is None:
            return {"run_id": run_id, "run_loaded": True, "revisions": []}
        raise RevisionReadError(404, "revision_not_found" if loaded else "run_not_found") from exc
    except OSError as exc:
        raise _file_error(exc) from exc
    except (ValueError, TypeError, RecursionError) as exc:
        raise _invalid() from exc
