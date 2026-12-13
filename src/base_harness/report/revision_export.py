"""Deterministic attachments produced only from a registered, sanitized revision."""

from __future__ import annotations

import errno
import os
import re
import stat
import tempfile
from contextlib import contextmanager, suppress
from dataclasses import asdict
from pathlib import Path
from zipfile import ZipFile

from base_harness.errors import RevisionReadError
from base_harness.types import CSV_COLUMNS

from .approval_validation import APPROVAL_REPORT_SCHEMA
from .exporter import (
    _MAX_ZIP_MEMBERS,
    _check_record,
    _check_size,
    _csv_chunks,
    _ExportTooLarge,
    _json_chunks,
    _LimitedOutput,
    _ZipMembers,
    sanitize_csv_cell,
    sanitize_zip_token,
)
from .revision_view import load_revision_view, open_directory

TRACE_SCHEMA = "base-harness-revision-trace-1"
ZIP_SCHEMA = "base-harness-revision-export-1"
APPROVAL_TRACE_SCHEMA = "base-harness-revision-trace-2"


def _csv_rows(records: list[dict], limit: int):
    yield CSV_COLUMNS
    for record in records:
        _check_record(record, limit)
        finding = record["finding"]
        refs = finding.get("evidence", [])
        # IDs and lifecycle columns belong to the record, even if a finding has extra keys.
        fields = {
            k: record.get(k, "")
            for k in (
                "run_id",
                "vulnerability_id",
                "intent_id",
                "worker_run_id",
                "status",
                "revalidation_status",
            )
        }
        fields.update(
            {
                k: finding.get(k, "")
                for k in (
                    "check",
                    "verdict",
                    "title",
                    "target",
                    "reason_code",
                    "rationale",
                    "remediation",
                )
            }
        )
        fields["snapshot_ids"] = "; ".join(record.get("snapshot_ids", []))
        fields["evidence_call_ids"] = "; ".join(r["call_id"] for r in refs if r.get("call_id"))
        fields["evidence_quotes"] = "; ".join(
            (f"{r['field']}: " if r.get("field") else "") + r["quote"]
            for r in refs
            if r.get("quote")
        )
        for key in ("missing_evidence", "limitations", "next_checks"):
            values = finding.get(key, [])
            if not isinstance(values, list):
                raise RevisionReadError(422, "revision_unreadable")
            fields[key] = "; ".join(values)
        yield [
            sanitize_csv_cell(
                fields.get(k, ""), redact_paths=k not in ("target", "evidence_quotes")
            )
            for k in CSV_COLUMNS
        ]


def _write_zip(trace: dict, output: _LimitedOutput) -> None:
    report = trace["report"]
    if (report.get("finding_detail") or {}).get("available") is False:
        raise RevisionReadError(422, "finding_detail_unavailable")
    run_id = trace["run_id"]
    vulns, snapshots = report["vulnerabilities"], report["evidence_snapshots"]
    _check_size(4 + len(vulns) + len(snapshots), _MAX_ZIP_MEMBERS)
    with ZipFile(output, "w") as archive:
        writer = _ZipMembers(archive, output.limit)
        add = writer.add
        rows = _csv_rows(vulns, output.limit)
        add("vulnerabilities.csv", "vulnerabilities_csv", run_id, _csv_chunks(rows, output.limit))
        add("vulnerabilities.json", "vulnerabilities_json", run_id, _json_chunks(vulns))
        for index, vuln in enumerate(vulns, 1):
            vid = vuln["vulnerability_id"]
            token = sanitize_zip_token(vid, f"vuln_{index}")
            add(
                f"vulnerabilities/{index:04d}_{token}.json",
                "vulnerability",
                vid,
                _json_chunks(vuln),
            )
        evidence_members = {}
        for index, snapshot in enumerate(snapshots, 1):
            sid = snapshot["snapshot_id"]
            token = sanitize_zip_token(sid, f"snap_{index}")
            name = f"evidence/{index:04d}_{token}.json"
            evidence_members[sid] = name
            add(name, "evidence_snapshot", sid, _json_chunks(snapshot))
        for item in trace["items"]:
            for citation in item["snapshots"]:
                citation["evidence_member"] = evidence_members[citation["snapshot_id"]]
        add("trace.json", "revision_trace", run_id, _json_chunks(trace))
        objective = report.get("objective", "legacy_unknown")
        if isinstance(objective, dict):
            objective = objective.get("objective", "legacy_unknown")
        manifest = {
            "schema_version": ZIP_SCHEMA,
            "trace_schema_version": TRACE_SCHEMA,
            "run_id": run_id,
            "revision": trace["revision"],
            "objective": objective,
            **{k: trace["conclusion"][k] for k in ("status", "stop_reason", "objective_outcome")},
            "vulnerability_count": len(vulns),
            "snapshot_count": len(snapshots),
            "members": (asdict(member) for member in writer.members),
        }
        add("manifest.json", "manifest", run_id, _json_chunks(manifest))


def _write_approval_zip(trace: dict, output: _LimitedOutput) -> None:
    count = sum(len(row["evidence"]) for row in trace["work_records"].values())
    _check_size(1 + count, _MAX_ZIP_MEMBERS)
    with ZipFile(output, "w") as archive:
        writer = _ZipMembers(archive, output.limit)
        writer.add("trace.json", "revision_trace", trace["run_id"], _json_chunks(trace))
        index = 0
        for _, record in sorted(trace["work_records"].items()):
            for copy in sorted(record["evidence"], key=lambda row: row["key"]):
                writer.add(
                    f"evidence/{index:04d}.json", "work_evidence", copy["key"],
                    _json_chunks(copy["data"], canonical=True),
                )
                index += 1


def _serialize(trace: dict, fmt: str, limit: int) -> bytes:
    approval = trace["schema_version"] == APPROVAL_REPORT_SCHEMA
    trace["schema_version"] = APPROVAL_TRACE_SCHEMA if approval else TRACE_SCHEMA
    with tempfile.TemporaryFile() as stream:
        output = _LimitedOutput(stream, limit)
        if fmt == "json":
            for chunk in _json_chunks(trace):
                output.write(chunk)
        elif approval:
            _write_approval_zip(trace, output)
        else:
            _write_zip(trace, output)
        stream.seek(0)
        return stream.read()


@contextmanager
def _child(parent: int, name: str):
    with suppress(FileExistsError):
        os.mkdir(name, mode=0o700, dir_fd=parent)
    os.fsync(parent)  # Persist the child entry, including a concurrent creator's mkdir.
    child = os.open(name, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        yield child
    finally:
        os.close(child)


def _publish(parent: int, revision: int, filename: str, data: bytes) -> None:
    """Publish the bytes served by this request, never reopening an existing attachment."""
    import fcntl  # Only reached after open_directory has pinned the POSIX directory.

    with _child(parent, "exports") as exports, _child(exports, f"rev-{revision:04d}") as folder:
        # Every publisher using the reserved staging name holds the same directory lock.
        # Closing the folder FD releases it, including after process death.
        fcntl.flock(folder, fcntl.LOCK_EX)
        try:
            mode = os.stat(filename, dir_fd=folder, follow_symlinks=False).st_mode
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISREG(mode):
                raise RevisionReadError(403, "unsafe_export_path")
        tmp = ".revision-export.pending"
        try:
            stale = os.stat(tmp, dir_fd=folder, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            if (
                not stat.S_ISREG(stale.st_mode)
                or stale.st_uid != os.geteuid()
                or stale.st_nlink != 1
            ):
                raise RevisionReadError(403, "unsafe_export_path")
            os.unlink(tmp, dir_fd=folder)
        fd = os.open(
            tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=folder
        )
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, filename, src_dir_fd=folder, dst_dir_fd=folder)
            os.fsync(folder)
        finally:
            with suppress(FileNotFoundError):
                os.unlink(tmp, dir_fd=folder)


def export_report_revision(
    run_dir: Path,
    run_id: str,
    revision: int,
    fmt: str,
    limit: int,
    loaded: bool,
    *,
    receipt_public_key: bytes | None = None,
    archive_path: Path | None = None,
) -> bytes:
    if fmt not in ("json", "evidence_zip"):
        raise RevisionReadError(400, "unsupported_revision_export_format")
    if type(revision) is not int or not 0 <= revision <= 9999:
        raise RevisionReadError(400, "invalid_revision")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", run_id) or ".." in run_id:
        raise RevisionReadError(403, "unsafe_revision_path")
    try:
        with open_directory(run_dir) as parent:
            trace = load_revision_view(
                run_dir,
                run_id,
                revision,
                None,
                loaded,
                run_fd=parent,
                expand_items=True,
                input_limit=limit,
                receipt_public_key=receipt_public_key,
                archive_path=archive_path,
            )
            trace["run_loaded"] = None  # Process residency does not belong to a durable artifact.
            try:
                data = _serialize(trace, fmt, limit)
            except _ExportTooLarge as exc:
                raise RevisionReadError(413, "export_too_large") from exc
            except OSError as exc:
                raise RevisionReadError(500, "export_failed") from exc
            suffix = "json" if fmt == "json" else "evidence.zip"
            try:
                if archive_path is None:  # Explicit export copy; mounted archives remain read-only.
                    _publish(parent, revision, f"{run_id}.rev-{revision:04d}.{suffix}", data)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EACCES, errno.EPERM):
                    raise RevisionReadError(403, "unsafe_export_path") from exc
                raise RevisionReadError(500, "export_failed") from exc
            return data
    except FileNotFoundError as exc:
        raise RevisionReadError(404, "revision_not_found" if loaded else "run_not_found") from exc
    except OSError as exc:
        raise RevisionReadError(403, "unsafe_revision_path") from exc
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        raise RevisionReadError(422, "revision_unreadable") from exc
