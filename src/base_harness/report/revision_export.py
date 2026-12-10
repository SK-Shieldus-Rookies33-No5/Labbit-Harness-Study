"""Deterministic attachments produced only from a registered, sanitized revision."""

from __future__ import annotations

import csv
import errno
import io
import os
import re
import stat
from contextlib import contextmanager, suppress
from dataclasses import asdict
from pathlib import Path
from zipfile import ZipFile

from base_harness.errors import RevisionReadError
from base_harness.settlement import canonical
from base_harness.types import CSV_COLUMNS

from .approval_validation import APPROVAL_REPORT_SCHEMA
from .exporter import _dump_json_bytes, _write_zip_member, sanitize_csv_cell, sanitize_zip_token
from .revision_view import load_revision_view, open_directory

TRACE_SCHEMA = "base-harness-revision-trace-1"
ZIP_SCHEMA = "base-harness-revision-export-1"
APPROVAL_TRACE_SCHEMA = "base-harness-revision-trace-2"


def _csv_bytes(records: list[dict]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for record in records:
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
        writer.writerow(
            [
                sanitize_csv_cell(
                    fields.get(k, ""), redact_paths=k not in ("target", "evidence_quotes")
                )
                for k in CSV_COLUMNS
            ]
        )
    return buf.getvalue().encode()


def _check_limit(size: int, limit: int) -> None:
    if size > limit:
        raise RevisionReadError(413, "export_too_large")


def _zip_bytes(trace: dict, limit: int) -> bytes:
    report = trace["report"]
    run_id = trace["run_id"]
    vulns, snapshots = report["vulnerabilities"], report["evidence_snapshots"]
    buf = io.BytesIO()
    with ZipFile(buf, "w") as archive:
        members = []
        expanded = 0

        def add(name: str, kind: str, identity: str, data: bytes) -> None:
            nonlocal expanded
            expanded += len(data)
            _check_limit(expanded, limit)
            members.append(
                _write_zip_member(archive, arcname=name, kind=kind, record_id=identity, data=data)
            )

        add("vulnerabilities.csv", "vulnerabilities_csv", run_id, _csv_bytes(vulns))
        add("vulnerabilities.json", "vulnerabilities_json", run_id, _dump_json_bytes(vulns))
        for index, vuln in enumerate(vulns, 1):
            vid = vuln["vulnerability_id"]
            token = sanitize_zip_token(vid, f"vuln_{index}")
            add(
                f"vulnerabilities/{index:04d}_{token}.json",
                "vulnerability",
                vid,
                _dump_json_bytes(vuln),
            )
        evidence_members = {}
        for index, snapshot in enumerate(snapshots, 1):
            sid = snapshot["snapshot_id"]
            token = sanitize_zip_token(sid, f"snap_{index}")
            name = f"evidence/{index:04d}_{token}.json"
            evidence_members[sid] = name
            add(name, "evidence_snapshot", sid, _dump_json_bytes(snapshot))
        for item in trace["items"]:
            for citation in item["snapshots"]:
                citation["evidence_member"] = evidence_members[citation["snapshot_id"]]
        add("trace.json", "revision_trace", run_id, _dump_json_bytes(trace))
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
            "members": [asdict(member) for member in members],
        }
        add("manifest.json", "manifest", run_id, _dump_json_bytes(manifest))
    return buf.getvalue()


def _approval_zip_bytes(trace: dict, trace_json: bytes, limit: int) -> bytes:
    buf = io.BytesIO()
    expanded = len(trace_json)
    _check_limit(expanded, limit)
    with ZipFile(buf, "w") as archive:
        _write_zip_member(
            archive, arcname="trace.json", kind="revision_trace",
            record_id=trace["run_id"], data=trace_json,
        )
        index = 0
        for _, record in sorted(trace["work_records"].items()):
            for copy in sorted(record["evidence"], key=lambda row: row["key"]):
                data = canonical(copy["data"]).encode()
                expanded += len(data)
                _check_limit(expanded, limit)
                _write_zip_member(
                    archive, arcname=f"evidence/{index:04d}.json",
                    kind="work_evidence", record_id=copy["key"], data=data,
                )
                index += 1
    return buf.getvalue()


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
            if trace["schema_version"] == APPROVAL_REPORT_SCHEMA:
                trace["schema_version"] = APPROVAL_TRACE_SCHEMA
                trace_json = _dump_json_bytes(trace)
                data = (
                    trace_json if fmt == "json" else _approval_zip_bytes(trace, trace_json, limit)
                )
            else:
                trace["schema_version"] = TRACE_SCHEMA
                data = _dump_json_bytes(trace) if fmt == "json" else _zip_bytes(trace, limit)
            _check_limit(len(data), limit)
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
