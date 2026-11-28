"""GET-only HTTP boundary for a local archive reader."""

import json
import os
import re
import sqlite3
import sys
from functools import partial
from urllib.parse import unquote_plus

from base_harness.engine import RunManager
from base_harness.errors import RevisionReadError, TrafficStoreBusy
from base_harness.run_db import REVISION_DIRECTORY_READ_SUPPORTED, RunDB, RunReportNotPublished
from base_harness.types import RunLifecycleStatus

from .api import _RUN_ID_RE, LocalRunServer, ServerConfig, _HttpApiError, _RunHttpHandler

_RUN_PATH = re.compile(
    r"/runs/([^/]+)(?:/(state|events(?:/stream)?|traffic|"
    r"report/revisions(?:/(?:0|[1-9][0-9]{0,3})(?:/published/(?:json|markdown))?)?))?"
)
_STATUS_QUERIES = {f"status={status.value}" for status in RunLifecycleStatus}
_QUERY_KEYS = {
    "events": frozenset({"after_seq", "limit"}),
    "events/stream": frozenset({"after_seq"}),
    "traffic": frozenset({"limit", "offset", "as_of_seq", "text_query"}),
}
_MAX_SAFE_INTEGER = 9_007_199_254_740_991
_UINT = re.compile(r"0|[1-9][0-9]{0,15}")
_FORM_VALUE = re.compile(r"(?:[A-Za-z0-9*_.~+\-]|%[0-9A-Fa-f]{2}){1,2400}")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_WHITE_SPACE = re.compile(r"[ \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+")
_RECORD_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_EVENT_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
_CONTROL_FRAMES = frozenset({"stream_end", "stream_timeout"})
_EVENT_TIME = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})"
)
_PUBLISHED_FORMATS = {
    "json": ("application/json", "json"),
    "markdown": ("text/markdown", "md"),
}


def is_readable_run_id(run_id: str) -> bool:
    return _RUN_ID_RE.fullmatch(run_id) is not None and ".." not in run_id


def _valid_query(query: str, resource: str | None) -> bool:
    allowed = _QUERY_KEYS.get(resource, ())
    seen = set()
    for option in query.split("&"):
        key, _, value = option.partition("=")
        if key not in allowed or key in seen:
            return False
        seen.add(key)
        if key == "text_query":
            if len(value) > 2400 or not _FORM_VALUE.fullmatch(value):
                return False
            try:
                decoded = unquote_plus(value, errors="strict")
            except UnicodeDecodeError:
                return False
            if len(decoded) > 200 or _CONTROL.search(decoded) or _WHITE_SPACE.fullmatch(decoded):
                return False
        elif not _UINT.fullmatch(value):
            return False
        elif key == "limit":
            if not 1 <= int(value) <= 500:
                return False
        elif int(value) > _MAX_SAFE_INTEGER:
            return False
    return True


def _public_id(value):
    return value if isinstance(value, str) and _RECORD_ID.fullmatch(value) else ""


def _public_number(value):
    return value if type(value) is int and 0 <= value <= _MAX_SAFE_INTEGER else 0


def _archive_read(operation, *args):
    try:
        return operation(*args)
    except RunReportNotPublished as exc:
        raise _HttpApiError(409, "run_not_finished", "run has not published a report") from exc
    except (sqlite3.Error, KeyError, ValueError, TypeError, OSError) as exc:
        raise _HttpApiError(500, "internal_error", "archive is unreadable") from exc


def _archive_stamp(path):
    try:
        label = path.lstat()
    except FileNotFoundError as exc:
        raise TrafficStoreBusy("archive replaced during stream read") from exc
    return label.st_dev, label.st_ino, label.st_size, label.st_ctime_ns


class _ReadOnlyRunHandler(_RunHttpHandler):
    def __init__(
        self, *args, revision_files=True, read_approval_attachment=None,
        read_portable_attachment=None,
    ):
        self._revision_files = revision_files
        self._read_approval_attachment = read_approval_attachment
        self._read_portable_attachment = read_portable_attachment
        super().__init__(*args)

    def parse_request(self) -> bool:
        if not super().parse_request():
            return False
        port = self.server.server_port
        host = "127.0.0.1" if port == 80 else f"127.0.0.1:{port}"
        if self.headers.get_all("Host") != [host]:
            return self._deny(403, "invalid_host", "loopback Host required")
        if self.command != "GET":
            return self._deny(405, "method_not_allowed", "GET required", headers={"Allow": "GET"})
        if (
            self.headers.get_all("Content-Length") not in (None, ["0"])
            or "Transfer-Encoding" in self.headers
            or "Expect" in self.headers
            or "Upgrade" in self.headers
        ):
            return self._deny(400, "invalid_request", "body or protocol change is not allowed")

        # BaseHTTPRequestHandler can normalize leading slashes in self.path.
        target = self.requestline.split()[1]
        path, separator, query = target.partition("?")
        match = _RUN_PATH.fullmatch(path)
        if path != "/runs" and (match is None or not is_readable_run_id(match[1])):
            return self._deny(404, "not_found", "endpoint not found")
        resource = match[2] if match else None
        if (resource in {"events", "events/stream"} and "Last-Event-ID" in self.headers) or (
            resource == "events"
            and any(
                "text/event-stream" in value.lower() for value in self.headers.get_all("Accept", [])
            )
        ):
            return self._deny(400, "invalid_query_param", "event header is not allowed")
        if separator and not (
            query in _STATUS_QUERIES if path == "/runs" else _valid_query(query, resource)
        ):
            return self._deny(400, "invalid_query_param", "query is not allowed")
        if not self._revision_files and re.fullmatch(r"report/revisions/[0-9]+", resource or ""):
            return self._deny(501, "revision_unavailable", "revision files unsupported")
        return True

    def _handle_get_snapshot(self, run_id, query):
        return _archive_read(super()._handle_get_snapshot, run_id, query)

    def _handle_get_events(self, run_id, query):
        return _archive_read(super()._handle_get_events, run_id, query)

    def _report_archive(self, run_id):
        manager = self.server.manager
        if type(manager) is RunManager:
            return manager.report_archive(run_id)
        lookup = getattr(manager, "archive", None)
        if not callable(lookup):
            raise NotImplementedError("public archive not configured")
        archive = _archive_read(lookup, run_id)
        if not isinstance(archive, RunDB):
            raise NotImplementedError("SQLite public archive not configured")
        return archive, False

    def _handle_report_revisions(self, run_id, query):
        if self._revision_files:
            return super()._handle_report_revisions(run_id, query)
        self._require_query(query)
        archive, consider_legacy = self._report_archive(run_id)
        with archive.revision_snapshot(run_id, consider_legacy=consider_legacy) as (_, _, head):
            rows = [] if head is None else [{
                "run_id": run_id, "revision": head, "registered": True,
                "readable": None, "unreadable_reason": None,
            }]
        self._send_json(200, {"run_id": run_id, "latest_only": True, "revisions": rows})

    def _send_published(self, run_id, fmt, revision=None, *, candidate=None):
        if (
            not self._revision_files
            and revision is not None
            and fmt in _PUBLISHED_FORMATS
            and candidate is None
        ):
            reader = self._read_portable_attachment
            if reader is None:
                raise NotImplementedError("SQLite public attachment reader not configured")
            archive, consider_legacy = self._report_archive(run_id)
            with archive.revision_snapshot(run_id, consider_legacy=consider_legacy) as (
                db, ruleset, head,
            ):
                if head is None or revision > head:
                    raise RevisionReadError(404, "revision_not_found")
                content, load_result, ref = reader(
                    archive, db, ruleset, run_id, revision, fmt,
                    limit=self.server.config.max_export_bytes,
                )
                if load_result is not None:
                    self._verify_published(
                        fmt, content, load_result,
                        verified_revision=revision, verified_reference=ref,
                    )
            mime, suffix = _PUBLISHED_FORMATS[fmt]
            filename = f"{run_id}.rev-{revision:04d}.{suffix}"
            self._send_attachment(content, f"{mime}; charset=utf-8", filename)
            return
        reader = self._read_approval_attachment
        if reader and revision is not None and fmt in _PUBLISHED_FORMATS and candidate is None:
            content = reader(run_id, revision, fmt, limit=self.server.config.max_export_bytes)
            if content is not None:
                mime, suffix = _PUBLISHED_FORMATS[fmt]
                filename = f"{run_id}.rev-{revision:04d}.{suffix}"
                self._send_attachment(content, f"{mime}; charset=utf-8", filename)
                return
        super()._send_published(run_id, fmt, revision, candidate=candidate)

    def _handle_get_state(self, run_id, query):
        self._require_query(query)
        state = _archive_read(self.server.manager.get_state, run_id)
        if state.run_id != run_id:
            raise _HttpApiError(500, "internal_error", "archive state identity mismatch")
        objective = f"objective:{run_id}"
        nodes = {}
        for node in state.nodes:
            is_objective = node.kind == "objective" and node.node_id == objective
            is_intent = (
                node.kind == "intent"
                and node.node_id.startswith("intent:")
                and _public_id(node.node_id.removeprefix("intent:"))
            )
            if is_objective or is_intent:
                nodes[node.node_id] = {"node_id": node.node_id, "kind": node.kind}
        edges = {}
        for edge in state.edges:
            if (
                edge.relation == "scheduled"
                and edge.source_id == objective
                and objective in nodes
                and nodes.get(edge.target_id, {}).get("kind") == "intent"
            ):
                edges[edge.target_id] = {
                    "source_id": objective,
                    "target_id": edge.target_id,
                    "relation": "scheduled",
                }
        summaries = []
        for summary in state.summaries:
            intent = _public_id(summary.intent_id)
            worker = _public_id(summary.worker_run_id)
            if intent or worker:
                summaries.append(
                    {
                        "intent_id": intent,
                        "worker_run_id": worker,
                        "round_index": _public_number(summary.round_index),
                        "stop_reason": summary.stop_reason.value,
                    }
                )
        self._send_json(
            200,
            {
                "run_id": run_id,
                "nodes": list(nodes.values()),
                "edges": list(edges.values()),
                "summaries": summaries,
            },
        )

    def _event_payload(self, event, run_id):
        if event.run_id != run_id or not _public_number(event.seq):
            raise _HttpApiError(500, "internal_error", "archive event identity mismatch")
        name = event.event
        if not isinstance(name, str) or not _EVENT_NAME.fullmatch(name) or name in _CONTROL_FRAMES:
            name = "unrecognized_event"
        return {
            "seq": event.seq,
            "ts": event.ts if isinstance(event.ts, str) and _EVENT_TIME.fullmatch(event.ts) else "",
            "run_id": run_id,
            "event": name,
            "round_index": _public_number(event.round_index),
            "intent_id": _public_id(event.intent_id),
            "worker_run_id": _public_id(event.worker_run_id),
        }

    def _validate_stream_start(self, run_id, cursor):
        self._stream_path = self.server.manager.archive(run_id).path
        self._stream_stamp = _archive_stamp(self._stream_path)
        snapshot = _archive_read(self.server.manager.get_snapshot, run_id)
        self._verify_stream_archive()
        if cursor > snapshot.last_event_seq:
            raise _HttpApiError(400, "invalid_query_param", "cursor is beyond the archive")

    def _verify_stream_archive(self):
        if self._stream_stamp != _archive_stamp(self._stream_path) or any(
            os.path.lexists(f"{self._stream_path}{suffix}")
            for suffix in ("-wal", "-shm", "-journal")
        ):
            raise TrafficStoreBusy("archive changed during stream read")

    def _stream_page(self, run_id, cursor, limit, intent_id):
        self._verify_stream_archive()
        page = super()._stream_page(run_id, cursor, limit, intent_id)
        self._verify_stream_archive()
        return page

    def _write_sse_frame(self, event_name, data, *, event_id):
        if event_name in _CONTROL_FRAMES:
            self._verify_stream_archive()
        if event_name == "stream_end":
            data = {key: data[key] for key in ("run_id", "status", "last_seq", "reason")}
        super()._write_sse_frame(event_name, data, event_id=event_id)

    def handle_expect_100(self) -> bool:
        return self._deny(400, "invalid_request", "request body is not allowed")

    def end_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def _deny(self, status, code, message, *, headers=None) -> bool:
        self.close_connection = True
        print(
            json.dumps({"event": "read_request_denied", "code": code, "status": status}),
            file=sys.stderr,
        )
        self._send_error_json(status, code, message, headers=headers)
        return False


class LocalReadOnlyRunServer(LocalRunServer):
    """Loopback-only listener that owns its archive manager."""

    _handler_class = _ReadOnlyRunHandler

    def __init__(
        self, manager: RunManager, *, port: int, read_approval_attachment=None,
        read_portable_attachment=None,
    ):
        super().__init__(manager, ServerConfig(port=port, owns_manager=True))
        self._handler_class = partial(
            _ReadOnlyRunHandler,
            revision_files=REVISION_DIRECTORY_READ_SUPPORTED,
            read_approval_attachment=read_approval_attachment,
            read_portable_attachment=read_portable_attachment,
        )
