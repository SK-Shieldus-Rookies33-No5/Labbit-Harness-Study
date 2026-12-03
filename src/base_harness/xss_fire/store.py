"""Durable XSS probe and self-reported fire records.

The public collector writes only through this store. Read methods return metadata;
raw DOM, cookie and screenshot artifacts require an explicit artifact lookup.
"""

from __future__ import annotations

import base64
import binascii
import gzip
import hashlib
import json
import os
import re
import sqlite3
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from secrets import token_hex
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from base_harness.redaction import sanitize_output_text

_PROBE_RE = re.compile(r"__xss_fire_[0-9a-f]{32}\Z")
_FIRE_RE = re.compile(r"[0-9a-f]{32}\Z")
_EVENT_RE = re.compile(r"[A-Za-z0-9_-]{16,80}\Z")
_RUN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_HASH_RE = re.compile(r"[0-9a-f]{64}\Z")
_ARTIFACT_TYPES = {
    "dom": "text/html; charset=utf-8",
    "cookies": "text/plain; charset=utf-8",
    "screenshot": "image/png",
}
_ARTIFACT_LIMITS = {"dom": 2_097_152, "cookies": 16_384, "screenshot": 5_242_880}
_SNAPSHOT_KEYS = frozenset({
    "content_type", "query_keys", "body_field_names", "response_status",
    "parameter_value_sha256", "request_preview",
})
_MAX_TTL_SECONDS = 180 * 86_400
_DEFAULT_TTL_SECONDS = 30 * 86_400
_PreparedArtifact = tuple[str, str, str, int, str | None, bytes | None, str]


class XssFireError(ValueError):
    """A bounded, public-safe error from a probe or fire operation."""

    def __init__(self, code: str, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.status = status


def default_db_path() -> Path:
    """Shared collector/worker/UI location, relative to their common cwd by default."""
    configured = os.environ.get("LABBIT_XSS_FIRE_DB", "runs/xss-fires.sqlite3")
    if not configured.strip():
        raise XssFireError("invalid_db_path", "LABBIT_XSS_FIRE_DB must not be blank")
    return Path(configured).expanduser().resolve()


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(value: datetime) -> str:
    return value.isoformat(timespec="seconds")


def _string(value: Any, name: str, limit: int, *, required: bool = False) -> str:
    if not isinstance(value, str) or len(value) > limit or any(
        ord(character) < 32 and character not in "\t\n" for character in value
    ):
        raise XssFireError("invalid_" + name, f"invalid {name}")
    if required and not value:
        raise XssFireError("invalid_" + name, f"missing {name}")
    return value


def _id(value: str, pattern: re.Pattern[str], name: str) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise XssFireError("invalid_" + name, f"invalid {name}")
    return value


def _safe_request_url(raw: str) -> str:
    """Retain endpoint and query names while dropping all query values and fragments."""
    _string(raw, "url", 4096, required=True)
    if any(character.isspace() for character in raw):
        raise XssFireError("invalid_url", "invalid HTTP request URL")
    try:
        parts = urlsplit(raw)
        if (
            parts.scheme not in {"http", "https"}
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or parts.port == 0
        ):
            raise ValueError("invalid URL")
        pairs = parse_qsl(parts.query, keep_blank_values=True, max_num_fields=80)
    except ValueError as exc:
        raise XssFireError("invalid_url", "invalid HTTP request URL") from exc
    query = urlencode([(key, "[redacted]") for key, _ in pairs], safe="[]")
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", query, ""))


def _http_origin(raw: str, name: str, *, page: bool = False) -> tuple[str, str, int]:
    _string(raw, name, 4096 if page else 512, required=True)
    if any(character.isspace() for character in raw):
        raise XssFireError("invalid_" + name, f"invalid {name}")
    try:
        parts = urlsplit(raw)
        if (
            parts.scheme not in {"http", "https"}
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or parts.port == 0
            or (not page and (parts.path not in {"", "/"} or parts.query or parts.fragment))
        ):
            raise ValueError("not an HTTP origin")
        return (
            parts.scheme, parts.hostname.lower(),
            parts.port or (443 if parts.scheme == "https" else 80),
        )
    except ValueError as exc:
        raise XssFireError("invalid_" + name, f"invalid {name}") from exc


def _safe_snapshot(raw: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if raw is None:
        return None
    if not isinstance(raw, Mapping) or set(raw) - _SNAPSHOT_KEYS:
        raise XssFireError("invalid_request_snapshot", "unsupported request summary")
    result: dict[str, Any] = {}
    for key in ("content_type", "request_preview"):
        if key in raw:
            limit = 256 if key == "content_type" else 4096
            value = _string(raw[key], key, limit)
            result[key] = (
                sanitize_output_text(value, redact_paths=False)
                if key == "request_preview" else value
            )
    for key in ("query_keys", "body_field_names"):
        if key in raw:
            values = raw[key]
            if not isinstance(values, (list, tuple)) or len(values) > 80:
                raise XssFireError("invalid_request_snapshot", "invalid field names")
            result[key] = [_string(value, key, 128) for value in values]
    if "response_status" in raw:
        status = raw["response_status"]
        if type(status) is not int or not 100 <= status <= 599:
            raise XssFireError("invalid_request_snapshot", "invalid response status")
        result["response_status"] = status
    if "parameter_value_sha256" in raw:
        result["parameter_value_sha256"] = _id(
            raw["parameter_value_sha256"], _HASH_RE, "parameter_value_sha256"
        )
    if len(json.dumps(result, ensure_ascii=False).encode("utf-8")) > 8192:
        raise XssFireError("request_snapshot_too_large", "request summary is too large", 413)
    return result


class XssFireStore:
    """Small SQLite store usable from separate collector, worker and UI processes.

    Connections are short lived; callers need no close method. The file stores
    compressed evidence BLOBs and is permission-restricted on POSIX systems.
    """

    def __init__(self, db_path: Path | str) -> None:
        self.path = Path(db_path).expanduser().resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._init_schema()
        if os.name != "nt":
            self.path.chmod(0o600)

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=10000")
        connection.execute("PRAGMA secure_delete=ON")
        try:
            yield connection
        finally:
            connection.close()

    def _init_schema(self) -> None:
        with self._connection() as connection, connection:
            connection.execute("PRAGMA journal_mode=WAL")
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version not in {0, 1}:
                raise XssFireError("unsupported_schema", "unsupported XSS fire database", 500)
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS probes (
                    probe_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    worker_run_id TEXT NOT NULL,
                    candidate_id TEXT NOT NULL,
                    template_id TEXT NOT NULL,
                    issued_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    delivery_state TEXT NOT NULL DEFAULT 'issued',
                    request_call_id TEXT,
                    source_method TEXT,
                    source_url TEXT,
                    source_location TEXT,
                    source_parameter TEXT,
                    request_sha256 TEXT,
                    request_snapshot_json TEXT,
                    bound_at TEXT
                );
                CREATE TABLE IF NOT EXISTS fires (
                    fire_id TEXT PRIMARY KEY,
                    probe_id TEXT NOT NULL REFERENCES probes(probe_id) ON DELETE CASCADE,
                    event_id TEXT NOT NULL,
                    received_at TEXT NOT NULL,
                    browser_time TEXT NOT NULL,
                    page_uri TEXT NOT NULL,
                    origin TEXT NOT NULL,
                    referrer TEXT NOT NULL,
                    user_agent TEXT NOT NULL,
                    remote_ip TEXT NOT NULL,
                    in_iframe INTEGER NOT NULL,
                    source_kind TEXT NOT NULL DEFAULT 'self_reported_callback',
                    UNIQUE(probe_id, event_id)
                );
                CREATE TABLE IF NOT EXISTS artifacts (
                    fire_id TEXT NOT NULL REFERENCES fires(fire_id) ON DELETE CASCADE,
                    kind TEXT NOT NULL,
                    status TEXT NOT NULL,
                    content_type TEXT NOT NULL,
                    byte_length INTEGER NOT NULL,
                    sha256 TEXT,
                    compressed BLOB,
                    error TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY (fire_id, kind)
                );
                CREATE INDEX IF NOT EXISTS probes_by_run ON probes(run_id, issued_at DESC);
                CREATE INDEX IF NOT EXISTS fires_by_probe ON fires(probe_id, received_at DESC);
                PRAGMA user_version=1;
            """)

    def issue_probe(
        self,
        *,
        run_id: str,
        worker_run_id: str,
        candidate_id: str = "",
        template_id: str = "",
        ttl_seconds: int = _DEFAULT_TTL_SECONDS,
    ) -> dict[str, Any]:
        _id(run_id, _RUN_RE, "run_id")
        _id(worker_run_id, _RUN_RE, "worker_run_id")
        _string(candidate_id, "candidate_id", 128)
        _string(template_id, "template_id", 128)
        if type(ttl_seconds) is not int or not 60 <= ttl_seconds <= _MAX_TTL_SECONDS:
            raise XssFireError("invalid_ttl", "probe TTL is out of range")
        now = _now()
        with self._connection() as connection, connection:
            for _ in range(3):
                probe_id = "__xss_fire_" + token_hex(16)
                try:
                    connection.execute(
                        """INSERT INTO probes
                           (probe_id, run_id, worker_run_id, candidate_id, template_id,
                            issued_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                        (probe_id, run_id, worker_run_id, candidate_id, template_id,
                         _iso(now), _iso(now + timedelta(seconds=ttl_seconds))),
                    )
                    break
                except sqlite3.IntegrityError:
                    continue
            else:
                raise XssFireError("id_collision", "could not allocate probe", 500)
        result = self.get_probe(probe_id)
        assert result is not None
        return result

    @staticmethod
    def _source(row: sqlite3.Row) -> dict[str, Any] | None:
        if row["request_call_id"] is None:
            return None
        snapshot = row["request_snapshot_json"]
        return {
            "request_call_id": row["request_call_id"],
            "method": row["source_method"],
            "url": row["source_url"],
            "location": row["source_location"],
            "parameter": row["source_parameter"],
            "request_sha256": row["request_sha256"],
            "request_snapshot": json.loads(snapshot) if snapshot else None,
            "delivery_state": row["delivery_state"],
            "bound_at": row["bound_at"],
        }

    @classmethod
    def _probe_public(cls, row: sqlite3.Row) -> dict[str, Any]:
        count = row["fire_count"]
        if count:
            status = "callback_received"
        elif datetime.fromisoformat(row["expires_at"]) <= _now():
            status = "expired"
        else:
            status = row["delivery_state"]
        return {
            "probe_id": row["probe_id"],
            "run_id": row["run_id"],
            "worker_run_id": row["worker_run_id"],
            "candidate_id": row["candidate_id"],
            "template_id": row["template_id"],
            "issued_at": row["issued_at"],
            "expires_at": row["expires_at"],
            "status": status,
            "fire_count": count,
            "source": cls._source(row),
        }

    def get_probe(self, probe_id: str) -> dict[str, Any] | None:
        if not isinstance(probe_id, str) or _PROBE_RE.fullmatch(probe_id) is None:
            return None
        with self._connection() as connection:
            row = connection.execute(
                """SELECT p.*, (SELECT COUNT(*) FROM fires f
                   WHERE f.probe_id=p.probe_id) AS fire_count
                   FROM probes p WHERE p.probe_id=?""",
                (probe_id,),
            ).fetchone()
        return self._probe_public(row) if row is not None else None

    def list_probes(self, run_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        if run_id is not None:
            _id(run_id, _RUN_RE, "run_id")
        if type(limit) is not int or not 1 <= limit <= 500:
            raise XssFireError("invalid_limit", "probe list limit is out of range")
        with self._connection() as connection:
            rows = connection.execute(
                """SELECT p.*, (SELECT COUNT(*) FROM fires f
                   WHERE f.probe_id=p.probe_id) AS fire_count
                   FROM probes p WHERE (? IS NULL OR p.run_id=?)
                   ORDER BY p.issued_at DESC, p.probe_id DESC LIMIT ?""",
                (run_id, run_id, limit),
            ).fetchall()
        return [self._probe_public(row) for row in rows]

    def bind_request(
        self,
        probe_id: str,
        *,
        request_call_id: str,
        method: str,
        url: str,
        location: str,
        parameter: str,
        request_sha256: str | None = None,
        delivery_state: str = "sent",
        request_snapshot: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        _id(probe_id, _PROBE_RE, "probe_id")
        _id(request_call_id, _RUN_RE, "request_call_id")
        if method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
            raise XssFireError("invalid_method", "invalid request method")
        if location not in {
            "query", "fragment_query", "form_body", "json_body", "header", "path",
        }:
            raise XssFireError("invalid_location", "invalid parameter location")
        _string(parameter, "parameter", 256, required=True)
        safe_url = _safe_request_url(url)
        if request_sha256 is not None:
            _id(request_sha256, _HASH_RE, "request_sha256")
        if delivery_state not in {"sent", "delivery_unknown"}:
            raise XssFireError("invalid_delivery_state", "invalid delivery state")
        safe_snapshot = _safe_snapshot(request_snapshot)
        snapshot_json = (
            json.dumps(safe_snapshot, ensure_ascii=False, separators=(",", ":"))
            if safe_snapshot is not None else None
        )
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM probes WHERE probe_id=?", (probe_id,)
            ).fetchone()
            if row is None:
                raise XssFireError("probe_not_found", "probe not found", 404)
            if row["request_call_id"] is not None:
                same = (
                    row["request_call_id"] == request_call_id
                    and row["source_method"] == method
                    and row["source_url"] == safe_url
                    and row["source_location"] == location
                    and row["source_parameter"] == parameter
                )
                if not same:
                    raise XssFireError("probe_already_bound", "probe already bound", 409)
                if row["delivery_state"] == "delivery_unknown" and delivery_state == "sent":
                    connection.execute(
                        "UPDATE probes SET delivery_state='sent' WHERE probe_id=?",
                        (probe_id,),
                    )
            else:
                connection.execute(
                    """UPDATE probes SET delivery_state=?, request_call_id=?,
                       source_method=?, source_url=?, source_location=?,
                       source_parameter=?, request_sha256=?, request_snapshot_json=?,
                       bound_at=? WHERE probe_id=?""",
                    (delivery_state, request_call_id, method, safe_url, location,
                     parameter, request_sha256, snapshot_json, _iso(_now()), probe_id),
                )
            connection.commit()
        result = self.get_probe(probe_id)
        assert result is not None
        return result

    @staticmethod
    def _fire_metadata(payload: Mapping[str, Any]) -> dict[str, Any]:
        allowed = {
            "event_id", "page_uri", "origin", "referrer", "user_agent",
            "browser_time", "in_iframe",
        }
        if not isinstance(payload, Mapping) or set(payload) - allowed:
            raise XssFireError("invalid_fire", "unsupported fire metadata")
        event_id = _id(payload.get("event_id"), _EVENT_RE, "event_id")
        if type(payload.get("in_iframe")) is not bool:
            raise XssFireError("invalid_in_iframe", "iframe status must be boolean")
        page_uri = _string(payload.get("page_uri"), "page_uri", 4096, required=True)
        page_origin = _http_origin(page_uri, "page_uri", page=True)
        origin = _string(payload.get("origin", ""), "origin", 512, required=True)
        if origin == "null":
            if not payload["in_iframe"]:
                raise XssFireError("invalid_origin", "opaque origin requires an iframe")
        elif _http_origin(origin, "origin") != page_origin:
            raise XssFireError("invalid_origin", "execution origin differs from page URI")
        browser_time = _string(payload.get("browser_time", ""), "browser_time", 80)
        if browser_time:
            try:
                parsed = datetime.fromisoformat(browser_time)
            except ValueError as exc:
                raise XssFireError("invalid_browser_time", "invalid browser time") from exc
            if parsed.tzinfo is None:
                raise XssFireError("invalid_browser_time", "timezone required")
        return {
            "event_id": event_id,
            "page_uri": page_uri,
            "origin": origin,
            "referrer": _string(payload.get("referrer", ""), "referrer", 4096),
            "user_agent": _string(payload.get("user_agent", ""), "user_agent", 1024),
            "browser_time": browser_time,
            "in_iframe": int(payload["in_iframe"]),
        }

    def record_fire(
        self, probe_id: str, payload: Mapping[str, Any], *, remote_ip: str
    ) -> tuple[dict[str, Any], bool]:
        """Record a browser-reported fire. Repeated event IDs are idempotent."""
        import ipaddress

        _id(probe_id, _PROBE_RE, "probe_id")
        metadata = self._fire_metadata(payload)
        try:
            ipaddress.ip_address(remote_ip)
        except ValueError as exc:
            raise XssFireError("invalid_remote_ip", "invalid collector peer IP") from exc
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            probe = connection.execute(
                "SELECT expires_at FROM probes WHERE probe_id=?", (probe_id,)
            ).fetchone()
            if probe is None:
                raise XssFireError("probe_not_found", "probe not found", 404)
            existing = connection.execute(
                "SELECT * FROM fires WHERE probe_id=? AND event_id=?",
                (probe_id, metadata["event_id"]),
            ).fetchone()
            if existing is not None:
                if any(
                    existing[key] != metadata[key]
                    for key in (
                        "browser_time", "page_uri", "origin", "referrer",
                        "user_agent", "in_iframe",
                    )
                ):
                    raise XssFireError(
                        "event_id_conflict", "event ID already belongs to another fire", 409
                    )
                connection.commit()
                result = self.get_fire(existing["fire_id"])
                assert result is not None
                return result, True
            if datetime.fromisoformat(probe["expires_at"]) <= _now():
                raise XssFireError("probe_expired", "probe has expired", 410)
            count = connection.execute(
                "SELECT COUNT(*) FROM fires WHERE probe_id=?", (probe_id,)
            ).fetchone()[0]
            if count >= 100:
                raise XssFireError("fire_limit", "probe fire limit reached", 429)
            fire_id = token_hex(16)
            connection.execute(
                """INSERT INTO fires
                   (fire_id, probe_id, event_id, received_at, browser_time,
                    page_uri, origin, referrer, user_agent, remote_ip, in_iframe)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (fire_id, probe_id, metadata["event_id"], _iso(_now()),
                 metadata["browser_time"], metadata["page_uri"], metadata["origin"],
                 metadata["referrer"], metadata["user_agent"], remote_ip,
                 metadata["in_iframe"]),
            )
            connection.commit()
        result = self.get_fire(fire_id)
        assert result is not None
        return result, False

    @staticmethod
    def _prepared_artifacts(payload: Mapping[str, Any]) -> list[_PreparedArtifact]:
        allowed = {
            "event_id", "dom", "cookies", "screenshot_data_url",
            "capture_status", "capture_errors",
        }
        if not isinstance(payload, Mapping) or set(payload) - allowed:
            raise XssFireError("invalid_evidence", "unsupported evidence fields")
        _id(payload.get("event_id"), _EVENT_RE, "event_id")
        statuses = payload.get("capture_status", {})
        errors = payload.get("capture_errors", {})
        if not isinstance(statuses, Mapping) or set(statuses) - set(_ARTIFACT_TYPES):
            raise XssFireError("invalid_evidence", "invalid capture status")
        if not isinstance(errors, Mapping) or set(errors) - set(_ARTIFACT_TYPES):
            raise XssFireError("invalid_evidence", "invalid capture errors")
        result: list[_PreparedArtifact] = []
        for kind, field in (
            ("dom", "dom"), ("cookies", "cookies"),
            ("screenshot", "screenshot_data_url"),
        ):
            raw = payload.get(field)
            status = statuses.get(kind, "complete" if raw is not None else "missing")
            if status not in {"complete", "partial", "failed", "missing"}:
                raise XssFireError("invalid_evidence", "invalid artifact status")
            error = _string(errors.get(kind, ""), "capture_error", 256)
            if raw is None:
                if status in {"complete", "partial"}:
                    raise XssFireError("invalid_evidence", "artifact content is absent")
                if status == "missing":
                    continue
                data = None
            else:
                if status in {"failed", "missing"}:
                    raise XssFireError("invalid_evidence", "artifact status conflicts with content")
                if not isinstance(raw, str):
                    raise XssFireError("invalid_evidence", "artifact must be text")
                if kind == "screenshot":
                    prefix = "data:image/png;base64,"
                    if not raw.startswith(prefix):
                        raise XssFireError("invalid_screenshot", "PNG data URL required")
                    encoded = raw[len(prefix):]
                    if len(encoded) > (_ARTIFACT_LIMITS[kind] * 4 // 3 + 8):
                        raise XssFireError("evidence_too_large", "screenshot is too large", 413)
                    try:
                        data = base64.b64decode(encoded, validate=True)
                    except (binascii.Error, ValueError) as exc:
                        raise XssFireError("invalid_screenshot", "invalid PNG encoding") from exc
                    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
                        raise XssFireError("invalid_screenshot", "invalid PNG content")
                else:
                    data = raw.encode("utf-8")
            if data is not None and len(data) > _ARTIFACT_LIMITS[kind]:
                raise XssFireError("evidence_too_large", f"{kind} is too large", 413)
            digest = hashlib.sha256(data).hexdigest() if data is not None else None
            compressed = gzip.compress(data, compresslevel=6, mtime=0) if data is not None else None
            result.append((
                kind, status, _ARTIFACT_TYPES[kind], len(data) if data is not None else 0,
                digest, compressed, error,
            ))
        return result

    def record_evidence(
        self, probe_id: str, payload: Mapping[str, Any]
    ) -> dict[str, Any]:
        """Attach bounded artifacts to one existing fire; retries are idempotent."""
        _id(probe_id, _PROBE_RE, "probe_id")
        rows = self._prepared_artifacts(payload)
        event_id = payload["event_id"]
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            fire = connection.execute(
                "SELECT fire_id FROM fires WHERE probe_id=? AND event_id=?",
                (probe_id, event_id),
            ).fetchone()
            if fire is None:
                raise XssFireError("fire_not_found", "fire event not found", 404)
            fire_id = fire["fire_id"]
            for kind, status, mime, length, digest, compressed, error in rows:
                previous = connection.execute(
                    "SELECT status, sha256 FROM artifacts WHERE fire_id=? AND kind=?",
                    (fire_id, kind),
                ).fetchone()
                if previous is not None:
                    if previous["status"] != status or previous["sha256"] != digest:
                        raise XssFireError(
                            "artifact_already_recorded", "artifact already recorded", 409
                        )
                    continue
                connection.execute(
                    """INSERT INTO artifacts
                       (fire_id, kind, status, content_type, byte_length,
                        sha256, compressed, error)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (fire_id, kind, status, mime, length, digest, compressed, error),
                )
            connection.commit()
        result = self.get_fire(fire_id)
        assert result is not None
        return result

    def get_fire(self, fire_id: str) -> dict[str, Any] | None:
        if not isinstance(fire_id, str) or _FIRE_RE.fullmatch(fire_id) is None:
            return None
        with self._connection() as connection:
            fire = connection.execute(
                "SELECT * FROM fires WHERE fire_id=?", (fire_id,)
            ).fetchone()
            if fire is None:
                return None
            probe = connection.execute(
                "SELECT * FROM probes WHERE probe_id=?", (fire["probe_id"],)
            ).fetchone()
            artifact_rows = connection.execute(
                """SELECT kind, status, content_type, byte_length, sha256, error
                   FROM artifacts WHERE fire_id=?""",
                (fire_id,),
            ).fetchall()
        assert probe is not None
        artifacts: dict[str, dict[str, Any]] = {
            kind: {
                "status": "missing", "content_type": mime,
                "byte_length": 0, "sha256": None, "error": "",
            }
            for kind, mime in _ARTIFACT_TYPES.items()
        }
        for row in artifact_rows:
            artifacts[row["kind"]] = {
                "status": row["status"],
                "content_type": row["content_type"],
                "byte_length": row["byte_length"],
                "sha256": row["sha256"],
                "error": row["error"],
            }
        return {
            "fire_id": fire["fire_id"],
            "probe_id": fire["probe_id"],
            "run_id": probe["run_id"],
            "received_at": fire["received_at"],
            "browser_time": fire["browser_time"],
            "page_uri": fire["page_uri"],
            "origin": fire["origin"],
            "referrer": fire["referrer"],
            "user_agent": fire["user_agent"],
            "remote_ip": fire["remote_ip"],
            "in_iframe": bool(fire["in_iframe"]),
            "source_kind": fire["source_kind"],
            "artifacts": artifacts,
            "source": self._source(probe),
        }

    def list_fires(
        self,
        run_id: str | None = None,
        probe_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        if run_id is not None:
            _id(run_id, _RUN_RE, "run_id")
        if probe_id is not None:
            _id(probe_id, _PROBE_RE, "probe_id")
        if type(limit) is not int or not 1 <= limit <= 500:
            raise XssFireError("invalid_limit", "fire list limit is out of range")
        with self._connection() as connection:
            rows = connection.execute(
                """SELECT f.fire_id FROM fires f JOIN probes p ON p.probe_id=f.probe_id
                   WHERE (? IS NULL OR p.run_id=?) AND (? IS NULL OR f.probe_id=?)
                   ORDER BY f.received_at DESC, f.fire_id DESC LIMIT ?""",
                (run_id, run_id, probe_id, probe_id, limit),
            ).fetchall()
        return [result for row in rows if (result := self.get_fire(row["fire_id"]))]

    def get_artifact(self, fire_id: str, kind: str) -> tuple[str, bytes] | None:
        if (
            not isinstance(fire_id, str)
            or _FIRE_RE.fullmatch(fire_id) is None
            or kind not in _ARTIFACT_TYPES
        ):
            return None
        with self._connection() as connection:
            row = connection.execute(
                """SELECT content_type, compressed, byte_length, sha256
                   FROM artifacts WHERE fire_id=? AND kind=?""",
                (fire_id, kind),
            ).fetchone()
        if row is None or row["compressed"] is None:
            return None
        try:
            data = gzip.decompress(row["compressed"])
        except (OSError, EOFError) as exc:
            raise XssFireError("artifact_corrupt", "artifact cannot be decoded", 500) from exc
        if (
            len(data) != row["byte_length"]
            or hashlib.sha256(data).hexdigest() != row["sha256"]
        ):
            raise XssFireError("artifact_corrupt", "artifact integrity mismatch", 500)
        return row["content_type"], data

    def delete_expired(self, *, older_than_days: int = 30) -> int:
        """Delete expired probes and their fires after an additional retention window."""
        if type(older_than_days) is not int or not 0 <= older_than_days <= 365:
            raise XssFireError("invalid_retention", "invalid retention days")
        cutoff = _iso(_now() - timedelta(days=older_than_days))
        with self._connection() as connection:
            with connection:
                cursor = connection.execute(
                    "DELETE FROM probes WHERE expires_at < ?", (cutoff,)
                )
            self._checkpoint_after_purge(connection)
            return cursor.rowcount

    @staticmethod
    def _checkpoint_after_purge(connection: sqlite3.Connection) -> None:
        """Truncate WAL after committed erasure; report concurrent reader blockage."""
        try:
            result = connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        except sqlite3.Error as exc:
            raise XssFireError(
                "retention_checkpoint_failed", "retention WAL checkpoint failed", 503
            ) from exc
        if result is None or result[0] != 0 or result[1] != 0:
            raise XssFireError(
                "retention_checkpoint_busy", "retention WAL checkpoint is busy", 503
            )

    def purge_artifacts(self, *, retention_days: int = 30) -> int:
        """Remove raw artifact BLOBs while retaining minimal fire provenance."""
        if type(retention_days) is not int or not 0 <= retention_days <= 365:
            raise XssFireError("invalid_retention", "invalid retention days")
        cutoff = _iso(_now() - timedelta(days=retention_days))
        with self._connection() as connection:
            with connection:
                cursor = connection.execute(
                    """UPDATE artifacts SET compressed=NULL, status='missing',
                       byte_length=0, sha256=NULL, error='retention_expired'
                       WHERE compressed IS NOT NULL AND fire_id IN
                       (SELECT fire_id FROM fires WHERE received_at < ?)""",
                    (cutoff,),
                )
            self._checkpoint_after_purge(connection)
            return cursor.rowcount
