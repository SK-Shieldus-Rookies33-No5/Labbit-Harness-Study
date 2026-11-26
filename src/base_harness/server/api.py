"""Bounded, loopback-only local HTTP API and SSE event streaming over `RunManager`."""

from __future__ import annotations

import contextlib
import csv
import hashlib
import ipaddress
import json
import math
import re
import select
import socket
import stat
import threading
import time
import zipfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO, StringIO
from pathlib import Path
from typing import Any, Protocol, runtime_checkable
from urllib.parse import parse_qs, unquote, urlsplit
from uuid import uuid4

from base_harness.auth_contract import (
    OPERATOR_PHP_AUTH_CONTEXT_ID,
    AuthContextError,
    canonical_http_origin,
    validate_php_session_value,
)
from base_harness.config import PolicyConfig
from base_harness.engine import RunManager
from base_harness.errors import (
    ConfigError,
    EngineError,
    HarnessError,
    PlanningError,
    RevisionReadError,
    RunStoreUnreadable,
    TrafficReadWait,
    TrafficStoreBusy,
    TrafficStoreUnreadable,
)
from base_harness.original_receipts import reference_record
from base_harness.protocols import RunExporter
from base_harness.redaction import (
    MASK,
    sanitize_output,
    sanitize_output_markdown,
    sanitize_output_text,
)
from base_harness.types import (
    CSV_COLUMNS,
    EngineEvent,
    EngineRunResult,
    EventPage,
    ExplorationState,
    ExportArtifact,
    ExportFormat,
    ObjectiveSpec,
    RunConstraints,
    RunLifecycleStatus,
    RunSnapshot,
    ScopeSpec,
    redact_event_data,
    to_jsonable,
)

from .approval import LocalApprovalBroker
from .session_capture import LocalSessionCaptureBroker, SessionCaptureError

_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_PROVIDER_ID_RE = re.compile(r"[a-z][a-z0-9_-]{0,39}\Z")
_CAPTURE_ID_RE = re.compile(r"[0-9a-f]{32}\Z")
_RUN_PROVIDER_METADATA_KEY = "_ui_provider_id"
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,63}$")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_FORBIDDEN_LOG_SUFFIXES = (".events.jsonl", ".transactions.jsonl", ".jsonl", ".log")
_PATH_KEYS = frozenset({"out_dir", "events_path", "log_path", "transactions_path"})
_CONSTRAINT_POS_INTS = (
    "max_rounds",
    "max_intents_per_round",
    "max_total_intents",
    "max_total_steps",
    "max_total_tool_calls",
    "max_concurrency",
    "max_no_progress_rounds",
    "max_planner_steps_per_round",
    "max_plan_chars",
)
_CONSTRAINT_NONNEG_INTS = ("min_intent_steps", "min_intent_tool_calls", "max_permission_revisions")
# 시간 예산(초). None 허용 여부는 RunConstraints와 같다.
_CONSTRAINT_TIMES = {
    "max_run_seconds": True,
    "planner_round_timeout_s": True,
    "request_timeout_s": True,
    "finalize_reserve_s": False,
}


@runtime_checkable
class RunManagerProtocol(Protocol):
    """Structural contract matching `base_harness.engine.RunManager`."""

    def start_run(
        self,
        spec: ObjectiveSpec | str,
        *,
        run_id: str | None = None,
        out_dir: Path | None = None,
        background: bool = False,
        engine_setup: Callable[[Any], None] | None = None,
    ) -> RunSnapshot: ...

    def list_runs(self, *, status: RunLifecycleStatus | None = None) -> tuple[RunSnapshot, ...]: ...
    def get_snapshot(self, run_id: str) -> RunSnapshot: ...
    def cancel_run(self, run_id: str, *, reason: str = "cancelled by caller") -> RunSnapshot: ...
    def get_events(
        self,
        run_id: str,
        *,
        after_seq: int = 0,
        limit: int | None = None,
        intent_id: str | None = None,
    ) -> EventPage: ...
    def get_state(self, run_id: str) -> ExplorationState: ...
    def get_result(self, run_id: str) -> EngineRunResult | None: ...
    def get_artifacts(self, run_id: str) -> Mapping[str, Any]: ...
    def search_traffic(self, run_id: str, **filters: Any) -> Any: ...
    def update_report(self, run_id: str, **options: Any) -> EngineRunResult: ...
    def revalidate_run(self, run_id: str, **options: Any) -> EngineRunResult: ...
    def export_run(self, run_id: str, fmt: ExportFormat) -> ExportArtifact: ...
    def shutdown(self, *, wait: bool = True) -> None: ...


class ServerError(HarnessError):
    """Raised on local HTTP server configuration or lifecycle violations."""


@dataclass(frozen=True, slots=True)
class ProviderChoice:
    """Non-secret provider details exposed by the local UI API."""

    id: str
    label: str
    description: str = ""
    available: bool = True
    model: str = ""
    kind: str = "configured"

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or not _PROVIDER_ID_RE.fullmatch(self.id):
            raise ValueError("provider id must be a short lowercase identifier")
        for field_name, limit in (("label", 80), ("description", 160), ("model", 120)):
            value = getattr(self, field_name)
            if not isinstance(value, str) or len(value) > limit or any(
                ord(char) < 32 for char in value
            ):
                raise ValueError(f"invalid provider {field_name}")
        if not self.label.strip() or type(self.available) is not bool:
            raise ValueError("provider label and availability are required")
        if not isinstance(self.kind, str) or not _PROVIDER_ID_RE.fullmatch(self.kind):
            raise ValueError("provider kind must be a short lowercase identifier")

    def public(self) -> dict[str, str | bool]:
        return {
            "id": self.id,
            "label": self.label,
            "description": self.description,
            "available": self.available,
            "model": self.model,
            "kind": self.kind,
        }


class _HttpApiError(Exception):
    def __init__(
        self, status: int, code: str, message: str, *, headers: dict[str, str] | None = None
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.headers = headers or {}


def _is_loopback_host(host: str) -> bool:
    cleaned = host.strip().removeprefix("[").removesuffix("]")
    if not cleaned:
        return False
    if cleaned.lower() in {"localhost", "localhost."}:
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def _pos_int(value: Any, name: str) -> None:
    if type(value) is not int or value < 1:
        raise ValueError(f"{name} must be a positive integer")


def _pos_num(value: Any, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        raise ValueError(f"{name} must be a positive number")


@dataclass(frozen=True, slots=True)
class ServerConfig:
    """Configuration and bounds for `LocalRunServer` (loopback single-user trust scope)."""

    host: str = "127.0.0.1"
    port: int = 0
    owns_manager: bool = False
    allow_non_loopback: bool = False
    max_request_body_bytes: int = 65_536
    max_concurrent_connections: int = 16
    max_concurrent_streams: int = 8
    max_stream_duration_s: float = 30.0
    stream_poll_interval_s: float = 0.05
    stream_heartbeat_interval_s: float = 5.0
    request_timeout_s: float = 10.0
    max_events_limit: int = 500
    default_events_limit: int = 100
    max_export_bytes: int = 10_485_760

    def __post_init__(self) -> None:
        if not isinstance(self.host, str) or not self.host.strip():
            raise ValueError("host must not be blank")
        cleaned_host = self.host.strip()
        object.__setattr__(self, "host", cleaned_host)
        if type(self.port) is not int or not (0 <= self.port <= 65_535):
            raise ValueError("port must be an integer between 0 and 65535")
        if type(self.owns_manager) is not bool or type(self.allow_non_loopback) is not bool:
            raise ValueError("owns_manager and allow_non_loopback must be booleans")
        if not self.allow_non_loopback and not _is_loopback_host(cleaned_host):
            raise ValueError(
                f"non-loopback bind host {cleaned_host!r} rejected; "
                "use loopback or set allow_non_loopback=True"
            )
        for key in (
            "max_request_body_bytes",
            "max_concurrent_connections",
            "max_concurrent_streams",
            "max_events_limit",
            "default_events_limit",
            "max_export_bytes",
        ):
            _pos_int(getattr(self, key), key)
        for key in (
            "max_stream_duration_s",
            "stream_poll_interval_s",
            "stream_heartbeat_interval_s",
            "request_timeout_s",
        ):
            _pos_num(getattr(self, key), key)
        if self.default_events_limit > self.max_events_limit:
            raise ValueError("default_events_limit must not exceed max_events_limit")


def _sanitize_json(value: Any, *, strip_paths: bool = True) -> Any:
    return sanitize_output(to_jsonable(value), redact_paths=strip_paths)


def _serialize_snapshot(snap: RunSnapshot) -> dict[str, Any]:
    payload = _sanitize_json(snap, strip_paths=True)
    assert isinstance(payload, dict)
    payload["is_terminal"] = snap.status.is_terminal
    return payload


def _serialize_result(result: EngineRunResult) -> dict[str, Any]:
    payload = _sanitize_json(result, strip_paths=True)
    assert isinstance(payload, dict)
    # Verifier attestations are internal settlement provenance, not public run data.
    for artifact in payload.get("worker_artifacts", {}).values():
        if isinstance(artifact, dict) and isinstance(artifact.get("result"), dict):
            artifact["result"].pop("verified_xss_executions", None)
    payload["completed"] = result.completed
    payload["objective_outcome"] = result.objective_outcome.value
    payload["exit_code"] = result.exit_code
    payload["final_synthesis"] = sanitize_output_text(result.final_synthesis)
    payload["synthesis_status"] = result.synthesis_status.value
    payload["incomplete_work"] = _sanitize_json(result.incomplete_work, strip_paths=True)
    return payload


_MAX_REPORT_VULNS = 200
_MAX_BINDING_VULNS = 50
_MAX_BINDING_ITEMS = 20
_MAX_BINDING_STR = 2000
_BINDING_ITEM_KEYS = frozenset({"transaction_id", "field", "quote", "note", "quote_start"})


def _bad_request(message: str) -> _HttpApiError:
    return _HttpApiError(HTTPStatus.BAD_REQUEST, "invalid_request", message)


def _parse_report_vulnerability_ids(raw: Any) -> tuple[str, ...]:
    if (
        not isinstance(raw, list)
        or not 1 <= len(raw) <= _MAX_REPORT_VULNS
        or any(not isinstance(x, str) or not x.strip() or len(x) > 256 for x in raw)
    ):
        raise _bad_request(f"vulnerability_ids must be 1..{_MAX_REPORT_VULNS} nonblank strings")
    ids = tuple(x.strip() for x in raw)
    if len(set(ids)) != len(ids):
        raise _bad_request("vulnerability_ids must be unique")
    return ids


def _parse_report_bindings(raw: Any) -> dict[str, list[dict[str, Any]]]:
    if not isinstance(raw, dict) or len(raw) > _MAX_BINDING_VULNS:
        raise _bad_request(f"bindings must be an object with at most {_MAX_BINDING_VULNS} keys")
    out: dict[str, list[dict[str, Any]]] = {}
    for vuln_id, items in raw.items():
        if not isinstance(vuln_id, str) or not vuln_id.strip() or len(vuln_id) > 256:
            raise _bad_request("bindings keys must be nonblank vulnerability ids")
        if not isinstance(items, list) or len(items) > _MAX_BINDING_ITEMS:
            raise _bad_request(f"bindings values must be lists of at most {_MAX_BINDING_ITEMS}")
        parsed: list[dict[str, Any]] = []
        for item in items:
            if not isinstance(item, dict):
                raise _bad_request("binding items must be objects")
            _check_keys(item, _BINDING_ITEM_KEYS, "binding")
            tx = item.get("transaction_id")
            if not isinstance(tx, str) or not tx.strip():
                raise _bad_request("binding transaction_id must be a nonblank string")
            clean: dict[str, Any] = {"transaction_id": tx.strip()}
            for key in ("field", "quote", "note"):
                if key not in item:
                    continue
                value = item[key]
                if not isinstance(value, str) or len(value) > _MAX_BINDING_STR:
                    raise _bad_request(f"binding {key} must be str <= {_MAX_BINDING_STR} chars")
                if key == "field" and value and not value.startswith("/"):
                    raise _bad_request('binding field must be "" or a JSON pointer starting "/"')
                clean[key] = value
            if "quote_start" in item:
                start = item["quote_start"]
                if type(start) is not int or start < 0 or not clean.get("quote"):
                    raise _bad_request("quote_start requires a nonnegative integer and a quote")
                clean["quote_start"] = start
            if len(tx) > _MAX_BINDING_STR:
                raise _bad_request("binding transaction_id too long")
            parsed.append(clean)
        out[vuln_id.strip()] = parsed
    return out


def _serialize_revision(revision: Any) -> dict[str, Any]:
    """Sanitized, path-free summary of one ReportRevisionResult."""
    history = getattr(revision, "history", None)
    number = getattr(revision, "revision", 0)
    created_at = ""
    note = ""
    for meta in tuple(getattr(history, "revisions", ()) or ()):
        if getattr(meta, "revision", None) == number:
            created_at = str(getattr(meta, "created_at", ""))
            note = str(getattr(meta, "note", "") or "")
    payload = _sanitize_json(
        {
            "revision": number,
            "created_at": created_at,
            "note": note,
            "added_snapshot_ids": [
                getattr(s, "snapshot_id", s) for s in getattr(revision, "added_snapshots", ())
            ],
            "vulnerability_outcomes": list(getattr(revision, "vulnerability_outcomes", ())),
            "binding_outcomes": list(getattr(revision, "binding_outcomes", ())),
            "issues": list(getattr(revision, "issues", ())),
        },
        strip_paths=True,
    )
    assert isinstance(payload, dict)
    return payload


def _serialize_revision_metadata(meta: Any) -> dict[str, Any]:
    payload = _sanitize_json(
        {
            "revision": getattr(meta, "revision", 0),
            "run_id": getattr(meta, "run_id", ""),
            "created_at": getattr(meta, "created_at", ""),
            "note": getattr(meta, "note", ""),
            "vulnerabilities_count": getattr(meta, "vulnerabilities_count", 0),
            "evidence_snapshots_count": getattr(meta, "evidence_snapshots_count", 0),
            "added_snapshot_ids": list(getattr(meta, "added_snapshot_ids", ())),
            "binding_outcomes": list(getattr(meta, "binding_outcomes", ())),
            "revalidation_statuses": dict(getattr(meta, "revalidation_statuses", {})),
            "vulnerability_outcomes": list(getattr(meta, "vulnerability_outcomes", ())),
        },
        strip_paths=True,
    )
    assert isinstance(payload, dict)
    return payload


def _serialize_event(event: EngineEvent) -> dict[str, Any]:
    return {
        "seq": event.seq,
        "ts": event.ts,
        "run_id": event.run_id,
        "event": event.event,
        "round_index": event.round_index,
        "intent_id": event.intent_id,
        "worker_run_id": event.worker_run_id,
        "data": _sanitize_json(redact_event_data(event.data), strip_paths=True),
    }


def _no_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST, "duplicate_json_key", f"duplicate key: {key!r}"
            )
        obj[key] = val
    return obj


def _parse_json_object(raw: bytes) -> dict[str, Any]:
    if not raw:
        raise _HttpApiError(
            HTTPStatus.BAD_REQUEST, "empty_body", "request body must be a JSON object"
        )
    try:
        parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dup_keys)
    except UnicodeDecodeError as exc:
        raise _HttpApiError(
            HTTPStatus.BAD_REQUEST, "invalid_utf8", "body must be valid UTF-8"
        ) from exc
    except json.JSONDecodeError as exc:
        raise _HttpApiError(
            HTTPStatus.BAD_REQUEST, "invalid_json", f"malformed JSON: {exc.msg}"
        ) from exc
    if not isinstance(parsed, dict):
        raise _HttpApiError(
            HTTPStatus.BAD_REQUEST, "invalid_json_type", "body must be a JSON object"
        )
    return parsed


def _check_keys(obj: dict[str, Any], allowed: set[str] | frozenset[str], ctx: str) -> None:
    unknown = sorted(set(obj) - set(allowed))
    if unknown:
        raise _HttpApiError(
            HTTPStatus.BAD_REQUEST, "unknown_field", f"unknown {ctx} fields: {', '.join(unknown)}"
        )


def _validate_run_id(raw_seg: str, decoded: str) -> str:
    low = raw_seg.lower()
    if "%2f" in low or "%5c" in low or "%00" in low:
        raise _HttpApiError(HTTPStatus.BAD_REQUEST, "invalid_run_id", "invalid run_id encoding")
    if not decoded or ".." in decoded or not _RUN_ID_RE.fullmatch(decoded):
        raise _HttpApiError(HTTPStatus.BAD_REQUEST, "invalid_run_id", "invalid run_id format")
    return decoded


def _parse_str_list(raw: Any, field_name: str) -> tuple[str, ...]:
    if not isinstance(raw, list) or any(not isinstance(x, str) or not x.strip() for x in raw):
        raise _HttpApiError(
            HTTPStatus.BAD_REQUEST, "invalid_request", f"{field_name} must be nonempty strings"
        )
    return tuple(x.strip() for x in raw)


def _parse_scope_spec(raw: Any) -> ScopeSpec:
    if raw is None:
        return ScopeSpec()
    if not isinstance(raw, dict):
        raise _HttpApiError(HTTPStatus.BAD_REQUEST, "invalid_scope", "scope must be an object")
    _check_keys(raw, {"allowed_hosts", "allowed_paths", "target_urls", "notes"}, "scope")
    hosts = (
        _parse_str_list(raw["allowed_hosts"], "scope.allowed_hosts")
        if "allowed_hosts" in raw
        else ()
    )
    paths = (
        _parse_str_list(raw["allowed_paths"], "scope.allowed_paths")
        if "allowed_paths" in raw
        else ()
    )
    urls = _parse_str_list(raw["target_urls"], "scope.target_urls") if "target_urls" in raw else ()
    notes = raw.get("notes", "")
    if not isinstance(notes, str):
        raise _HttpApiError(HTTPStatus.BAD_REQUEST, "invalid_scope", "scope.notes must be a string")
    for host in hosts:
        if "*" in host or "://" in host or "@" in host or any(c in host for c in "/?# \t\n\r\x00"):
            raise _HttpApiError(HTTPStatus.BAD_REQUEST, "invalid_scope", f"invalid host: {host!r}")
        p = urlsplit(f"//{host}")
        if (
            not p.hostname
            or p.username is not None
            or p.password is not None
            or p.path
            or p.query
            or p.fragment
        ):
            raise _HttpApiError(HTTPStatus.BAD_REQUEST, "invalid_scope", f"invalid host: {host!r}")
    for url in urls:
        p = urlsplit(url)
        if (
            "*" in url
            or "\x00" in url
            or p.scheme not in {"http", "https"}
            or not p.hostname
            or p.username
            or p.password
        ):
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST, "invalid_scope", f"invalid target_url: {url!r}"
            )
    for p_item in paths:
        if "*" in p_item or "\\" in p_item or "\x00" in p_item or ".." in Path(p_item).parts:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST, "invalid_scope", f"invalid path: {p_item!r}"
            )
    return ScopeSpec(allowed_hosts=hosts, allowed_paths=paths, target_urls=urls, notes=notes)


def _parse_constraints(raw: Any) -> RunConstraints:
    if raw is None:
        return RunConstraints()
    if not isinstance(raw, dict):
        raise _HttpApiError(
            HTTPStatus.BAD_REQUEST, "invalid_constraints", "constraints must be an object"
        )
    allowed = {
        *_CONSTRAINT_POS_INTS,
        *_CONSTRAINT_NONNEG_INTS,
        "max_planner_tool_calls_per_round",
        "stop_on_worker_failure",
        "planner_tools",
        *_CONSTRAINT_TIMES,
    }
    _check_keys(raw, allowed, "constraints")
    kwargs: dict[str, Any] = {}
    for k in _CONSTRAINT_POS_INTS:
        if k in raw:
            minimum = 0 if k == "max_rounds" else 1
            if type(raw[k]) is not int or raw[k] < minimum:
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_constraints",
                    f"{k} must be int >= {minimum}",
                )
            kwargs[k] = raw[k]
    for k in _CONSTRAINT_NONNEG_INTS:
        if k in raw:
            if type(raw[k]) is not int or raw[k] < 0:
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_constraints",
                    f"{k} must be int >= 0",
                )
            kwargs[k] = raw[k]
    if kwargs.get("max_permission_revisions", 0) > 1:
        raise _HttpApiError(
            HTTPStatus.BAD_REQUEST, "invalid_constraints", "max_permission_revisions must be 0 or 1"
        )
    if "max_planner_tool_calls_per_round" in raw:
        v = raw["max_planner_tool_calls_per_round"]
        if type(v) is not int or v < 0:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST, "invalid_constraints", "invalid planner tool cap"
            )
        kwargs["max_planner_tool_calls_per_round"] = v
    for k, nullable in _CONSTRAINT_TIMES.items():
        if k not in raw:
            continue
        v = raw[k]
        if v is None and nullable:
            kwargs[k] = None
        elif type(v) not in (int, float) or not math.isfinite(v) or v <= 0 or v > 86_400:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_constraints",
                f"{k} must be a number in (0, 86400]" + (" or null" if nullable else ""),
            )
        else:
            kwargs[k] = float(v)
    if "stop_on_worker_failure" in raw:
        if type(raw["stop_on_worker_failure"]) is not bool:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST, "invalid_constraints", "stop_on_worker_failure must be bool"
            )
        kwargs["stop_on_worker_failure"] = raw["stop_on_worker_failure"]
    if "planner_tools" in raw:
        kwargs["planner_tools"] = _parse_str_list(raw["planner_tools"], "constraints.planner_tools")
    try:
        return RunConstraints(**kwargs)
    except ValueError as exc:
        raise _HttpApiError(HTTPStatus.BAD_REQUEST, "invalid_constraints", str(exc)) from None


def _parse_start_run(payload: dict[str, Any]) -> tuple[ObjectiveSpec, str | None, bool]:
    spec_keys = {"objective", "scope", "constraints", "metadata", "required_work", "criteria"}
    _check_keys(
        payload,
        spec_keys | {"spec", "run_id", "background"},
        "request",
    )
    src = payload
    if "spec" in payload:
        if spec_keys.intersection(payload):
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST, "conflicting_fields", "cannot mix spec and top-level fields"
            )
        if not isinstance(payload["spec"], dict):
            raise _HttpApiError(HTTPStatus.BAD_REQUEST, "invalid_request", "spec must be an object")
        _check_keys(payload["spec"], spec_keys, "spec")
        src = payload["spec"]
    obj = src.get("objective")
    if not isinstance(obj, str) or not obj.strip():
        raise _HttpApiError(
            HTTPStatus.BAD_REQUEST, "invalid_request", "objective must be a nonempty string"
        )
    meta = src.get("metadata", {})
    if not isinstance(meta, dict) or any(
        not isinstance(k, str) or not isinstance(v, str) for k, v in meta.items()
    ):
        raise _HttpApiError(
            HTTPStatus.BAD_REQUEST, "invalid_request", "metadata must map strings to strings"
        )
    run_id = None
    if payload.get("run_id") is not None:
        if not isinstance(payload["run_id"], str):
            raise _HttpApiError(HTTPStatus.BAD_REQUEST, "invalid_run_id", "run_id must be a string")
        run_id = _validate_run_id(payload["run_id"], payload["run_id"])
    bg = payload.get("background", True)
    if type(bg) is not bool:
        raise _HttpApiError(
            HTTPStatus.BAD_REQUEST, "invalid_request", "background must be a boolean"
        )
    if not bg:
        raise _HttpApiError(
            HTTPStatus.BAD_REQUEST,
            "sync_run_not_supported",
            "synchronous runs (background=false) are not supported over HTTP; use background=true",
        )
    try:
        spec = ObjectiveSpec(
            objective=obj.strip(),
            scope=_parse_scope_spec(src.get("scope")),
            constraints=_parse_constraints(src.get("constraints")),
            metadata=meta,
            required_work=src.get("required_work", {}),
            criteria=src.get("criteria", {}),
        )
    except ValueError as exc:
        raise _HttpApiError(HTTPStatus.BAD_REQUEST, "invalid_request", str(exc)) from None
    return spec, run_id, bg


def _parse_non_neg_int(raw: str, name: str) -> int:
    if not raw or not re.fullmatch(r"[0-9]+", raw):
        raise _HttpApiError(
            HTTPStatus.BAD_REQUEST, "invalid_query_param", f"{name} must be int >= 0"
        )
    return int(raw)


def _parse_int_range(raw: str, name: str, lo: int, hi: int) -> int:
    val = _parse_non_neg_int(raw, name)
    if not (lo <= val <= hi):
        raise _HttpApiError(
            HTTPStatus.BAD_REQUEST, "invalid_query_param", f"{name} must be in {lo}..{hi}"
        )
    return val


def _public_csv(data: bytes, run_id: str) -> bytes:
    reader = csv.reader(StringIO(data.decode("utf-8"), newline=""), strict=True)
    header = next(reader, None)
    if header != list(CSV_COLUMNS):
        raise ValueError("invalid CSV header")
    out = StringIO(newline="")
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow([sanitize_output_text(name) for name in header])
    for row in reader:
        if len(row) != len(header) or row[0] != run_id:
            raise ValueError("invalid CSV row")
        writer.writerow(
            [
                sanitize_output_text(cell, redact_paths=name not in {"target", "evidence_quotes"})
                for name, cell in zip(header, row, strict=True)
            ]
        )
    return out.getvalue().encode()


def _public_zip(data: bytes, run_id: str, max_bytes: int) -> bytes:
    """Validate the inventory and rebuild from decoded members, dropping archive metadata."""
    out = BytesIO()
    with zipfile.ZipFile(BytesIO(data)) as original, zipfile.ZipFile(out, "w") as public:
        infos = original.infolist()
        names = original.namelist()
        if len(set(names)) != len(names) or sum(i.file_size for i in infos) > max_bytes:
            raise ValueError("invalid export inventory or expanded size")
        for info in infos:
            _validate_zip_member(info.filename)
            if stat.S_ISLNK(info.external_attr >> 16):
                raise _HttpApiError(
                    HTTPStatus.FORBIDDEN, "unsafe_export_archive", "symlink ZIP entry"
                )
            if not re.fullmatch(
                r"(?:manifest\.json|vulnerabilities\.(?:csv|json)|"
                r"(?:evidence|vulnerabilities)/[0-9]+_[A-Za-z0-9._-]+\.json)",
                info.filename,
            ):
                raise ValueError("unexpected export member")
        manifest = sanitize_output(json.loads(original.read("manifest.json")))
        if (
            not isinstance(manifest, dict)
            or manifest.get("schema_version") != "base-harness-export-1"
        ):
            raise ValueError("unsupported evidence archive")
        members = manifest["members"]
        if (
            manifest["run_id"] != run_id
            or [m["arcname"] for m in members] + ["manifest.json"] != names
        ):
            raise ValueError("invalid export manifest")
        for info, member in zip(infos[:-1], members, strict=True):
            raw = original.read(info)
            if (
                hashlib.sha256(raw).hexdigest() != member["sha256"]
                or len(raw) != member["size_bytes"]
            ):
                raise ValueError("invalid export member digest")
            if info.filename.endswith(".csv"):
                clean = _public_csv(raw, run_id)
            else:
                clean = (
                    json.dumps(sanitize_output(json.loads(raw)), indent=2, ensure_ascii=False)
                    + "\n"
                ).encode()
            member.update(size_bytes=len(clean), sha256=hashlib.sha256(clean).hexdigest())
            _write_public_member(public, info.filename, clean)
        _write_public_member(
            public,
            "manifest.json",
            (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode(),
        )
    return out.getvalue()


def _write_public_member(archive: zipfile.ZipFile, name: str, data: bytes) -> None:
    info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
    info.create_system = 3
    info.external_attr = 0o644 << 16
    archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED)


def _validate_zip_member(arcname: str) -> None:
    if not arcname or any(c in arcname for c in ("\\", "\x00", "\r", "\n")):
        raise _HttpApiError(HTTPStatus.FORBIDDEN, "unsafe_export_archive", "unsafe ZIP member name")
    if (
        arcname.startswith("/")
        or _WINDOWS_DRIVE_RE.match(arcname)
        or any(s in {"", ".", ".."} for s in arcname.split("/"))
    ):
        raise _HttpApiError(HTTPStatus.FORBIDDEN, "unsafe_export_archive", "unsafe ZIP member path")
    if arcname.lower().endswith(_FORBIDDEN_LOG_SUFFIXES):
        raise _HttpApiError(
            HTTPStatus.FORBIDDEN, "unsafe_export_archive", "raw logs cannot be exported"
        )


class _BoundedHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        *,
        manager: RunManagerProtocol,
        config: ServerConfig,
        exporter: RunExporter | None,
        stop_event: threading.Event,
        approval_broker: LocalApprovalBroker | None = None,
        providers: tuple[ProviderChoice, ...] = (),
        default_provider_id: str = "default",
        provider_switching_enabled: bool = False,
        provider_key_configurer: Callable[[str | None], None] | None = None,
        session_capture_broker: LocalSessionCaptureBroker | None = None,
        session_capture_policy: PolicyConfig | None = None,
    ) -> None:
        self.manager = manager
        self.config = config
        self.exporter = exporter
        self.stop_event = stop_event
        self.approval_broker = approval_broker
        self.providers = providers
        self.default_provider_id = default_provider_id
        self.provider_switching_enabled = provider_switching_enabled
        self.provider_key_configurer = provider_key_configurer
        self.session_capture_broker = session_capture_broker
        self.session_capture_policy = session_capture_policy
        self.provider_lock = threading.Lock()
        self.connection_sem = threading.BoundedSemaphore(config.max_concurrent_connections)
        self.stream_sem = threading.BoundedSemaphore(config.max_concurrent_streams)
        self._active_lock = threading.Lock()
        self._active_sockets: set[Any] = set()
        self._active_threads: set[threading.Thread] = set()
        if ":" in server_address[0]:
            self.address_family = socket.AF_INET6
        super().__init__(server_address, handler_cls)

    def process_request(self, request: Any, client_address: Any) -> None:
        if self.stop_event.is_set():
            self.shutdown_request(request)
            return
        if not self.connection_sem.acquire(blocking=False):
            try:
                body = json.dumps(
                    {
                        "error": {
                            "code": "too_many_connections",
                            "message": "connection limit reached",
                        }
                    }
                ).encode()
                hdr = (
                    "HTTP/1.1 503 Service Unavailable\r\n"
                    "Content-Type: application/json; charset=utf-8\r\n"
                    f"Content-Length: {len(body)}\r\nConnection: close\r\nRetry-After: 1\r\n\r\n"
                ).encode("ascii")
                request.sendall(hdr + body)
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            thread = threading.Thread(
                target=self.process_request_thread,
                args=(request, client_address),
                daemon=True,
            )
            with self._active_lock:
                if self.stop_event.is_set():
                    raise RuntimeError("server stopping")
                self._active_sockets.add(request)
                self._active_threads.add(thread)
            thread.start()
        except Exception:
            with self._active_lock:
                self._active_sockets.discard(request)
                self._active_threads.discard(thread)
            self.shutdown_request(request)
            self.connection_sem.release()
            if not self.stop_event.is_set():
                raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        current = threading.current_thread()
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._active_lock:
                self._active_sockets.discard(request)
                self._active_threads.discard(current)
            self.connection_sem.release()

    def close_active_connections(self, wait_s: float) -> None:
        """Unblock active request sockets via shutdown(SHUT_RDWR) and join worker threads."""
        with self._active_lock:
            sockets = list(self._active_sockets)
            threads = list(self._active_threads)
        for sock in sockets:
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
            with contextlib.suppress(OSError):
                sock.close()
        deadline = time.monotonic() + max(0.0, wait_s)
        current = threading.current_thread()
        for thread in threads:
            if thread is current:
                continue
            remaining = max(0.0, deadline - time.monotonic())
            thread.join(timeout=remaining)


class _RunHttpHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _BoundedHTTPServer

    def setup(self) -> None:
        super().setup()
        self.request.settimeout(self.server.config.request_timeout_s)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._dispatch("PUT")

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch("DELETE")

    def do_PATCH(self) -> None:  # noqa: N802
        self._dispatch("PATCH")

    def _dispatch(self, method: str) -> None:
        self.close_connection = True
        try:
            self._require_local_browser_origin(method)
            parsed = urlsplit(self.path)
            raw_segs = [s for s in parsed.path.split("/") if s]
            segs = [unquote(s) for s in raw_segs]
            if any(".." in s or "\\" in s or "\x00" in s for s in segs):
                raise _HttpApiError(
                    HTTPStatus.FORBIDDEN, "invalid_path", "path traversal is forbidden"
                )
            query = parse_qs(parsed.query, keep_blank_values=True)

            if parsed.path == "/ui":
                if method != "GET":
                    raise _HttpApiError(
                        HTTPStatus.METHOD_NOT_ALLOWED,
                        "method_not_allowed",
                        "GET required",
                        headers={"Allow": "GET"},
                    )
                self._require_query(query)
                self._send_ui()
                return

            if parsed.path in {"/labbit-logo.png", "/labbit-mascot.png"}:
                if method != "GET":
                    raise _HttpApiError(
                        HTTPStatus.METHOD_NOT_ALLOWED,
                        "method_not_allowed",
                        "GET required",
                        headers={"Allow": "GET"},
                    )
                self._require_query(query)
                filename = (
                    "labbit-logo.png"
                    if parsed.path == "/labbit-logo.png"
                    else "labbit-mascot.png"
                )
                self._send_ui_image(filename)
                return

            if parsed.path == "/providers":
                if method != "GET":
                    raise _HttpApiError(
                        HTTPStatus.METHOD_NOT_ALLOWED,
                        "method_not_allowed",
                        "GET required",
                        headers={"Allow": "GET"},
                    )
                self._require_query(query)
                if not _is_loopback_host(self.server.config.host):
                    raise _HttpApiError(HTTPStatus.NOT_FOUND, "not_found", "endpoint not found")
                self._send_json(HTTPStatus.OK, {
                    "providers": [choice.public() for choice in self.server.providers],
                    "default_provider": self.server.default_provider_id,
                    "session_capture_available": self.server.session_capture_broker is not None,
                }, headers={"Cache-Control": "no-store"})
                return

            if parsed.path == "/providers/openai/key" and self.server.provider_key_configurer:
                self._handle_openai_key(method, query)
                return

            if self.server.session_capture_broker is not None:
                if segs == ["session-captures"]:
                    if method != "POST":
                        raise _HttpApiError(
                            HTTPStatus.METHOD_NOT_ALLOWED, "method_not_allowed", "POST required",
                            headers={"Allow": "POST"},
                        )
                    self._handle_start_session_capture(query)
                    return
                if len(segs) in {2, 3} and segs[0] == "session-captures":
                    if not _CAPTURE_ID_RE.fullmatch(segs[1]) or raw_segs[1] != segs[1]:
                        raise _HttpApiError(
                            HTTPStatus.BAD_REQUEST, "invalid_session_capture", "invalid capture ID"
                        )
                    if len(segs) == 2 and method in {"GET", "DELETE"}:
                        self._handle_session_capture(segs[1], method, query)
                        return
                    if len(segs) == 3 and segs[2] == "confirm" and method == "POST":
                        self._handle_session_capture(segs[1], method, query)
                        return
                    raise _HttpApiError(
                        HTTPStatus.METHOD_NOT_ALLOWED, "method_not_allowed",
                        "method not allowed", headers={"Allow": "GET, POST, DELETE"},
                    )

            if segs == ["approvals", "pending"] and self.server.approval_broker is not None:
                if method != "GET":
                    raise _HttpApiError(
                        HTTPStatus.METHOD_NOT_ALLOWED,
                        "method_not_allowed",
                        "GET required",
                        headers={"Allow": "GET"},
                    )
                self._handle_pending_approval(query)
                return

            if (
                len(segs) == 3
                and segs[0] == "approvals"
                and segs[2] == "decision"
                and self.server.approval_broker is not None
            ):
                if method != "POST":
                    raise _HttpApiError(
                        HTTPStatus.METHOD_NOT_ALLOWED,
                        "method_not_allowed",
                        "POST required",
                        headers={"Allow": "POST"},
                    )
                self._handle_approval_decision(segs[1], query)
                return

            if segs == ["runs"]:
                if method == "POST":
                    if self.server.provider_key_configurer:
                        with self.server.provider_lock:
                            self._handle_start_run(query)
                    else:
                        self._handle_start_run(query)
                    return
                if method == "GET":
                    self._handle_list_runs(query)
                    return
                raise _HttpApiError(
                    HTTPStatus.METHOD_NOT_ALLOWED,
                    "method_not_allowed",
                    "method not allowed",
                    headers={"Allow": "GET, POST"},
                )

            if len(segs) >= 2 and segs[0] == "runs":
                run_id = _validate_run_id(raw_segs[1], segs[1])
                tail = segs[2:]
                routes: dict[tuple[str, ...], tuple[str, Any]] = {
                    (): ("GET", lambda: self._handle_get_snapshot(run_id, query)),
                    ("cancel",): ("POST", lambda: self._handle_cancel_run(run_id, query)),
                    ("result",): ("GET", lambda: self._handle_get_result(run_id, query)),
                    ("results",): ("GET", lambda: self._handle_get_result(run_id, query)),
                    ("state",): ("GET", lambda: self._handle_get_state(run_id, query)),
                    ("artifacts",): ("GET", lambda: self._handle_get_artifacts(run_id, query)),
                    ("events",): ("GET", lambda: self._handle_get_events(run_id, query)),
                    ("events", "stream"): (
                        "GET",
                        lambda: self._handle_stream_events(run_id, query),
                    ),
                    ("traffic",): ("GET", lambda: self._handle_search_traffic(run_id, query)),
                    ("report",): ("POST", lambda: self._handle_update_report(run_id, query)),
                    ("report", "revisions"): (
                        "GET",
                        lambda: self._handle_report_revisions(run_id, query),
                    ),
                    ("revalidate",): ("POST", lambda: self._handle_revalidate_run(run_id, query)),
                    ("export",): ("GET", lambda: self._handle_export_query(run_id, query)),
                    ("exports",): ("POST", lambda: self._handle_export_post(run_id, query)),
                }
                tail_key = tuple(tail)
                if tail_key in routes:
                    expected_method, handler = routes[tail_key]
                    if method != expected_method:
                        raise _HttpApiError(
                            HTTPStatus.METHOD_NOT_ALLOWED,
                            "method_not_allowed",
                            f"method {method} not allowed",
                            headers={"Allow": expected_method},
                        )
                    handler()
                    return
                if tail[:2] == ["report", "revisions"] and (
                    len(tail) == 3
                    or (len(tail) == 5 and tail[3] in ("items", "exports", "published"))
                ):
                    if method != "GET":
                        raise _HttpApiError(
                            405, "method_not_allowed", "GET required", headers={"Allow": "GET"}
                        )
                    self._require_query(query)
                    if not re.fullmatch(r"0|[1-9][0-9]{0,3}", tail[2]):
                        raise _HttpApiError(400, "invalid_revision", "invalid revision number")
                    if len(tail) == 5 and tail[3] == "published":
                        self._send_published(run_id, tail[4], revision=int(tail[2]))
                        return
                    if len(tail) == 5 and tail[3] == "exports":
                        fmt = tail[4]
                        if fmt not in ("json", "evidence_zip"):
                            raise _HttpApiError(
                                400,
                                "unsupported_revision_export_format",
                                "unsupported revision format",
                            )
                        manager = self.server.manager
                        if type(manager) is not RunManager:
                            raise NotImplementedError("stored revision exports are not configured")
                        self._require_not_shutting_down()
                        data = manager.export_report_revision(
                            run_id, int(tail[2]), fmt, self.server.config.max_export_bytes
                        )
                        suffix = "json" if fmt == "json" else "evidence.zip"
                        mime = (
                            "application/json; charset=utf-8"
                            if fmt == "json"
                            else "application/zip"
                        )
                        self._send_attachment(
                            data, mime, f"{run_id}.rev-{int(tail[2]):04d}.{suffix}"
                        )
                        return
                    vid = _validate_run_id(raw_segs[-1], tail[-1]) if len(tail) == 5 else None
                    read = getattr(self.server.manager, "read_report_revision", None)
                    if not callable(read):
                        raise NotImplementedError("stored report revisions are not configured")
                    self._send_json(200, read(run_id, int(tail[2]), vid))
                    return
                if len(tail) == 2 and tail[0] == "exports":
                    if method != "GET":
                        raise _HttpApiError(
                            HTTPStatus.METHOD_NOT_ALLOWED,
                            "method_not_allowed",
                            "method not allowed",
                            headers={"Allow": "GET"},
                        )
                    self._handle_export_run(run_id, tail[1], query)
                    return

            raise _HttpApiError(HTTPStatus.NOT_FOUND, "not_found", "endpoint not found")
        except RevisionReadError as exc:
            self._send_error_json(exc.status, exc.code, str(exc))
        except _HttpApiError as exc:
            self._send_error_json(exc.status, exc.code, exc.message, headers=exc.headers)
        except TrafficStoreBusy as exc:
            self._send_store_busy(exc)
        except (PlanningError, ValueError) as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "validation_error", str(exc))
        except EngineError as exc:
            self._send_engine_error(exc)
        except NotImplementedError as exc:
            self._send_error_json(HTTPStatus.NOT_IMPLEMENTED, "not_implemented", str(exc))
        except Exception:
            self._send_error_json(
                HTTPStatus.INTERNAL_SERVER_ERROR, "internal_error", "internal server error"
            )

    def _require_local_browser_origin(self, method: str) -> None:
        """Reject browser requests addressed to a foreign Host or Origin on loopback."""
        if not _is_loopback_host(self.server.config.host):
            return
        hosts = self.headers.get_all("Host", [])
        if len(hosts) != 1 or any(char.isspace() for char in hosts[0]):
            raise _HttpApiError(HTTPStatus.FORBIDDEN, "invalid_host", "invalid local Host")
        try:
            target = urlsplit(f"//{hosts[0]}")
            host = target.hostname
            port = target.port
        except ValueError:
            raise _HttpApiError(
                HTTPStatus.FORBIDDEN, "invalid_host", "invalid local Host"
            ) from None
        if (
            not host
            or not _is_loopback_host(host)
            or (port is not None and port != self.server.server_address[1])
            or target.username is not None
            or target.password is not None
            or target.path
            or target.query
            or target.fragment
        ):
            raise _HttpApiError(HTTPStatus.FORBIDDEN, "invalid_host", "invalid local Host")
        if method in {"POST", "PUT", "PATCH", "DELETE"}:
            if self.headers.get("Sec-Fetch-Site", "").lower() == "cross-site":
                raise _HttpApiError(
                    HTTPStatus.FORBIDDEN, "invalid_origin", "cross-site request denied"
                )
            origins = self.headers.get_all("Origin", [])
            if len(origins) > 1:
                raise _HttpApiError(HTTPStatus.FORBIDDEN, "invalid_origin", "invalid Origin")
            if origins:
                try:
                    origin = urlsplit(origins[0])
                    same_origin = (
                        origin.scheme == "http"
                        and origin.hostname == host
                        and origin.port == self.server.server_address[1]
                        and not origin.path
                        and not origin.query
                        and not origin.fragment
                        and origin.username is None
                        and origin.password is None
                    )
                except ValueError:
                    same_origin = False
                if not same_origin:
                    raise _HttpApiError(HTTPStatus.FORBIDDEN, "invalid_origin", "invalid Origin")

    def _send_ui(self) -> None:
        if not _is_loopback_host(self.server.config.host):
            raise _HttpApiError(HTTPStatus.NOT_FOUND, "not_found", "endpoint not found")
        body = Path(__file__).with_name("ui.html").read_bytes()
        try:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                "img-src 'self'; "
                "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
            )
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            return

    def _send_ui_image(self, filename: str) -> None:
        if not _is_loopback_host(self.server.config.host):
            raise _HttpApiError(HTTPStatus.NOT_FOUND, "not_found", "endpoint not found")
        body = Path(__file__).with_name(filename).read_bytes()
        try:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            return

    def _require_query(
        self, query: dict[str, list[str]], allowed: set[str] | frozenset[str] = frozenset()
    ) -> None:
        unknown = sorted(set(query) - set(allowed))
        if unknown:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_query_param",
                f"unexpected query params: {', '.join(unknown)}",
            )

    def _query_one(
        self, query: dict[str, list[str]], name: str, *, required: bool = False
    ) -> str | None:
        vals = query.get(name)
        if vals is None:
            if required:
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST, "missing_query_param", f"missing query param: {name}"
                )
            return None
        if len(vals) != 1:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST, "invalid_query_param", f"duplicate query param: {name}"
            )
        return vals[0]

    def _read_body(self, *, allow_empty: bool = False) -> bytes:
        if self.headers.get("Transfer-Encoding", "").strip():
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST, "unsupported_transfer_encoding", "Content-Length required"
            )
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            if allow_empty:
                return b""
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST, "missing_content_length", "Content-Length required"
            )
        if not re.fullmatch(r"[0-9]+", raw_len.strip()):
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST, "invalid_content_length", "invalid Content-Length"
            )
        length = int(raw_len.strip())
        if length > self.server.config.max_request_body_bytes:
            raise _HttpApiError(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                "payload_too_large",
                f"request body exceeds {self.server.config.max_request_body_bytes} bytes",
            )
        if length == 0:
            return b""
        data = self.rfile.read(length)
        if len(data) != length:
            raise _HttpApiError(HTTPStatus.BAD_REQUEST, "incomplete_body", "request body truncated")
        return data

    def _read_optional_json_object(self) -> dict[str, Any]:
        raw = self._read_body(allow_empty=True)
        if not raw:
            return {}
        if (
            self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            != "application/json"
        ):
            raise _HttpApiError(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                "unsupported_media_type",
                "Content-Type must be application/json",
            )
        return _parse_json_object(raw)

    def _require_json_object(self) -> dict[str, Any]:
        if (
            self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            != "application/json"
        ):
            raise _HttpApiError(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                "unsupported_media_type",
                "Content-Type must be application/json",
            )
        return _parse_json_object(self._read_body(allow_empty=False))

    def _require_not_shutting_down(self) -> None:
        if self.server.stop_event.is_set():
            raise _HttpApiError(
                HTTPStatus.SERVICE_UNAVAILABLE,
                "server_shutting_down",
                "server is shutting down",
            )

    def _require_capture_browser_origin(self) -> None:
        # Opening a browser and binding a credential must never be triggered
        # by a cross-site form, no-cors request, or another local origin.
        if len(self.headers.get_all("Origin", [])) != 1:
            raise _HttpApiError(
                HTTPStatus.FORBIDDEN, "invalid_origin", "same-origin browser required"
            )

    def _handle_start_session_capture(self, query: dict[str, list[str]]) -> None:
        self._require_query(query)
        self._require_capture_browser_origin()
        payload = self._require_json_object()
        target = payload.get("url")
        policy = self.server.session_capture_policy
        broker = self.server.session_capture_broker
        assert policy is not None and broker is not None
        if (
            set(payload) != {"url"}
            or not isinstance(target, str)
            or len(target) > 2048
        ):
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST, "invalid_session_capture", "invalid capture target"
            )
        try:
            if policy.url_scope_error("url", target) is not None:
                raise ValueError
            self._require_not_shutting_down()
            capture_id = broker.start(target)
            status = broker.status(capture_id)
        except (ValueError, SessionCaptureError):
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST, "invalid_session_capture", "capture target unavailable"
            ) from None
        self._send_json(
            HTTPStatus.CREATED,
            {"capture_id": capture_id, **status},
            headers={"Cache-Control": "no-store"},
        )

    def _handle_session_capture(
        self, capture_id: str, method: str, query: dict[str, list[str]]
    ) -> None:
        self._require_query(query)
        broker = self.server.session_capture_broker
        assert broker is not None
        if method != "GET":
            self._require_capture_browser_origin()
            payload = self._read_optional_json_object()
            if payload:
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST, "invalid_session_capture", "empty body required"
                )
        try:
            if method == "GET":
                status = broker.status(capture_id)
            elif method == "POST":
                status = broker.confirm(capture_id)
            else:
                status = broker.cancel(capture_id)
            if status is None:
                status = broker.status(capture_id)
        except SessionCaptureError:
            raise _HttpApiError(
                HTTPStatus.CONFLICT, "session_capture_unavailable",
                "session capture is unavailable",
            ) from None
        self._send_json(
            HTTPStatus.OK,
            {"capture_id": capture_id, **status},
            headers={"Cache-Control": "no-store"},
        )

    def _handle_openai_key(self, method: str, query: dict[str, list[str]]) -> None:
        self._require_query(query)
        if not _is_loopback_host(self.server.config.host):
            raise _HttpApiError(HTTPStatus.NOT_FOUND, "not_found", "endpoint not found")
        if method not in {"PUT", "DELETE"}:
            raise _HttpApiError(
                HTTPStatus.METHOD_NOT_ALLOWED, "method_not_allowed", "PUT or DELETE required",
                headers={"Allow": "PUT, DELETE"},
            )
        # Unlike ordinary run requests, a key change requires a browser Origin.
        # This prevents a cross-site form or no-cors request from changing local credentials.
        if len(self.headers.get_all("Origin", [])) != 1:
            raise _HttpApiError(
                HTTPStatus.FORBIDDEN, "invalid_origin", "same-origin browser required"
            )
        api_key: str | None = None
        if method == "PUT":
            payload = self._require_json_object()
            api_key = payload.get("api_key")
            if (
                set(payload) != {"api_key"}
                or not isinstance(api_key, str)
                or not api_key.isascii()
                or not 8 <= len(api_key) <= 512
                or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in api_key)
            ):
                raise _HttpApiError(HTTPStatus.BAD_REQUEST, "invalid_api_key", "invalid API key")
        with self.server.provider_lock:
            self._require_not_shutting_down()
            if any(not run.status.is_terminal for run in self.server.manager.list_runs()):
                raise _HttpApiError(
                    HTTPStatus.CONFLICT, "run_active", "finish or cancel the current run first"
                )
            try:
                assert self.server.provider_key_configurer is not None
                self.server.provider_key_configurer(api_key)
            except (ConfigError, ValueError):
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST, "invalid_api_key", "API key configuration failed"
                ) from None
            self.server.providers = tuple(
                replace(choice, available=api_key is not None) if choice.id == "openai" else choice
                for choice in self.server.providers
            )
            if api_key is not None:
                self.server.default_provider_id = "openai"
            elif self.server.default_provider_id == "openai":
                self.server.default_provider_id = next(
                    choice.id for choice in self.server.providers if choice.available
                )
            self._send_json(
                HTTPStatus.OK,
                {"provider_id": "openai", "available": api_key is not None,
                 "default_provider": self.server.default_provider_id},
                headers={"Cache-Control": "no-store"},
            )

    def _handle_start_run(self, query: dict[str, list[str]]) -> None:
        self._require_query(query)
        payload = self._require_json_object()
        raw_provider_id = payload.pop("provider_id", self.server.default_provider_id)
        if not isinstance(raw_provider_id, str) or not _PROVIDER_ID_RE.fullmatch(
            raw_provider_id
        ):
            raise _HttpApiError(HTTPStatus.BAD_REQUEST, "invalid_provider", "invalid provider id")
        choice = next(
            (item for item in self.server.providers if item.id == raw_provider_id), None
        )
        if choice is None:
            raise _HttpApiError(HTTPStatus.BAD_REQUEST, "invalid_provider", "unknown provider id")
        if not choice.available:
            raise _HttpApiError(
                HTTPStatus.CONFLICT, "provider_unavailable", "selected provider is unavailable"
            )
        auth_absent = object()
        raw_auth = payload.pop("auth", auth_absent)
        raw_documents = payload.pop("documents", None)
        documents = None
        if raw_documents is not None:
            if (
                not isinstance(raw_documents, dict)
                or len(raw_documents) > 20
                or any(
                    not isinstance(key, str)
                    or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", key)
                    or not isinstance(value, str)
                    or len(value.encode("utf-8")) > 1 << 20
                    for key, value in raw_documents.items()
                )
            ):
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_documents",
                    "documents must map up to 20 IDs to UTF-8 text of at most 1 MiB",
                )
            documents = {key: value.encode("utf-8") for key, value in raw_documents.items()}
        spec, run_id, background = _parse_start_run(payload)
        if _RUN_PROVIDER_METADATA_KEY in spec.metadata:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST, "invalid_provider", "reserved provider metadata"
            )
        if spec.metadata.get("goal_kind") == "xss_execution" and (
            spec.metadata.get("xss_browser") != "enabled"
            or spec.metadata.get("xss_repeat_safe_get") != "confirmed"
        ):
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "xss_browser_required",
                "XSS execution requires browser verification and confirmed repeat-safe GET targets",
            )
        if self.server.provider_switching_enabled:
            spec = replace(
                spec,
                metadata={**spec.metadata, _RUN_PROVIDER_METADATA_KEY: choice.id},
            )
        broker = self.server.approval_broker
        if broker is not None and not background:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_run_mode",
                "local approval requires a background run",
            )
        if broker is not None and run_id is None:
            run_id = uuid4().hex
        auth_setup: Callable[[Any], None] | None = None
        if raw_auth is not auth_absent:
            if (
                not isinstance(raw_auth, dict)
                or raw_auth.get("type") not in {"phpsessid", "capture_ticket"}
                or set(raw_auth) != (
                    {"type", "value"} if raw_auth.get("type") == "phpsessid"
                    else {"type", "id"}
                )
            ):
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST, "invalid_session", "invalid PHP session input"
                )
            capture_id: str | None = None
            if raw_auth["type"] == "phpsessid":
                try:
                    session_value = validate_php_session_value(raw_auth["value"])
                except AuthContextError:
                    raise _HttpApiError(
                        HTTPStatus.BAD_REQUEST, "invalid_session", "invalid PHP session input"
                    ) from None
            else:
                self._require_capture_browser_origin()
                if self.server.session_capture_broker is None:
                    raise _HttpApiError(
                        HTTPStatus.BAD_REQUEST, "invalid_session", "session capture unavailable"
                    )
                raw_capture_id = raw_auth["id"]
                if (
                    not isinstance(raw_capture_id, str)
                    or not _CAPTURE_ID_RE.fullmatch(raw_capture_id)
                ):
                    raise _HttpApiError(
                        HTTPStatus.BAD_REQUEST, "invalid_session", "invalid capture ID"
                    )
                capture_id = raw_capture_id
            if not spec.scope.target_urls or "auth_context_id" in spec.metadata:
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST, "invalid_session", "invalid PHP session scope"
                )
            origins: set[str] = set()
            for url in spec.scope.target_urls:
                try:
                    origins.add(canonical_http_origin(url))
                except AuthContextError:
                    raise _HttpApiError(
                        HTTPStatus.BAD_REQUEST, "invalid_session", "invalid PHP session scope"
                    ) from None
            if len(origins) != 1:
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST, "invalid_session", "invalid PHP session scope"
                )
            origin = origins.pop()
            if capture_id is not None:
                try:
                    assert self.server.session_capture_broker is not None
                    session_credentials = self.server.session_capture_broker.consume(
                        capture_id, origin
                    )
                except SessionCaptureError:
                    raise _HttpApiError(
                        HTTPStatus.CONFLICT, "invalid_session", "session capture unavailable"
                    ) from None
            else:
                session_credentials = session_value
            guidance = (
                f"An operator browser session is available for {origin} as "
                f"auth_context_id '{OPERATOR_PHP_AUTH_CONTEXT_ID}'. "
                "Use this ID for same-origin authenticated HTTP and XSS tool calls."
            )
            spec = replace(
                spec,
                scope=replace(
                    spec.scope,
                    notes="\n".join(filter(None, (spec.scope.notes, guidance))),
                ),
            )

            def auth_setup(engine: Any) -> None:
                if isinstance(session_credentials, str):
                    engine.register_operator_php_session(
                        origin=origin, value=session_credentials
                    )
                else:
                    engine.register_operator_browser_session(
                        origin=origin, cookies=session_credentials
                    )

        engine_setup: Callable[[Any], None] | None = None
        if broker is not None or auth_setup is not None:

            def engine_setup(engine: Any) -> None:
                if broker is not None and run_id is not None:
                    broker.bind_current_run(run_id)
                if auth_setup is not None:
                    auth_setup(engine)

        self._require_not_shutting_down()
        snap = self.server.manager.start_run(
            spec,
            run_id=run_id,
            background=background,
            **({"documents": documents} if documents is not None else {}),
            **({"engine_setup": engine_setup} if engine_setup is not None else {}),
        )
        self._send_json(HTTPStatus.CREATED, _serialize_snapshot(snap))

    def _handle_pending_approval(self, query: dict[str, list[str]]) -> None:
        self._require_query(query)
        broker = self.server.approval_broker
        assert broker is not None
        self._send_json(HTTPStatus.OK, {"pending": broker.snapshot()})

    def _handle_approval_decision(
        self, approval_id: str, query: dict[str, list[str]]
    ) -> None:
        self._require_query(query)
        broker = self.server.approval_broker
        assert broker is not None
        if not re.fullmatch(r"[0-9a-f]{32}", approval_id):
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST, "invalid_approval", "invalid approval id"
            )
        payload = self._require_json_object()
        if set(payload) != {"approved"} or type(payload["approved"]) is not bool:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST, "invalid_approval", "approved must be a boolean"
            )
        self._require_not_shutting_down()
        if not broker.decide(approval_id, approved=payload["approved"]):
            raise _HttpApiError(
                HTTPStatus.CONFLICT, "approval_unavailable", "approval is no longer pending"
            )
        self._send_json(
            HTTPStatus.OK, {"id": approval_id, "approved": payload["approved"]}
        )

    def _handle_list_runs(self, query: dict[str, list[str]]) -> None:
        self._require_query(query, {"status"})
        raw_status = self._query_one(query, "status")
        status_filter = None
        if raw_status:
            try:
                status_filter = RunLifecycleStatus(raw_status)
            except ValueError as exc:
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST, "invalid_status", f"invalid status: {raw_status!r}"
                ) from exc
        runs = [_serialize_snapshot(s) for s in self.server.manager.list_runs(status=status_filter)]
        self._send_json(HTTPStatus.OK, {"runs": runs, "total": len(runs)})

    def _handle_get_snapshot(self, run_id: str, query: dict[str, list[str]]) -> None:
        self._require_query(query)
        self._send_json(
            HTTPStatus.OK, _serialize_snapshot(self.server.manager.get_snapshot(run_id))
        )

    def _handle_cancel_run(self, run_id: str, query: dict[str, list[str]]) -> None:
        self._require_query(query)
        payload = self._read_optional_json_object()
        _check_keys(payload, {"reason"}, "cancel")
        reason = payload.get("reason", "cancelled by caller")
        if not isinstance(reason, str) or not reason.strip():
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST, "invalid_request", "reason must be a nonempty string"
            )
        self._require_not_shutting_down()
        snap = self.server.manager.cancel_run(run_id, reason=reason.strip())
        if self.server.approval_broker is not None:
            self.server.approval_broker.reject_pending(run_id=run_id)
        self._send_json(HTTPStatus.OK, _serialize_snapshot(snap))

    def _handle_get_result(self, run_id: str, query: dict[str, list[str]]) -> None:
        self._require_query(query)
        result = self.server.manager.get_result(run_id)
        if result is None:
            raise _HttpApiError(
                HTTPStatus.CONFLICT, "run_not_finished", f"run {run_id!r} has not finished"
            )
        self._send_json(HTTPStatus.OK, _serialize_result(result))

    def _handle_get_state(self, run_id: str, query: dict[str, list[str]]) -> None:
        self._require_query(query)
        self._send_json(
            HTTPStatus.OK, _sanitize_json(self.server.manager.get_state(run_id), strip_paths=True)
        )

    def _handle_get_artifacts(self, run_id: str, query: dict[str, list[str]]) -> None:
        self._require_query(query)
        raw = self.server.manager.get_artifacts(run_id)
        formats: set[str] = {"json", "markdown"}
        for candidate in (self.server.exporter, getattr(self.server.manager, "_exporter", None)):
            if isinstance(candidate, RunExporter):
                formats.update(fmt.value for fmt in candidate.supported_formats())
        payload = _sanitize_json(raw, strip_paths=True)
        assert isinstance(payload, dict)
        payload["available_export_formats"] = sorted(formats)
        self._send_json(HTTPStatus.OK, payload)

    def _handle_search_traffic(self, run_id: str, query: dict[str, list[str]]) -> None:
        self._require_query(
            query,
            {
                "intent_id",
                "worker_run_id",
                "transaction_id",
                "target",
                "status_code",
                "text_query",
                "limit",
                "offset",
                "vulnerability_id",
                "as_of_seq",
            },
        )
        filters: dict[str, Any] = {}
        if "vulnerability_id" in query and any(
            k in query for k in ("intent_id", "worker_run_id", "target")
        ):
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_query_param",
                "vulnerability_id cannot be combined with intent_id, worker_run_id, or target",
            )
        for key in (
            "intent_id",
            "worker_run_id",
            "transaction_id",
            "target",
            "text_query",
            "vulnerability_id",
        ):
            val = self._query_one(query, key)
            if val is not None:
                if not val.strip():
                    raise _HttpApiError(
                        HTTPStatus.BAD_REQUEST, "invalid_query_param", f"{key} must not be blank"
                    )
                filters[key] = val.strip()
        if (raw_code := self._query_one(query, "status_code")) is not None:
            filters["status_code"] = _parse_int_range(raw_code, "status_code", 100, 599)
        if (raw_limit := self._query_one(query, "limit")) is not None:
            filters["limit"] = _parse_int_range(
                raw_limit, "limit", 1, self.server.config.max_events_limit
            )
        if (raw_offset := self._query_one(query, "offset")) is not None:
            filters["offset"] = _parse_non_neg_int(raw_offset, "offset")

        if (value := self._query_one(query, "as_of_seq")) is not None:
            filters["as_of_seq"] = _parse_non_neg_int(value, "as_of_seq")
        reader = getattr(self.server.manager, "search_traffic_page", None)
        if reader is None and "as_of_seq" in filters:
            raise NotImplementedError("as_of_seq is not configured")
        try:
            raw = (reader or self.server.manager.search_traffic)(run_id, **filters)
        except TrafficStoreUnreadable as exc:
            raise _HttpApiError(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                "traffic_store_unreadable",
                "traffic store is unreadable",
            ) from exc
        if isinstance(raw, Mapping):
            sanitized = _sanitize_json(raw, strip_paths=True)
            if isinstance(sanitized, dict) and sanitized.get("run_id") not in (None, "", run_id):
                raise _HttpApiError(
                    HTTPStatus.INTERNAL_SERVER_ERROR, "cross_run_traffic", "cross-run traffic"
                )
            if any(
                item.get("run_id") not in (None, "", run_id)
                for item in sanitized.get("entries", ())
                if isinstance(item, dict)
            ):
                raise _HttpApiError(
                    HTTPStatus.INTERNAL_SERVER_ERROR, "cross_run_traffic", "cross-run traffic"
                )
            self._send_json(HTTPStatus.OK, sanitized)
            return

        entries = _sanitize_json(list(raw), strip_paths=True)
        for item in entries:
            if isinstance(item, dict) and item.get("run_id") not in (None, "", run_id):
                raise _HttpApiError(
                    HTTPStatus.INTERNAL_SERVER_ERROR, "cross_run_traffic", "cross-run traffic"
                )
        self._send_json(
            HTTPStatus.OK, {"run_id": run_id, "entries": entries, "total": len(entries)}
        )

    def _handle_update_report(self, run_id: str, query: dict[str, list[str]]) -> None:
        self._require_query(query)
        payload = self._read_optional_json_object()
        _check_keys(
            payload,
            {
                "auto_discover",
                "note",
                "strict",
                "include_persisted_revalidation",
                "vulnerability_ids",
                "max_auto_candidates",
                "bindings",
                "original_evidence_ids",
                "original_unavailable_reason",
            },
            "report",
        )
        options: dict[str, Any] = {}
        if "vulnerability_ids" in payload:
            options["vulnerability_ids"] = _parse_report_vulnerability_ids(
                payload["vulnerability_ids"]
            )
        if "max_auto_candidates" in payload:
            mac = payload["max_auto_candidates"]
            if type(mac) is not int or not 1 <= mac <= 50:
                raise _bad_request("max_auto_candidates must be an int in 1..50")
            options["max_auto_candidates"] = mac
        if "original_unavailable_reason" in payload:
            reason = payload["original_unavailable_reason"]
            if not isinstance(reason, str):
                raise _bad_request("invalid original evidence absence reason")
            options["original_unavailable_reason"] = reason
        if "original_evidence_ids" in payload:
            ids = payload["original_evidence_ids"]
            if (
                not isinstance(ids, list)
                or len(ids) > 64
                or not all(
                    isinstance(v, str) and re.fullmatch(r"orig1_[A-Za-z0-9_-]{107}", v) for v in ids
                )
            ):
                raise _bad_request("invalid original evidence references")
            options["original_evidence_ids"] = ids
        if "bindings" in payload:
            options["bindings_by_vulnerability"] = _parse_report_bindings(payload["bindings"])
        for key in ("auto_discover", "strict", "include_persisted_revalidation"):
            if key in payload:
                if type(payload[key]) is not bool:
                    raise _HttpApiError(
                        HTTPStatus.BAD_REQUEST, "invalid_request", f"{key} must be bool"
                    )
                options[key] = payload[key]
        if "note" in payload:
            if not isinstance(payload["note"], str) or len(payload["note"]) > 1000:
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST, "invalid_request", "note must be str <= 1000 chars"
                )
            options["note"] = payload["note"]
        self._require_not_shutting_down()
        try:
            result = self._run_operation("update_report", run_id, options)
        except RunStoreUnreadable as exc:
            raise _HttpApiError(
                HTTPStatus.INTERNAL_SERVER_ERROR, "run_store_unreadable", "run store is unreadable"
            ) from exc
        self._send_json(HTTPStatus.OK, result)

    def _run_operation(self, name: str, run_id: str, options: dict[str, Any]) -> dict[str, Any]:
        """Run a post-run operation; the revision comes only from that same call."""
        manager = self.server.manager
        operation = getattr(manager, f"{name}_operation", None)
        if callable(operation):
            outcome = operation(run_id, **options)
            result, revision = outcome.result, outcome.revision
        else:
            result, revision = getattr(manager, name)(run_id, **options), None
        body = _serialize_result(result)
        if revision is not None:
            body["report_revision"] = _serialize_revision(revision)
            body["report_revision_available"] = True
        else:
            body["report_revision_available"] = False
        return body

    def _handle_report_revisions(self, run_id: str, query: dict[str, list[str]]) -> None:
        self._require_query(query)
        read = getattr(self.server.manager, "read_report_revision", None)
        if callable(read):
            try:
                archive = read(run_id, None)
            except NotImplementedError:
                pass  # Preserve the metadata-only callback of older custom managers.
            else:
                self._send_json(HTTPStatus.OK, archive)
                return
        getter = getattr(self.server.manager, "get_report_history", None)
        if not callable(getter):
            raise NotImplementedError("report history is not supported by this manager")
        history = getter(run_id)
        rows = []
        for meta in getattr(history, "revisions", ()) or ():
            row = _serialize_revision_metadata(meta)
            if row.get("run_id") != run_id:
                raise RevisionReadError(409, "revision_identity_mismatch")
            row.update(registered=True, readable=None, unreadable_reason=None)
            rows.append(row)
        self._send_json(
            HTTPStatus.OK,
            {"run_id": run_id, "revisions": sorted(rows, key=lambda row: row["revision"])},
        )

    def _handle_revalidate_run(self, run_id: str, query: dict[str, list[str]]) -> None:
        self._require_query(query)
        payload = self._read_optional_json_object()
        _check_keys(
            payload,
            {"note", "strict", "required_headers"},
            "revalidate",
        )
        options: dict[str, Any] = {}
        if "strict" in payload:
            if type(payload["strict"]) is not bool:
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST, "invalid_request", "strict must be bool"
                )
            options["strict"] = payload["strict"]
        if "note" in payload:
            if not isinstance(payload["note"], str) or len(payload["note"]) > 1000:
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST, "invalid_request", "note must be str <= 1000 chars"
                )
            options["note"] = payload["note"]
        if "required_headers" in payload:
            hdrs = _parse_str_list(payload["required_headers"], "required_headers")
            if len(hdrs) > 32 or any(not _HEADER_NAME_RE.match(h) for h in hdrs):
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST, "invalid_request", "invalid required_headers"
                )
            options["required_headers"] = tuple(h.lower() for h in hdrs)
        self._require_not_shutting_down()
        self._send_json(HTTPStatus.OK, self._run_operation("revalidate_run", run_id, options))

    def _handle_get_events(self, run_id: str, query: dict[str, list[str]]) -> None:
        self._require_query(query, {"after_seq", "limit", "intent_id", "stream"})
        raw_stream = self._query_one(query, "stream")
        wants_sse = "text/event-stream" in self.headers.get("Accept", "").lower()
        if raw_stream is not None:
            low = raw_stream.strip().lower()
            if low in {"1", "true", "yes"}:
                wants_sse = True
            elif low in {"0", "false", "no"}:
                wants_sse = False
            else:
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST, "invalid_query_param", "stream must be bool"
                )
        if wants_sse:
            self._handle_stream_events(run_id, {k: v for k, v in query.items() if k != "stream"})
            return

        after_seq = (
            _parse_non_neg_int(raw, "after_seq")
            if (raw := self._query_one(query, "after_seq")) is not None
            else 0
        )
        limit = (
            _parse_int_range(raw_lim, "limit", 1, self.server.config.max_events_limit)
            if (raw_lim := self._query_one(query, "limit")) is not None
            else self.server.config.default_events_limit
        )
        intent_id = self._query_one(query, "intent_id") or None
        page = self.server.manager.get_events(
            run_id, after_seq=after_seq, limit=limit, intent_id=intent_id
        )
        self._send_json(
            HTTPStatus.OK,
            {
                "run_id": page.run_id,
                "events": [_serialize_event(ev) for ev in page.events],
                "next_cursor": page.next_cursor,
                "has_more": page.has_more,
            },
        )

    def _parse_stream_cursor(self, query: dict[str, list[str]]) -> int:
        a = (
            _parse_non_neg_int(raw, "after_seq")
            if (raw := self._query_one(query, "after_seq")) is not None
            else None
        )
        c = (
            _parse_non_neg_int(raw, "cursor")
            if (raw := self._query_one(query, "cursor")) is not None
            else None
        )
        if a is not None and c is not None and a != c:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST, "invalid_query_param", "conflicting cursor params"
            )
        if a is not None or c is not None:
            return a if a is not None else c  # type: ignore[return-value]
        last_id = self.headers.get("Last-Event-ID")
        return (
            _parse_non_neg_int(last_id.strip(), "Last-Event-ID")
            if last_id and last_id.strip()
            else 0
        )

    def _handle_stream_events(self, run_id: str, query: dict[str, list[str]]) -> None:
        self._require_query(query, {"after_seq", "cursor", "intent_id"})
        cursor = self._parse_stream_cursor(query)
        intent_id = self._query_one(query, "intent_id") or None
        self.server.manager.get_snapshot(run_id)
        if not self.server.stream_sem.acquire(blocking=False):
            raise _HttpApiError(
                HTTPStatus.TOO_MANY_REQUESTS,
                "too_many_streams",
                "concurrent SSE stream limit reached",
                headers={"Retry-After": "1"},
            )
        try:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache, no-transform")
            self.send_header("X-Accel-Buffering", "no")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.flush()

            cfg = self.server.config
            deadline = time.monotonic() + cfg.max_stream_duration_s
            next_hb = time.monotonic() + cfg.stream_heartbeat_interval_s

            while not self.server.stop_event.is_set() and not self._is_client_disconnected():
                if time.monotonic() >= deadline:
                    self._emit_sse_timeout(run_id, cursor)
                    break
                cursor, had_more, timed_out, stopped = self._flush_sse_events(
                    run_id,
                    cursor,
                    intent_id=intent_id,
                    limit=cfg.max_events_limit,
                    deadline=deadline,
                )
                if stopped:
                    break
                if timed_out or time.monotonic() >= deadline:
                    self._emit_sse_timeout(run_id, cursor)
                    break
                if had_more:
                    continue
                snap = self.server.manager.get_snapshot(run_id)
                if snap.status.is_terminal:
                    drain_timed_out = False
                    while (
                        not self.server.stop_event.is_set() and not self._is_client_disconnected()
                    ):
                        if time.monotonic() >= deadline:
                            drain_timed_out = True
                            break
                        cursor, extra, d_timed_out, d_stopped = self._flush_sse_events(
                            run_id,
                            cursor,
                            intent_id=intent_id,
                            limit=cfg.max_events_limit,
                            deadline=deadline,
                        )
                        if d_stopped:
                            return
                        if d_timed_out:
                            drain_timed_out = True
                            break
                        if not extra:
                            break
                    if drain_timed_out or time.monotonic() >= deadline:
                        self._emit_sse_timeout(run_id, cursor)
                    else:
                        self._set_remaining_socket_timeout(deadline)
                        self._write_sse_frame(
                            "stream_end",
                            {
                                "run_id": run_id,
                                "status": snap.status.value,
                                "stop_reason": snap.stop_reason.value if snap.stop_reason else None,
                                "objective_outcome": (
                                    snap.objective_outcome.value if snap.objective_outcome else None
                                ),
                                "last_seq": cursor,
                                "reason": "terminal",
                            },
                            event_id=cursor,
                        )
                    break
                now = time.monotonic()
                if now >= deadline:
                    self._emit_sse_timeout(run_id, cursor)
                    break
                if now >= next_hb:
                    self._set_remaining_socket_timeout(deadline)
                    self.wfile.write(b": keep-alive\n\n")
                    self.wfile.flush()
                    next_hb = now + cfg.stream_heartbeat_interval_s
                self.server.stop_event.wait(
                    min(cfg.stream_poll_interval_s, max(0.005, deadline - now))
                )
        except (
            BrokenPipeError,
            ConnectionResetError,
            ConnectionAbortedError,
            TimeoutError,
            OSError,
        ):
            return
        finally:
            self.server.stream_sem.release()

    def _set_remaining_socket_timeout(self, deadline: float) -> None:
        remaining = max(
            0.005, min(self.server.config.request_timeout_s, deadline - time.monotonic())
        )
        self.request.settimeout(remaining)

    def _emit_sse_timeout(self, run_id: str, cursor: int) -> None:
        self.request.settimeout(min(self.server.config.request_timeout_s, 0.25))
        self._write_sse_frame(
            "stream_timeout",
            {
                "run_id": run_id,
                "next_cursor": cursor,
                "reason": "max_stream_duration_reached",
            },
            event_id=cursor,
        )

    def _is_client_disconnected(self) -> bool:
        try:
            readable, _, _ = select.select([self.connection], [], [], 0.0)
            if readable and self.connection.recv(1, socket.MSG_PEEK) == b"":
                return True
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError, ValueError):
            return True
        return False

    def _flush_sse_events(
        self,
        run_id: str,
        cursor: int,
        *,
        intent_id: str | None,
        limit: int,
        deadline: float,
    ) -> tuple[int, bool, bool, bool]:
        batch_limit = min(limit, 32)
        page = self.server.manager.get_events(
            run_id, after_seq=cursor, limit=batch_limit, intent_id=intent_id
        )
        for ev in page.events:
            if self.server.stop_event.is_set() or self._is_client_disconnected():
                return cursor, False, False, True
            if time.monotonic() >= deadline:
                return cursor, True, True, False
            self._set_remaining_socket_timeout(deadline)
            self._write_sse_frame(ev.event, _serialize_event(ev), event_id=ev.seq)
            cursor = ev.seq
        if time.monotonic() >= deadline:
            return cursor, page.has_more, True, False
        return cursor, page.has_more, False, False

    def _write_sse_frame(self, event_name: str, data: Mapping[str, Any], *, event_id: int) -> None:
        encoded = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
        self.wfile.write(f"id: {event_id}\nevent: {event_name}\ndata: {encoded}\n\n".encode())
        self.wfile.flush()

    def _handle_export_query(self, run_id: str, query: dict[str, list[str]]) -> None:
        self._require_query(query, {"format"})
        raw_fmt = self._query_one(query, "format", required=True)
        assert raw_fmt is not None
        self._handle_export_run(run_id, raw_fmt, {})

    def _handle_export_post(self, run_id: str, query: dict[str, list[str]]) -> None:
        self._require_query(query)
        payload = self._require_json_object()
        _check_keys(payload, {"format"}, "export")
        raw_fmt = payload.get("format")
        if not isinstance(raw_fmt, str) or not raw_fmt.strip():
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST, "invalid_request", "format must be a nonempty string"
            )
        self._handle_export_run(run_id, raw_fmt.strip(), {})

    def _handle_export_run(self, run_id: str, raw_format: str, query: dict[str, list[str]]) -> None:
        self._require_query(query)
        try:
            fmt = ExportFormat(raw_format.lower())
        except ValueError as exc:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST, "invalid_export_format", f"invalid format: {raw_format!r}"
            ) from exc

        reader = getattr(self.server.manager, "read_public_report", None)
        # Only the built-in archive exporter can omit materializing its disposable file.
        # An extension's actual output must cross the file and format checks below.
        native = getattr(self.server.manager.export_run, "__func__", None) is RunManager.export_run
        if native and reader and fmt in {ExportFormat.JSON, ExportFormat.MARKDOWN}:
            self._send_published(run_id, fmt.value)
            return
        snap = self.server.manager.get_snapshot(run_id)
        result = self.server.manager.get_result(run_id)
        if result is None:
            raise _HttpApiError(
                HTTPStatus.CONFLICT, "run_not_finished", f"run {run_id!r} has not finished"
            )

        self._require_not_shutting_down()
        try:
            artifact = self.server.manager.export_run(run_id, fmt)
        except NotImplementedError:
            exporter = self.server.exporter
            if exporter is not None and fmt in exporter.supported_formats():
                if not snap.out_dir or Path(snap.out_dir).is_symlink():
                    raise _HttpApiError(
                        HTTPStatus.FORBIDDEN, "unsafe_export_path", "unsafe run_dir"
                    ) from None
                artifact = exporter.export(result, fmt, Path(snap.out_dir))
            else:
                raise

        raw_bytes = self._read_safe_export_bytes(artifact, snap.out_dir)
        if reader and fmt in {ExportFormat.JSON, ExportFormat.MARKDOWN}:
            self._send_published(run_id, fmt.value, candidate=raw_bytes)
            return
        if result.settlement and result.settlement.get("parent"):
            result = self.server.manager.get_result(run_id)
            if result is None:
                raise _HttpApiError(HTTPStatus.CONFLICT, "missing_result", "settlement unavailable")
        if fmt is ExportFormat.MARKDOWN and (
            not result.reports.get("markdown")
            or Path(artifact.path).resolve() != Path(result.reports["markdown"]).resolve()
        ):
            raise _HttpApiError(
                HTTPStatus.INTERNAL_SERVER_ERROR, "invalid_export", "unreadable export"
            )
        safe_bytes, ctype, suffix = self._prepare_served_export(fmt, raw_bytes, result)
        safe_id = _SAFE_FILENAME_RE.sub("_", run_id).strip("._") or "run"
        self._send_attachment(safe_bytes, ctype, f"{safe_id}.{suffix}")

    def _send_published(self, run_id, fmt, revision=None, *, candidate=None):
        if fmt not in ("json", "markdown"):
            raise _HttpApiError(400, "invalid_export_format", "invalid public report format")
        reader = getattr(self.server.manager, "read_public_report", None)
        if not reader:
            raise NotImplementedError("public archive not configured")
        archive = self.server.manager.archive(run_id)
        number = revision if revision is not None else archive.summary(run_id)["latest_revision"]
        try:
            content = reader(
                run_id, fmt, revision=number, limit=self.server.config.max_export_bytes
            )
        except KeyError:
            if revision is None:
                raise _HttpApiError(409, "run_not_finished", "report unavailable") from None
            raise _HttpApiError(404, "revision_not_found", "report unavailable") from None
        if candidate is not None and candidate != content:
            raise _HttpApiError(500, "invalid_export", "unreadable export")
        try:
            result = archive.result(run_id, revision=number)
            clean, _, _ = self._prepare_served_export(ExportFormat(fmt), content, result)
            # JSON formatting belongs to the publication. Check the public projection
            # semantically, and return the original bytes only if nothing needed removing.
            unchanged = (
                json.loads(clean) == _parse_json_object(content)
                if fmt == "json"
                else clean == content
            )
            if not unchanged:
                raise ValueError("nonpublic report")
        except (
            _HttpApiError,
            KeyError,
            ValueError,
            TypeError,
            AttributeError,
            RecursionError,
        ) as exc:
            raise _HttpApiError(500, "invalid_export", "unreadable export") from exc
        ctype, suffix = ("application/json", "json") if fmt == "json" else ("text/markdown", "md")
        label = run_id if revision is None else f"{run_id}.rev-{revision:04d}"
        self._send_attachment(content, ctype + "; charset=utf-8", f"{label}.{suffix}")

    def _send_attachment(self, safe_bytes: bytes, ctype: str, filename: str) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(safe_bytes)))
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(safe_bytes)

    def _read_safe_export_bytes(self, artifact: ExportArtifact, run_out_dir: str) -> bytes:
        if not artifact.path or not run_out_dir:
            raise _HttpApiError(HTTPStatus.FORBIDDEN, "unsafe_export_path", "export path missing")
        root_raw, art_raw = Path(run_out_dir), Path(artifact.path)
        if root_raw.is_symlink() or art_raw.is_symlink():
            raise _HttpApiError(
                HTTPStatus.FORBIDDEN, "unsafe_export_path", "symlink export rejected"
            )
        if (
            not art_raw.absolute().is_relative_to(root_raw.absolute())
            or ".." in art_raw.parts
            or any(
                parent.is_symlink() for parent in art_raw.parents if parent.is_relative_to(root_raw)
            )
        ):
            raise _HttpApiError(HTTPStatus.FORBIDDEN, "unsafe_export_path", "unsafe export path")
        if not art_raw.exists() or not art_raw.is_file():
            raise _HttpApiError(HTTPStatus.NOT_FOUND, "export_missing", "export file unavailable")
        resolved = art_raw.resolve()
        if not resolved.is_relative_to(root_raw.resolve()):
            raise _HttpApiError(
                HTTPStatus.FORBIDDEN, "unsafe_export_path", "export escapes run directory"
            )
        if resolved.name.lower().endswith(_FORBIDDEN_LOG_SUFFIXES):
            raise _HttpApiError(
                HTTPStatus.FORBIDDEN, "unsafe_export_path", "raw logs cannot be exported"
            )
        if resolved.stat().st_size > self.server.config.max_export_bytes:
            raise _HttpApiError(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "export_too_large", "export exceeds limit"
            )
        with resolved.open("rb") as stream:
            data = stream.read(self.server.config.max_export_bytes + 1)
        if len(data) > self.server.config.max_export_bytes:
            raise _HttpApiError(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "export_too_large", "export exceeds limit"
            )
        return data

    def _saved_original_reference(self, run_id: str, number: int) -> dict:
        if type(self.server.manager) is not RunManager:
            raise ValueError("unverified original evidence reference")
        reader = self.server.manager.read_report_revision
        if type(number) is not int or not 0 <= number <= 9999:
            raise ValueError("unverified original evidence reference")
        return reader(run_id, number)["report"]["original_evidence"]

    def _prepare_served_export(
        self, fmt: ExportFormat, raw_bytes: bytes, result: EngineRunResult
    ) -> tuple[bytes, str, str]:
        try:
            if fmt is ExportFormat.CSV:
                return (
                    _public_csv(raw_bytes, result.run_id),
                    "text/csv; charset=utf-8",
                    "vulnerabilities.csv",
                )
            if fmt is ExportFormat.MARKDOWN:
                source = raw_bytes.decode("utf-8")
                lines = source.splitlines()
                expected_identity = {
                    "# 반복 탐색 보고서": f"- **실행 ID:** `{result.run_id}`",
                    "# 반복 탐색 상세 보안 보고서": f"| 실행 ID | `{result.run_id}` |",
                }
                if not lines or expected_identity.get(lines[0]) not in lines[1:8]:
                    raise ValueError("unknown Markdown report")
                rows = [line for line in lines if line.startswith("| 별도 보관 원본 참조 |")]
                if rows and rows != ["| 별도 보관 원본 참조 | 제출 참조 없음 |"]:
                    number = re.search(r"^\| 개정 번호 \| ([0-9]{1,4}) \|$", source, re.MULTILINE)
                    if number is None:
                        raise ValueError("missing revision number for original evidence")
                    ref = self._saved_original_reference(result.run_id, int(number[1]))
                    ids = ", ".join(f"`{v}`" for v in ref["ids"]) or ref.get(
                        "reason", "제출 참조 없음"
                    )
                    if rows != [f"| 별도 보관 원본 참조 | {ids} |"]:
                        raise ValueError("unverified original evidence reference")
                text = sanitize_output_markdown(source, result)
                return text.encode(), "text/markdown; charset=utf-8", "report.md"
            if fmt is ExportFormat.JSON:
                doc = json.loads(raw_bytes)
                if not isinstance(doc, dict) or doc.get("run_id") != result.run_id:
                    raise ValueError("invalid report identity")
                if doc.get("schema_version") not in {
                    "base-harness-export-1",
                    "base-harness-report-rev-1",
                }:
                    raise ValueError("unsupported report schema")
                if "original_evidence" in doc:
                    ref = doc["original_evidence"]
                    if not isinstance(ref, dict):
                        raise ValueError("invalid original evidence reference")
                    expected = (
                        self._saved_original_reference(result.run_id, doc.get("revision"))
                        if ref.get("ids")
                        else reference_record(result.run_id, [], ref.get("reason"), None)
                    )
                    if ref != expected:
                        raise ValueError("unverified original evidence reference")
                data = (
                    json.dumps(sanitize_output(doc), indent=2, ensure_ascii=False) + "\n"
                ).encode()
                return data, "application/json; charset=utf-8", "report.json"
            if fmt is ExportFormat.EVIDENCE_ZIP:
                data = _public_zip(raw_bytes, result.run_id, self.server.config.max_export_bytes)
                return data, "application/zip", "evidence.zip"
        except (ValueError, TypeError, KeyError, csv.Error, zipfile.BadZipFile) as exc:
            raise _HttpApiError(
                HTTPStatus.INTERNAL_SERVER_ERROR, "invalid_export", "unreadable export"
            ) from exc
        raise _HttpApiError(
            HTTPStatus.BAD_REQUEST, "invalid_export_format", f"invalid format: {fmt!r}"
        )

    def _send_store_busy(self, exc: TrafficStoreBusy) -> None:
        reason = exc.reason
        message = (
            "nonempty rollback journal present; consult the store owner"
            if reason is TrafficReadWait.ROLLBACK_JOURNAL_PRESENT
            else "stable snapshot unavailable; retry after writes settle"
        )
        self._send_json(
            503,
            {
                "error": {
                    "code": "traffic_store_busy",
                    "message": message,
                    "reason": reason.value,
                    "next_action": reason.next_action,
                }
            },
        )

    def _send_engine_error(self, exc: EngineError) -> None:
        msg, low = str(exc), str(exc).lower()
        if "unknown run_id" in low:
            self._send_error_json(HTTPStatus.NOT_FOUND, "run_not_found", msg)
        elif "unknown vulnerability_id" in low:
            self._send_error_json(HTTPStatus.NOT_FOUND, "vulnerability_not_found", msg)
        elif "already exists" in low:
            self._send_error_json(HTTPStatus.CONFLICT, "run_already_exists", msg)
        elif "has not finished" in low:
            self._send_error_json(HTTPStatus.CONFLICT, "run_not_finished", msg)
        elif "has not settled" in low:
            self._send_error_json(HTTPStatus.CONFLICT, "run_not_settled", msg)
        elif "shut down" in low:
            self._send_error_json(HTTPStatus.SERVICE_UNAVAILABLE, "manager_shutdown", msg)
        else:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "engine_error", msg)

    def _send_error_json(
        self, status: int, code: str, message: str, *, headers: Mapping[str, str] | None = None
    ) -> None:
        self._send_json(
            status,
            {"error": {"code": code, "message": sanitize_output_text(message, redact_paths=True)}},
            headers=headers,
        )

    def _send_json(
        self, status: int, payload: Any, *, headers: Mapping[str, str] | None = None
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            return


class LocalRunServer:
    """Bounded local HTTP API & SSE server wrapping an existing `RunManager`.

    Caller retains ownership of `manager` by default (`owns_manager=False`).
    """

    def __init__(
        self,
        manager: RunManager | RunManagerProtocol,
        config: ServerConfig | None = None,
        *,
        exporter: RunExporter | None = None,
        owns_manager: bool | None = None,
        approval_broker: LocalApprovalBroker | None = None,
        providers: Sequence[ProviderChoice] | None = None,
        default_provider_id: str | None = None,
        provider_key_configurer: Callable[[str | None], None] | None = None,
        session_capture_broker: LocalSessionCaptureBroker | None = None,
        session_capture_policy: PolicyConfig | None = None,
    ) -> None:
        if not isinstance(manager, (RunManager, RunManagerProtocol)):
            raise TypeError("manager must satisfy RunManagerProtocol")
        if exporter is not None and not isinstance(exporter, RunExporter):
            raise TypeError("exporter must satisfy RunExporter")
        cfg = config if config is not None else ServerConfig()
        if approval_broker is not None and not _is_loopback_host(cfg.host):
            raise ValueError("local approval broker requires a loopback server")
        if provider_key_configurer is not None and not _is_loopback_host(cfg.host):
            raise ValueError("provider key configuration requires a loopback server")
        if session_capture_broker is not None and (
            not _is_loopback_host(cfg.host)
            or not isinstance(session_capture_policy, PolicyConfig)
        ):
            raise ValueError("session capture requires loopback and an explicit target policy")
        if session_capture_policy is not None and session_capture_broker is None:
            raise ValueError("session capture policy requires a broker")
        if owns_manager is not None:
            if type(owns_manager) is not bool:
                raise ValueError("owns_manager must be a boolean")
            cfg = replace(cfg, owns_manager=owns_manager)
        choices = (
            tuple(providers)
            if providers is not None
            else (ProviderChoice("default", "기본 API", "서버의 기본 모델"),)
        )
        if not choices or any(not isinstance(item, ProviderChoice) for item in choices):
            raise ValueError("providers must contain ProviderChoice entries")
        if len({item.id for item in choices}) != len(choices):
            raise ValueError("provider IDs must be unique")
        if provider_key_configurer is not None and (
            not any(item.id == "openai" for item in choices)
            or not any(item.id != "openai" and item.available for item in choices)
        ):
            raise ValueError("OpenAI key configuration requires an available fallback provider")
        selected = default_provider_id or next(
            (item.id for item in choices if item.available), choices[0].id
        )
        default_choice = next((item for item in choices if item.id == selected), None)
        if default_choice is None or not default_choice.available:
            raise ValueError("default provider must be registered and available")
        self._manager = manager
        self._config = cfg
        self._exporter = exporter
        self._approval_broker = approval_broker
        self._providers = choices
        self._default_provider_id = selected
        self._provider_switching_enabled = providers is not None
        self._provider_key_configurer = provider_key_configurer
        self._session_capture_broker = session_capture_broker
        self._session_capture_policy = session_capture_policy
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._httpd: _BoundedHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._closed = False
        self._manager_shut_down = False

    @property
    def config(self) -> ServerConfig:
        return self._config

    @property
    def host(self) -> str:
        with self._lock:
            return str(self._httpd.server_address[0]) if self._httpd else self._config.host

    @property
    def port(self) -> int:
        with self._lock:
            return int(self._httpd.server_address[1]) if self._httpd else self._config.port

    @property
    def url(self) -> str:
        h = self.host
        return f"http://{f'[{h}]' if ':' in h and not h.startswith('[') else h}:{self.port}"

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._httpd is not None and not self._closed

    def start(self) -> LocalRunServer:
        """Bind socket and start serving HTTP/SSE requests on a daemon thread."""
        with self._lock:
            if self._closed:
                raise ServerError("server has been shut down")
            if self._httpd is not None:
                raise ServerError("server is already running")
            self._stop_event.clear()
            httpd = _BoundedHTTPServer(
                (self._config.host, self._config.port),
                _RunHttpHandler,
                manager=self._manager,
                config=self._config,
                exporter=self._exporter,
                stop_event=self._stop_event,
                approval_broker=self._approval_broker,
                providers=self._providers,
                default_provider_id=self._default_provider_id,
                provider_switching_enabled=self._provider_switching_enabled,
                provider_key_configurer=self._provider_key_configurer,
                session_capture_broker=self._session_capture_broker,
                session_capture_policy=self._session_capture_policy,
            )
            thread = threading.Thread(
                target=httpd.serve_forever,
                kwargs={"poll_interval": 0.05},
                name=f"base-harness-server-{httpd.server_address[1]}",
                daemon=True,
            )
            self._httpd, self._thread = httpd, thread
            thread.start()
        return self

    def close(self, *, shutdown_manager: bool | None = None, wait_s: float = 5.0) -> None:
        """Stop HTTP server, wake active SSE streams, and optionally shut down manager."""
        with self._lock:
            self._closed = True
            self._stop_event.set()
            httpd, thread = self._httpd, self._thread
            self._httpd, self._thread = None, None
            should_shutdown = (
                self._config.owns_manager if shutdown_manager is None else bool(shutdown_manager)
            )
            run_mgr_shutdown = should_shutdown and not self._manager_shut_down
            if run_mgr_shutdown:
                self._manager_shut_down = True
        deadline = time.monotonic() + max(0.0, wait_s)
        if self._approval_broker is not None:
            self._approval_broker.close()
        if self._session_capture_broker is not None:
            self._session_capture_broker.close()
        if httpd is not None:
            try:
                httpd.shutdown()
            finally:
                try:
                    httpd.close_active_connections(max(0.0, deadline - time.monotonic()))
                finally:
                    httpd.server_close()
        if thread is not None and thread.is_alive():
            thread.join(timeout=max(0.0, deadline - time.monotonic()))
        if run_mgr_shutdown:
            self._manager.shutdown(wait=True)

    def shutdown(self, *, wait: bool = True, shutdown_manager: bool | None = None) -> None:
        """Stop server matching `RunManager.shutdown` naming."""
        self.close(shutdown_manager=shutdown_manager, wait_s=5.0 if wait else 0.2)

    def __enter__(self) -> LocalRunServer:
        if not self.is_running:
            self.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()


__all__ = [
    "MASK",
    "LocalRunServer",
    "ProviderChoice",
    "RunManagerProtocol",
    "ServerConfig",
    "ServerError",
]
