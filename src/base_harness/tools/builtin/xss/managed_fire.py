"""Manage XSS fire probes and bind them to captured same-worker requests.

These tools never send target traffic. A callback is a self-reported observation,
not a deterministic XSS verifier result or permission to use captured sessions.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
from collections.abc import Iterator
from typing import Any
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from base_harness.tools.transactions import Record, TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec
from base_harness.xss_workflow import XssFireError, XssFireStoreProtocol, probe_script_url

from .surface_map import _id, xss_surface_map_tool

_PROBE_ID = re.compile(r"__xss_fire_[0-9a-f]{32}\Z")
_CANDIDATE_ID = re.compile(r"input_[0-9a-f]{16}\Z")
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_LOCATIONS = frozenset({"query", "form_body", "json_body"})


def _root_run_id(store: TransactionStore, worker_run_id: str) -> str:
    binding = store.get_worker_binding(worker_run_id)
    return binding[0] if binding is not None else worker_run_id


def _error(code: str, detail: str) -> ToolOutput:
    return ToolOutput(
        json.dumps({"reason_code": code, "detail": detail}, ensure_ascii=False),
        is_error=True,
    )


def _safe_endpoint(raw_url: str) -> str | None:
    try:
        parts = urlsplit(raw_url)
        if (
            parts.scheme not in {"http", "https"}
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or parts.port == 0
        ):
            return None
        return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    except (TypeError, ValueError):
        return None


def _safe_origin(raw_url: str) -> str | None:
    endpoint = _safe_endpoint(raw_url)
    if endpoint is None:
        return None
    parts = urlsplit(endpoint)
    return f"{parts.scheme}://{parts.netloc}"


def _content_type(record: Record) -> str:
    for header in (record.get("request") or {}).get("headers") or []:
        if isinstance(header, dict) and str(header.get("name", "")).lower() == "content-type":
            value = header.get("value")
            if isinstance(value, str):
                return value.split(";", 1)[0].strip().lower()
    return ""


def _json_strings(value: Any, prefix: str = "", depth: int = 0) -> Iterator[tuple[str, str]]:
    if depth > 12:
        return
    if isinstance(value, str):
        yield prefix, value
    elif isinstance(value, dict):
        for key, child in value.items():
            if isinstance(key, str):
                yield from _json_strings(child, f"{prefix}.{key}" if prefix else key, depth + 1)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _json_strings(child, f"{prefix}[{index}]", depth + 1)


def _captured_input(
    record: Record, probe_id: str, location: str, parameter: str, expected_payload: str
) -> tuple[str, dict[str, Any]] | None:
    request = record.get("request") or {}
    raw_url = request.get("url")
    if not isinstance(raw_url, str):
        return None
    try:
        parts = urlsplit(raw_url)
        if parts.fragment or probe_id in (parts.path or ""):
            return None
        query = parse_qsl(parts.query, keep_blank_values=True, max_num_fields=80)
    except ValueError:
        return None
    values: list[tuple[str, str, str]] = [("query", key, value) for key, value in query]
    body = request.get("body") or {}
    content_type = _content_type(record)
    body_fields: list[str] = []
    body_text = body.get("text", "")
    if body.get("state") not in {None, "not_applicable", "captured"}:
        return None
    if body.get("state") == "captured" and (
        body.get("truncated") is not False or not isinstance(body_text, str)
    ):
        return None
    if body.get("state") is None and request.get("method") not in {"GET", "HEAD", "OPTIONS"}:
        return None
    if body.get("state") == "not_applicable" and body_text:
        return None
    if body.get("state") == "captured" and body_text:
        if location in {"form_body", "json_body"} and content_type not in {
            "application/x-www-form-urlencoded",
            "application/json",
        }:
            return None
        if content_type == "application/x-www-form-urlencoded":
            try:
                pairs = parse_qsl(body_text, keep_blank_values=True, max_num_fields=80)
            except ValueError:
                return None
            body_fields = [name for name, _ in pairs]
            values.extend(("form_body", name, value) for name, value in pairs)
        elif content_type == "application/json":
            try:
                document = json.loads(body_text)
            except (ValueError, RecursionError):
                return None
            if not isinstance(document, dict):
                return None
            body_fields = [name for name in document if isinstance(name, str)]
            values.extend(("json_body", name, value) for name, value in _json_strings(document))
        elif probe_id in body_text:
            # An unparsed second occurrence would make parameter attribution ambiguous.
            return None
    matches = [(kind, name, value) for kind, name, value in values if probe_id in value]
    if len(matches) != 1 or matches[0][:2] != (location, parameter):
        return None
    selected_value = matches[0][2]
    method = request.get("method", "")
    endpoint = _safe_endpoint(raw_url)
    if not isinstance(method, str) or endpoint is None:
        return None
    preview_value = (
        selected_value
        if selected_value == expected_payload and len(selected_value) <= 1024
        else f"[managed probe {probe_id}]"
    )
    snapshot = {
        "content_type": content_type,
        "query_keys": list(dict.fromkeys(key for key, _ in query))[:80],
        "body_field_names": list(dict.fromkeys(body_fields))[:80],
        "parameter_value_sha256": hashlib.sha256(selected_value.encode("utf-8")).hexdigest(),
        "request_preview": (
            f"{method.upper()} {urlsplit(endpoint).path} | "
            f"{location}.{parameter}={preview_value}; "
            "other values redacted"
        ),
    }
    status = (record.get("response") or {}).get("status")
    if type(status) is int and 100 <= status <= 599:
        snapshot["response_status"] = status
    return selected_value, snapshot


def xss_managed_fire_tools(
    transactions: TransactionStore,
    fire_store: XssFireStoreProtocol | None,
    *,
    public_base_url: str | None = None,
) -> tuple[ToolSpec, ToolSpec, ToolSpec]:
    """Build local-only probe management tools; collection is a separate service."""

    surface_map = xss_surface_map_tool(transactions)

    def issue(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        if fire_store is None or not public_base_url:
            return _error("XSS_FIRE_NOT_CONFIGURED", "XSS fire collector is not configured")
        source_ids = arguments.get("response_call_ids")
        candidate_id = arguments.get("candidate_id")
        template_id = arguments.get("template_id", "script_src_v1")
        ttl_seconds = arguments.get("ttl_seconds", 2592000)
        if (
            not isinstance(source_ids, list)
            or not 1 <= len(source_ids) <= 10
            or any(
                not isinstance(item, str) or item not in context.evidence_ids for item in source_ids
            )
            or len(source_ids) != len(set(source_ids))
            or not isinstance(candidate_id, str)
            or _CANDIDATE_ID.fullmatch(candidate_id) is None
            or template_id != "script_src_v1"
            or type(ttl_seconds) is not int
            or not 300 <= ttl_seconds <= 2592000
        ):
            return _error("XSS_FIRE_INVALID_INPUT", "Invalid same-worker candidate or TTL")
        mapping = surface_map.handler({"response_call_ids": source_ids, "limit": 50}, context)
        if mapping.is_error:
            return _error("XSS_FIRE_SOURCE_UNAVAILABLE", "Same-worker input evidence unavailable")
        try:
            candidates = json.loads(mapping.content)["candidates"]
        except (TypeError, ValueError, KeyError):
            return _error("XSS_FIRE_SOURCE_UNAVAILABLE", "Input map could not be read")
        candidate = next(
            (item for item in candidates if item.get("candidate_id") == candidate_id), None
        )
        if candidate is None:
            return _error(
                "XSS_FIRE_CANDIDATE_UNOBSERVED", "Candidate is not in the same-worker input map"
            )
        try:
            # Reject a bad public URL before creating a durable orphan probe.
            probe_script_url("__xss_fire_" + "0" * 32, public_base_url)
            probe = fire_store.issue_probe(
                run_id=_root_run_id(transactions, context.run_id),
                worker_run_id=context.run_id,
                candidate_id=candidate_id,
                template_id=template_id,
                ttl_seconds=ttl_seconds,
            )
            script_url = probe_script_url(probe["probe_id"], public_base_url)
        except (XssFireError, ValueError, KeyError) as exc:
            return _error("XSS_FIRE_ISSUE_FAILED", str(exc))
        return ToolOutput(
            json.dumps(
                {
                    "probe_id": probe["probe_id"],
                    "script_url": script_url,
                    "payload": f'<script src="{html.escape(script_url, quote=True)}"></script>',
                    "candidate_id": candidate_id,
                    "template_id": template_id,
                    "input": {
                        key: candidate[key] for key in ("method", "url", "location", "parameter")
                    },
                    "issued_at": probe.get("issued_at"),
                    "expires_at": probe.get("expires_at"),
                    "delivery_state": "issued",
                    "interpretation": (
                        "Probe issuance sends no target request and proves no XSS execution."
                    ),
                },
                ensure_ascii=False,
            )
        )

    def bind(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        if fire_store is None:
            return _error("XSS_FIRE_NOT_CONFIGURED", "XSS fire collector is not configured")
        probe_id = arguments.get("probe_id")
        call_id = arguments.get("request_call_id")
        location = arguments.get("location")
        parameter = arguments.get("parameter")
        if (
            not isinstance(probe_id, str)
            or _PROBE_ID.fullmatch(probe_id) is None
            or not isinstance(call_id, str)
            or location not in _LOCATIONS
            or not isinstance(parameter, str)
            or not parameter
        ):
            return _error(
                "XSS_FIRE_INVALID_INPUT", "Invalid probe or same-worker request reference"
            )
        probe = fire_store.get_probe(probe_id)
        if (
            probe is None
            or probe.get("worker_run_id") != context.run_id
            or probe.get("run_id") != _root_run_id(transactions, context.run_id)
        ):
            return _error("XSS_FIRE_PROBE_UNAVAILABLE", "Probe does not belong to this worker")
        record = transactions.get(context.run_id, call_id)
        if record is None or record.get("transaction_id") != call_id:
            return _error(
                "XSS_FIRE_REQUEST_UNAVAILABLE", "Captured same-worker request unavailable"
            )
        request = record.get("request") or {}
        execution = record.get("execution") or {}
        response = record.get("response") or {}
        method = request.get("method")
        raw_url = request.get("url")
        endpoint = _safe_endpoint(raw_url) if isinstance(raw_url, str) else None
        status = response.get("status")
        attested_dispatch = execution.get("upstream_dispatched") is True
        successful_response = (
            type(status) is int
            and 100 <= status <= 599
            and execution.get("error") is None
            and execution.get("timeout") is False
        )
        delivery_state = "sent" if successful_response else "delivery_unknown"
        if (
            not isinstance(method, str)
            or method != method.upper()
            or endpoint is None
            or (not successful_response and not attested_dispatch)
            or (call_id not in context.evidence_ids and not attested_dispatch)
            or _id("input", method, endpoint, location, parameter) != probe.get("candidate_id")
        ):
            return _error(
                "XSS_FIRE_REQUEST_MISMATCH", "Request does not match the issued input candidate"
            )
        if not public_base_url:
            return _error("XSS_FIRE_NOT_CONFIGURED", "XSS fire collector is not configured")
        try:
            script_url = probe_script_url(probe_id, public_base_url)
        except (XssFireError, ValueError) as exc:
            return _error("XSS_FIRE_NOT_CONFIGURED", str(exc))
        expected_payload = f'<script src="{html.escape(script_url, quote=True)}"></script>'
        captured = _captured_input(record, probe_id, location, parameter, expected_payload)
        if captured is None:
            return _error(
                "XSS_FIRE_PAYLOAD_UNOBSERVED",
                "Unique probe is not in exactly one selected input field",
            )
        _, snapshot = captured
        request_hash = execution.get("prepared_request_sha256")
        if not isinstance(request_hash, str) or _HASH.fullmatch(request_hash) is None:
            request_hash = None
        try:
            bound = fire_store.bind_request(
                probe_id,
                request_call_id=call_id,
                method=method,
                url=endpoint,
                location=location,
                parameter=parameter,
                request_sha256=request_hash,
                delivery_state=delivery_state,
                request_snapshot=snapshot,
            )
        except (XssFireError, ValueError) as exc:
            return _error("XSS_FIRE_BIND_FAILED", str(exc))
        return ToolOutput(
            json.dumps(
                {
                    "probe_id": probe_id,
                    "candidate_id": probe["candidate_id"],
                    "request_call_id": call_id,
                    "method": method,
                    "endpoint": endpoint,
                    "location": location,
                    "parameter": parameter,
                    "response_status": status if type(status) is int else None,
                    "delivery_state": (bound.get("source") or {}).get(
                        "delivery_state", delivery_state
                    ),
                    "interpretation": (
                        "Request delivery is recorded; XSS execution needs a fire or browser proof."
                    ),
                },
                ensure_ascii=False,
            )
        )

    def poll(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        if fire_store is None:
            return _error("XSS_FIRE_NOT_CONFIGURED", "XSS fire collector is not configured")
        probe_id = arguments.get("probe_id")
        limit = arguments.get("limit", 20)
        if (
            not isinstance(probe_id, str)
            or _PROBE_ID.fullmatch(probe_id) is None
            or type(limit) is not int
            or not 1 <= limit <= 50
        ):
            return _error("XSS_FIRE_INVALID_INPUT", "Invalid probe or fire limit")
        probe = fire_store.get_probe(probe_id)
        root_run_id = _root_run_id(transactions, context.run_id)
        if probe is None or probe.get("run_id") != root_run_id:
            return _error("XSS_FIRE_PROBE_UNAVAILABLE", "Probe is not in this scan run")
        fires = fire_store.list_fires(run_id=root_run_id, probe_id=probe_id, limit=limit)
        summaries = []
        for fire in fires:
            page_uri = fire.get("page_uri")
            artifacts = fire.get("artifacts")
            summaries.append(
                {
                    "fire_id": fire.get("fire_id"),
                    "received_at": fire.get("received_at"),
                    "execution_url": _safe_endpoint(page_uri)
                    if isinstance(page_uri, str)
                    else None,
                    "origin": _safe_origin(fire.get("origin", "")),
                    "in_iframe": fire.get("in_iframe"),
                    "source_kind": fire.get("source_kind"),
                    "artifact_status": {
                        kind: value.get("status")
                        for kind, value in artifacts.items()
                        if kind in {"dom", "cookies", "screenshot"}
                        and isinstance(value, dict)
                        and value.get("status") in {"missing", "complete", "partial", "failed"}
                    }
                    if isinstance(artifacts, dict)
                    else {},
                }
            )
        return ToolOutput(
            json.dumps(
                {
                    "probe_id": probe_id,
                    "candidate_id": probe.get("candidate_id"),
                    "status": probe.get("status"),
                    "fire_count": probe.get("fire_count", len(fires)),
                    "fires": summaries,
                    "interpretation": (
                        "Callbacks are self-reported evidence, not an automatic PASS/FAIL verdict."
                    ),
                },
                ensure_ascii=False,
            )
        )

    return (
        ToolSpec(
            name="xss_fire_issue",
            description=(
                "Issue a durable managed XSS fire probe for a same-worker observed input. "
                "Returns its script URL and payload; sends no target request and grants no "
                "HTTP approval."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "candidate_id": {"type": "string", "pattern": r"^input_[0-9a-f]{16}$"},
                    "response_call_ids": {
                        "type": "array",
                        "items": {"type": "string", "minLength": 1},
                        "minItems": 1,
                        "maxItems": 10,
                        "uniqueItems": True,
                    },
                    "template_id": {"enum": ["script_src_v1"]},
                    "ttl_seconds": {"type": "integer", "minimum": 300, "maximum": 2592000},
                },
                "required": ["candidate_id", "response_call_ids"],
                "additionalProperties": False,
            },
            handler=issue,
        ),
        ToolSpec(
            name="xss_fire_bind",
            description=(
                "Bind an issued probe to a captured same-worker HTTP request only when its "
                "selected input field contains the unique probe ID. Stores a redacted "
                "request summary."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "probe_id": {"type": "string", "pattern": r"^__xss_fire_[0-9a-f]{32}$"},
                    "request_call_id": {"type": "string", "minLength": 1},
                    "location": {"enum": sorted(_LOCATIONS)},
                    "parameter": {"type": "string", "minLength": 1, "maxLength": 80},
                },
                "required": ["probe_id", "request_call_id", "location", "parameter"],
                "additionalProperties": False,
            },
            handler=bind,
        ),
        ToolSpec(
            name="xss_fire_poll",
            description=(
                "Read bounded metadata for fires of a probe in this scan run. "
                "Never returns captured cookies, DOM or screenshots to the worker."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "probe_id": {"type": "string", "pattern": r"^__xss_fire_[0-9a-f]{32}$"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 50},
                },
                "required": ["probe_id"],
                "additionalProperties": False,
            },
            handler=poll,
        ),
    )
