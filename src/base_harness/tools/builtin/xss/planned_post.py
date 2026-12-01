"""Send a planned XSS POST without exposing the captured form body to the model.

The marker request and this probe must belong to the same worker. The caller
supplies only the selected field and probe value; all other form bytes are
copied from the original transaction inside the trusted Tool handler.
"""

from __future__ import annotations

from typing import Any

import httpx

from base_harness.config import ToolLimits
from base_harness.redaction import is_sensitive_name, mask_url
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from ..common.http import ProxySource, _capture
from ..common.request_budget import NetworkRequestBudget
from .probe_plan import (
    _MARKER,
    _MARKER_PREFIX,
    _NAME,
    _POST_BODY_LIMIT,
    _POST_MEDIA_TYPES,
    _replace_body_value,
)

_OMIT_HEADERS = frozenset({
    "host", "content-length", "transfer-encoding", "connection",
    "cookie", "authorization", "proxy-authorization", "accept-encoding",
})
_CSRF_HELPER_HEADERS = frozenset({
    "x-csrf-token", "x-xsrf-token", "x-requested-with",
})


def _source_request(
    store: TransactionStore, arguments: dict[str, Any], context: ToolContext,
    auth_store: AuthContextStore | None,
) -> tuple[dict[str, Any], str] | None:
    source_id = arguments["source_call_id"]
    if source_id == context.call_id or source_id not in context.evidence_ids:
        return None
    record = store.get(context.run_id, source_id)
    if (
        not isinstance(record, dict)
        or record.get("transaction_id") != source_id
        or record.get("run_id") != context.run_id
        or "reference" in record
    ):
        return None
    request = record.get("request")
    response = record.get("response")
    execution = record.get("execution")
    if not all(isinstance(item, dict) for item in (request, response, execution)):
        return None
    body = request.get("body")
    response_body = response.get("body")
    response_headers = response.get("headers")
    response_media = [
        item.get("value", "").split(";", 1)[0].strip().lower()
        for item in response_headers
        if isinstance(item, dict)
        and isinstance(item.get("name"), str)
        and isinstance(item.get("value"), str)
        and item["name"].lower() == "content-type"
    ] if isinstance(response_headers, list) else []
    if (
        request.get("method") != "POST"
        or request.get("url") != arguments["url"]
        or mask_url(arguments["url"]) != arguments["url"]
        or not isinstance(body, dict)
        or body.get("state") != "captured"
        or body.get("truncated") is not False
        or not isinstance(body.get("text"), str)
        or len(body["text"]) > _POST_BODY_LIMIT
        or not isinstance(response_body, dict)
        or response_body.get("state") != "captured"
        or response_body.get("truncated") is not False
        or not isinstance(response_body.get("text"), str)
        or arguments["replacement_marker"] not in response_body["text"]
        or response_media != ["text/html"]
        or type(response.get("status")) is not int
        or not 200 <= response["status"] < 300
        or execution.get("error") is not None
        or execution.get("timeout") is not False
        or execution.get("redirects") != []
    ):
        return None
    auth_id = request.get("auth_context_id")
    if auth_id is not None and (
        not isinstance(auth_id, str) or not auth_id or auth_store is None
    ):
        return None
    headers = request.get("headers")
    if not isinstance(headers, list):
        return None
    replay_headers: dict[str, str] = {}
    seen: set[str] = set()
    media_values: list[str] = []
    for entry in headers:
        if not isinstance(entry, dict):
            return None
        name, value = entry.get("name"), entry.get("value")
        if not isinstance(name, str) or not isinstance(value, str):
            return None
        lowered = name.lower()
        if lowered in seen or "\r" in name + value or "\n" in name + value:
            return None
        seen.add(lowered)
        if lowered == "content-type":
            media_values.append(value.split(";", 1)[0].strip().lower())
        if lowered in _OMIT_HEADERS:
            if lowered in {"cookie", "authorization", "proxy-authorization"} and not auth_id:
                return None
            continue
        if is_sensitive_name(name):
            if not auth_id and lowered not in _CSRF_HELPER_HEADERS:
                return None
            if auth_id:
                # The registered authentication context will inject it.
                continue
        replay_headers[name] = value
    if media_values != [_POST_MEDIA_TYPES[arguments["input_location"]]]:
        return None
    send_args: dict[str, Any] = {
        "url": arguments["url"], "method": "POST", "headers": replay_headers,
    }
    if auth_id:
        send_args["auth_context_id"] = auth_id
    return send_args, body["text"]


def xss_send_planned_post_tool(
    store: TransactionStore,
    limits: ToolLimits,
    *,
    auth_store: AuthContextStore | None = None,
    transport: httpx.BaseTransport | None = None,
    proxy: ProxySource = None,
    network_budget: NetworkRequestBudget | None = None,
) -> ToolSpec:
    """Materialize one approved probe POST from a same-worker marker transaction."""

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        if not context.approval_ref:
            return ToolOutput("Individual POST request approval is required", is_error=True)
        if (
            arguments["method"] != "POST"
            or arguments["input_location"] not in _POST_MEDIA_TYPES
            or not _MARKER.fullmatch(arguments["replacement_marker"])
            or not _MARKER_PREFIX.fullmatch(arguments["marker_prefix"])
            or not _NAME.fullmatch(arguments["parameter"])
            or is_sensitive_name(arguments["parameter"])
            or not _MARKER.fullmatch(arguments["probe_id"])
            or arguments["probe_id"] not in arguments["value"]
            or arguments["replacement_marker"] in arguments["value"]
            or len(arguments["value"]) > 4096
        ):
            return ToolOutput("Invalid planned POST probe fields", is_error=True)
        source = _source_request(store, arguments, context, auth_store)
        if source is None:
            return ToolOutput("No eligible same-worker marker POST source", is_error=True)
        send_args, original_body = source
        probe_body = _replace_body_value(
            original_body,
            arguments["input_location"],
            arguments["parameter"],
            arguments["replacement_marker"],
            arguments["value"],
            marker_prefix=arguments["marker_prefix"],
        )
        if probe_body is None or probe_body == original_body:
            return ToolOutput("Marker POST body does not have one replaceable field", is_error=True)
        # Only the trusted handler sees the original body, including auxiliary
        # CSRF fields. Tool-call events and approval prompts contain metadata.
        return _capture(
            send_args, probe_body, context, store, limits, transport, proxy,
            auth_store, network_budget,
        )

    return ToolSpec(
        name="xss_send_planned_post",
        description=(
            "Send one separately approved reflected-XSS POST probe from a same-worker "
            "marker transaction. Give the exact POST URL and the compact fields returned "
            "by xss_probe_plan; the original body and CSRF helpers remain private. "
            "Run xss_browser_probe_post for baseline and probe, then xss_verify_reflected."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string", "minLength": 1},
                "method": {"type": "string", "const": "POST"},
                "source_call_id": {"type": "string", "minLength": 1},
                "input_location": {"type": "string", "enum": ["form_body", "json_body"]},
                "parameter": {"type": "string", "minLength": 1},
                "replacement_marker": {"type": "string", "minLength": 8, "maxLength": 80},
                "marker_prefix": {"type": "string", "maxLength": 32},
                "probe_id": {"type": "string", "minLength": 8, "maxLength": 80},
                "value": {"type": "string", "minLength": 1, "maxLength": 4096},
            },
            "required": [
                "url", "method", "source_call_id", "input_location", "parameter",
                "replacement_marker", "marker_prefix", "probe_id", "value",
            ],
            "additionalProperties": False,
        },
        handler=handler,
        mutating=True,
        url_params=("url",),
    )
