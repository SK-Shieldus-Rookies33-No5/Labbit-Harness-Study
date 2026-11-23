"""One explicitly approved, exact-URL GET that changes server state.

The ordinary ``http_request`` tool treats GET as read-only. Some applications
write data from a GET query parameter, so those calls need a separate ToolSpec
with ``mutating=True`` to reach the Policy Guard's approval ledger.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from base_harness.types import ToolContext, ToolOutput, ToolSpec

_AUTH_HEADERS = frozenset({"authorization", "cookie", "proxy-authorization", "x-api-key"})


def xss_stored_get_write_tool(
    http_request_spec: ToolSpec, exact_url: str, *, auth_context_id: str = ""
) -> ToolSpec:
    """Wrap the HTTP capture handler for a single approved state-changing GET.

    The URL is frozen in both the advertised schema and the handler. A handler
    check remains necessary because callers can invoke a ToolSpec directly,
    bypassing schema validation in ToolExecutor.
    """
    if (
        not isinstance(http_request_spec, ToolSpec)
        or http_request_spec.name != "http_request"
        or http_request_spec.mutating
        or http_request_spec.url_params != ("url",)
    ):
        raise ValueError("an ordinary http_request ToolSpec is required")
    if not isinstance(exact_url, str):
        raise ValueError("exact_url must be an HTTP URL")
    try:
        parsed = urlsplit(exact_url)
        _ = parsed.port  # Reject malformed ports even though an explicit port is optional.
        valid = (
            parsed.scheme in {"http", "https"}
            and bool(parsed.hostname)
            and parsed.username is None
            and parsed.password is None
            and not parsed.fragment
        )
    except ValueError:
        valid = False
    if not valid:
        raise ValueError("exact_url must be an absolute HTTP URL without credentials or fragment")

    def handler(arguments: dict[str, Any], context: ToolContext) -> str | ToolOutput:
        if (
            not isinstance(arguments, dict)
            or set(arguments) - ({"url", "method", "headers", "auth_context_id"}
                                 if auth_context_id else {"url", "method", "headers"})
            or arguments.get("url") != exact_url
            or arguments.get("method") != "GET"
            or arguments.get("auth_context_id", "") != auth_context_id
        ):
            return ToolOutput(
                "state-changing GET arguments do not match the approved call", is_error=True
            )
        headers = arguments.get("headers", {})
        if not isinstance(headers, dict) or any(
            not isinstance(key, str) or not isinstance(value, str) or key.lower() in _AUTH_HEADERS
            for key, value in headers.items()
        ):
            return ToolOutput("unsupported state-changing GET headers", is_error=True)
        return http_request_spec.handler(arguments, context)

    return ToolSpec(
        name="xss_stored_get_write",
        description=(
            "Send exactly one GET to the fixed URL that changes server state; "
            "requires a matching Policy Guard approval and call budget."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string", "const": exact_url},
                "method": {"type": "string", "const": "GET"},
                **(
                    {"auth_context_id": {"type": "string", "const": auth_context_id}}
                    if auth_context_id else {}
                ),
                "headers": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                },
            },
            "required": ["url", "method", *(["auth_context_id"] if auth_context_id else [])],
            "additionalProperties": False,
        },
        handler=handler,
        mutating=True,
        timeout_s=http_request_spec.timeout_s,
        url_params=("url",),
    )
