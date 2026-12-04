"""Send one fixed PNG with a benign filename probe under an exact POST approval."""

from __future__ import annotations

import re
from secrets import token_hex
from typing import Any
from urllib.parse import urlsplit

import httpx

from base_harness.config import ToolLimits
from base_harness.redaction import is_sensitive_name, mask_url
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec
from base_harness.xss_png_fixture import PNG_1X1_RGBA as _PNG

from ..common.http import ProxySource, _capture
from ..common.request_budget import NetworkRequestBudget
from .admin_stored import _probe_value
from .browser_runtime import _PROBE_ID


_FIELD = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}\Z")


def _multipart_body(
    boundary: str, file_field: str, filename: str, fields: dict[str, str],
) -> bytes:
    chunks: list[bytes] = []
    for name, value in fields.items():
        chunks.append((
            f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"'
            f'\r\n\r\n{value}\r\n'
        ).encode("utf-8"))
    chunks.extend((
        (
            f'--{boundary}\r\nContent-Disposition: form-data; name="{file_field}"; '
            f'filename="{filename}"\r\nContent-Type: image/png\r\n\r\n'
        ).encode("utf-8"),
        _PNG,
        f"\r\n--{boundary}--\r\n".encode("ascii"),
    ))
    return b"".join(chunks)


def xss_send_png_attachment_tool(
    store: TransactionStore, limits: ToolLimits, *, auth_store: AuthContextStore,
    transport: httpx.BaseTransport | None = None, proxy: ProxySource = None,
    network_budget: NetworkRequestBudget | None = None,
) -> ToolSpec:
    """Send a real PNG while keeping file bytes and arbitrary filenames out of model args."""

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        url = args["url"]
        parts = urlsplit(url)
        file_field = args["file_field"]
        probe_id = args["probe_id"]
        fields = args.get("form_fields", {})
        filename = _probe_value(probe_id, "attachment_preview")
        if (
            not context.approval_ref or args["method"] != "POST"
            or parts.scheme != "https" or not parts.hostname
            or parts.username is not None or parts.password is not None
            or parts.query or parts.fragment or not parts.path
            or mask_url(url) != url
            or _FIELD.fullmatch(file_field) is None or is_sensitive_name(file_field)
            or _PROBE_ID.fullmatch(probe_id) is None or filename is None
            or not isinstance(fields, dict) or len(fields) > 6
        ):
            return ToolOutput("Invalid or unapproved PNG probe upload", is_error=True)
        for name, value in fields.items():
            if (
                not isinstance(name, str) or _FIELD.fullmatch(name) is None
                or name == file_field or is_sensitive_name(name)
                or not isinstance(value, str) or not 1 <= len(value) <= 200
                or any(ord(char) < 32 or ord(char) == 127 for char in value)
                or any(char in value for char in '<>"\'\\:/@')
                or probe_id in value
            ):
                return ToolOutput("Unsafe or ambiguous PNG form field", is_error=True)
        boundary = "xss" + token_hex(12)
        body = _multipart_body(boundary, file_field, filename, fields)
        if len(body) > 65_536:
            return ToolOutput("PNG form exceeds the bounded request size", is_error=True)
        return _capture(
            {
                "url": url, "method": "POST",
                "headers": {"Content-Type": f"multipart/form-data; boundary={boundary}"},
                "auth_context_id": args["auth_context_id"],
            },
            body, context, store, limits, transport, proxy, auth_store,
            network_budget,
        )

    return ToolSpec(
        name="xss_send_png_attachment",
        description=(
            "Send one fixed 1×1 PNG with a benign filename execution probe to an "
            "observed HTTPS multipart POST endpoint. Requires an exact one-call approval. "
            "The model supplies only the observed file field and bounded harmless text "
            "fields, never file bytes, a local path, or an arbitrary filename."
        ),
        parameters={
            "type": "object", "properties": {
                "url": {"type": "string", "minLength": 1},
                "method": {"type": "string", "enum": ["POST"]},
                "auth_context_id": {"type": "string", "minLength": 1},
                "probe_id": {"type": "string", "minLength": 8, "maxLength": 80},
                "file_field": {"type": "string", "minLength": 1, "maxLength": 64},
                "form_fields": {
                    "type": "object", "maxProperties": 6,
                    "additionalProperties": {"type": "string", "minLength": 1, "maxLength": 200},
                },
            },
            "required": ["url", "method", "auth_context_id", "probe_id", "file_field"],
            "additionalProperties": False,
        },
        handler=handler, mutating=True, url_params=("url",),
    )
