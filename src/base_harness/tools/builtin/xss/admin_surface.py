"""Read-only, source-linked inspection of an authenticated admin document."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

from base_harness.config import PolicyConfig
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from .api_spa import _complete_get, _record
from .browser_runtime import (
    REFLECTED_BROWSER_MAX_REQUESTS,
    BrowserObservationRequest,
    BrowserObservationResult,
    BrowserObserver,
    _result_valid,
    playwright_browser_observer,
)
from .document_links import DocumentLink, _safe_document_href
from .http_chain import _origin, _repeat_safe_plain_get


def _source_has_path(source: str, path: str) -> bool:
    """Accept a literal string token, not an arbitrary substring or route guess."""
    return any(quote + path + quote in source for quote in ('"', "'", "`"))


def _safe_page_url(url: object, reference: str, policy: PolicyConfig) -> bool:
    if not isinstance(url, str):
        return False
    try:
        parts = urlsplit(url)
        parsed = _safe_document_href(reference, url)
        return (
            parts.scheme == "https" and not parts.query and not parts.fragment
            and parsed == (url, ())
            and not re.search(r"/(?:login|signin|sign-in)(?:/)?\Z", parts.path, re.I)
            and not parts.path.startswith("/api/")
            and bool(policy.allowed_url_paths)
            and parts.path in policy.allowed_url_paths
            and all(path.startswith("/") and "*" not in path
                    for path in policy.allowed_url_paths)
            and _repeat_safe_plain_get(url, policy.repeat_safe_get_targets)
            and policy.url_scope_error("display_url", url) is None
        )
    except ValueError:
        return False


def _safe_structure(result: BrowserObservationResult, display_url: str) -> dict[str, Any] | None:
    """Project only structure and safe path leads; discard page text and values."""
    if (
        not _result_valid(result, REFLECTED_BROWSER_MAX_REQUESTS)
        or result.reproduced_after_reload is not True
        or result.reveal_button_clicked or result.admin_action
        or len(result.visible_inputs) > 24 or len(result.visible_buttons) > 24
    ):
        return None
    inputs: list[str] = []
    buttons: list[str] = []
    for rows, kinds, allowed in (
        (result.visible_inputs, inputs, {"input", "text", "search", "textarea"}),
        (result.visible_buttons, buttons, {"button", "submit", "reset", "input"}),
    ):
        for row in rows:
            if (
                not isinstance(row, tuple) or len(row) != 3
                or not all(isinstance(item, str) for item in row)
                or re.fullmatch(r"[a-f0-9]{64}", row[0]) is None
                or not 1 <= len(row[1]) <= 24 or len(row[2]) > 80
            ):
                return None
            kinds.append(row[1] if row[1] in allowed else "other")
    links: list[dict[str, Any]] = []
    for item in result.visible_document_links:
        if not isinstance(item, DocumentLink):
            return None
        parsed = _safe_document_href(display_url, item.href)
        if (
            parsed != (item.document_url, item.query_keys)
            or hashlib.sha256(item.href.encode("utf-8")).hexdigest()
            != item.href_sha256
        ):
            return None
        links.append({
            "document_url": item.document_url,
            "query_keys": list(item.query_keys),
            "requires_repeat_safe_approval": True,
        })
    fields = [
        {
            "form_index": field.form_index, "tag": field.tag,
            "kind": (
                field.kind if field.kind in {
                    "text", "search", "email", "number", "tel", "url",
                    "date", "datetime-local", "time", "checkbox", "radio",
                    "file", "textarea", "select", "input",
                } else "other"
            ),
            "id": field.element_id,
            "name": field.name, "visible": field.visible,
        }
        for field in result.visible_form_fields
    ]
    return {
        "inputs": inputs, "buttons": buttons,
        "form_fields": fields, "links": links,
    }


def xss_admin_surface_inspect_tool(
    store: TransactionStore, auth: AuthContextStore,
    observer: BrowserObserver, *, policy: PolicyConfig,
) -> ToolSpec:
    """Observe a source-backed or verified-login landing document as a lead."""

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        display_url = args["display_url"]
        auth_id = args["auth_context_id"]
        source_id = args.get("source_call_id")
        if observer is playwright_browser_observer:
            return ToolOutput("a run-local network-confined observer is required", is_error=True)
        try:
            run_id, origin, _ = auth.xss_cookie_session_scope(auth_id)
            if run_id != store.cookie_run_id(context.run_id) or _origin(display_url) != _origin(origin):
                raise AuthContextError("cookie context outside this run or origin")
            reference = auth.xss_cookie_verification_url(auth_id)
            landing = auth.xss_cookie_landing_url(auth_id)
            if not _safe_page_url(display_url, reference, policy):
                return ToolOutput("exact approved admin document GET is required", is_error=True)
            if source_id is not None:
                if not isinstance(source_id, str):
                    return ToolOutput("invalid public source call ID", is_error=True)
                record = _record(store, context, source_id)
                captured = _complete_get(
                    record, {"text/html", "text/javascript", "application/javascript"}
                ) if record else None
                if (
                    captured is None or _origin(captured[0]) != _origin(display_url)
                    or not _source_has_path(captured[1], urlsplit(display_url).path)
                ):
                    return ToolOutput("exact public source path is required", is_error=True)
                provenance = "public_source"
            elif display_url == landing and landing:
                provenance = "verified_login_navigation"
            else:
                return ToolOutput("verified login navigation or public source is required", is_error=True)
            cookies = auth.xss_browser_cookies(auth_id, display_url)
            if not cookies:
                raise AuthContextError("verified cookie session is empty")
        except (AuthContextError, TypeError, ValueError):
            return ToolOutput(json.dumps({
                "status": "REVIEW", "reason_code": "XSS_ADMIN_AUTH_CONTEXT_UNAVAILABLE",
            }))

        request = BrowserObservationRequest(
            display_url=display_url,
            probe_id="__xss_probe_" + uuid4().hex[:12],
            observed_value="__harness_admin_surface_inspection__",
            policy=policy, timeout_s=min(context.timeout_s, 20),
            max_requests=REFLECTED_BROWSER_MAX_REQUESTS,
            record_blocked_requests=True, inspect_visible_controls=True,
            auth_cookies=cookies,
            exact_display_or_queryless_get=True,
            require_queryless_subrequests=True,
        )
        try:
            # Two isolated observations compare control/link structure; each
            # observation also reloads its own read-only GET once.
            first = observer(request)
            second = observer(request)
        except Exception as exc:
            return ToolOutput(json.dumps({
                "status": "REVIEW", "reason_code": "XSS_ADMIN_SURFACE_INCOMPLETE",
                "exception_type": type(exc).__name__,
            }))
        first_structure = (
            _safe_structure(first, display_url)
            if isinstance(first, BrowserObservationResult) else None
        )
        second_structure = (
            _safe_structure(second, display_url)
            if isinstance(second, BrowserObservationResult) else None
        )
        if first_structure is None or first_structure != second_structure:
            return ToolOutput(json.dumps({
                "status": "REVIEW", "reason_code": "XSS_ADMIN_SURFACE_INCOMPLETE",
                "blocked_requests": (
                    first.blocked_requests
                    if isinstance(first, BrowserObservationResult) else None
                ),
            }))
        try:
            current_run, current_origin, _ = auth.xss_cookie_session_scope(auth_id)
            if current_run != run_id or current_origin != origin:
                raise AuthContextError("cookie session changed during observation")
        except AuthContextError:
            return ToolOutput(json.dumps({
                "status": "REVIEW", "reason_code": "XSS_ADMIN_AUTH_CONTEXT_UNAVAILABLE",
            }))
        return ToolOutput(json.dumps({
            "status": "OBSERVED", "reason_code": "XSS_ADMIN_SURFACE_OBSERVED",
            "surface_call_id": context.call_id,
            "display_url": display_url,
            "source_provenance": provenance,
            "source_call_id": source_id,
            "blocked_requests": 0,
            "requests_seen": first.requests_seen + second.requests_seen,
            **first_structure,
            "next_step": (
                "These are read-only route and form leads. Confirm exact GET scope "
                "and separate POST transport before any stored-XSS write or verdict."
            ),
        }, ensure_ascii=False))

    return ToolSpec(
        name="xss_admin_surface_inspect",
        description=(
            "Passively inspect a verified cookie-authenticated admin document. "
            "The exact HTTPS page must be an operator-listed repeat-safe GET and "
            "either a same-run public HTML/JS literal path or the verified browser "
            "login landing URL. Returns only value-free form structure and safe "
            "visible link path leads. Sends no POST and grants no GET approval."
        ),
        parameters={
            "type": "object",
            "properties": {
                "display_url": {"type": "string", "minLength": 1},
                "auth_context_id": {"type": "string", "minLength": 1},
                "source_call_id": {"type": "string", "minLength": 1},
            },
            "required": ["display_url", "auth_context_id"],
            "additionalProperties": False,
        },
        handler=handler, url_params=("display_url",), timeout_s=60,
    )
