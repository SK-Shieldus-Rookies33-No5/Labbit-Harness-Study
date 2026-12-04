"""Passive, exact-GET inspection of a non-hash administrator login page."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

from base_harness.config import PolicyConfig
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from .api_spa import _complete_get, _record
from .browser_runtime import (
    REFLECTED_BROWSER_MAX_REQUESTS,
    BrowserObservationRequest,
    BrowserObservationResult,
    BrowserObserver,
    LoginFormSnapshot,
    _result_valid,
    playwright_browser_observer,
)
from .http_chain import _origin, _repeat_safe_plain_get

_SELECTOR = re.compile(
    r'(?:input|button)(?:\[(?:id|name)="[A-Za-z_][A-Za-z0-9_-]{0,63}"\]'
    r'|\[type="(?:text|email|password|submit)"\]|:not\(\[type\]\))\Z'
)


def _safe_form(form: LoginFormSnapshot, page_url: str) -> bool:
    selectors = (form.user_selector, form.password_selector, form.submit_selector)
    if (
        any(_SELECTOR.fullmatch(selector) is None for selector in selectors)
        or len(set(selectors)) != 3
        or not form.user_selector.startswith("input")
        or not form.password_selector.startswith("input")
        or not form.submit_selector.startswith(("button", "input"))
    ):
        return False
    if not form.post_url:
        return True
    try:
        parts = urlsplit(form.post_url)
        return (
            parts.scheme == "https" and _origin(form.post_url) == _origin(page_url)
            and parts.username is None and parts.password is None
            and parts.path.startswith("/") and not parts.query and not parts.fragment
            and form.post_url == f"{parts.scheme}://{parts.netloc}{parts.path}"
        )
    except ValueError:
        return False


def xss_admin_page_inspect_tool(
    store: TransactionStore, observer: BrowserObserver, *, policy: PolicyConfig,
) -> ToolSpec:
    """Return observed login selectors and only an explicit same-origin form POST lead."""

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        page_url = args["page_url"]
        source = _record(store, context, args["source_call_id"])
        captured = _complete_get(source, {"text/html"}) if source else None
        try:
            parts = urlsplit(page_url)
            exact_page = (
                parts.scheme == "https" and bool(parts.hostname)
                and not parts.query and not parts.fragment
                and parts.username is None and parts.password is None
                and page_url == f"{parts.scheme}://{parts.netloc}{parts.path}"
            )
        except ValueError:
            exact_page = False
        if (
            observer is playwright_browser_observer or captured is None
            or captured[0] != page_url or not exact_page
            or not _repeat_safe_plain_get(page_url, policy.repeat_safe_get_targets)
            or policy.url_scope_error("page_url", page_url) is not None
        ):
            return ToolOutput("exact approved HTML GET source is required", is_error=True)
        try:
            result = observer(BrowserObservationRequest(
                display_url=page_url,
                probe_id="__xss_probe_" + uuid4().hex[:12],
                observed_value="__harness_login_form_inspection__",
                policy=policy, timeout_s=min(context.timeout_s, 20),
                max_requests=REFLECTED_BROWSER_MAX_REQUESTS,
                record_blocked_requests=True,
                exact_display_or_queryless_get=True,
                require_queryless_subrequests=True,
                inspect_visible_controls=True, inspect_login_form=True,
            ))
        except Exception as exc:
            return ToolOutput(json.dumps({
                "status": "REVIEW", "reason_code": "XSS_ADMIN_PAGE_INSPECTION_INCOMPLETE",
                "exception_type": type(exc).__name__,
            }))
        if not isinstance(result, BrowserObservationResult) or not _result_valid(
            result, REFLECTED_BROWSER_MAX_REQUESTS,
        ):
            return ToolOutput(json.dumps({
                "status": "REVIEW", "reason_code": "XSS_ADMIN_PAGE_INSPECTION_INCOMPLETE",
                "blocked_requests": (
                    result.blocked_requests
                    if isinstance(result, BrowserObservationResult) else None
                ),
                "blocked_request_paths": (
                    result.blocked_request_paths
                    if isinstance(result, BrowserObservationResult) else ()
                ),
                "blocked_origins": (
                    result.blocked_other_origins
                    if isinstance(result, BrowserObservationResult) else ()
                ),
            }))
        form = result.visible_login_form
        if (
            not isinstance(form, LoginFormSnapshot)
            or result.login_form_stable_after_reload is not True
            or not _safe_form(form, page_url)
        ):
            return ToolOutput(json.dumps({
                "status": "REVIEW", "reason_code": "XSS_ADMIN_LOGIN_FORM_UNOBSERVED",
                "page_url": page_url, "source_call_id": args["source_call_id"],
            }))
        return ToolOutput(json.dumps({
            "status": "OBSERVED" if form.post_url else "REVIEW",
            "reason_code": (
                "XSS_ADMIN_LOGIN_FORM_OBSERVED" if form.post_url
                else "XSS_ADMIN_LOGIN_TRANSPORT_UNOBSERVED"
            ),
            "page_url": page_url, "source_call_id": args["source_call_id"],
            "user_selector": form.user_selector,
            "password_selector": form.password_selector,
            "submit_selector": form.submit_selector,
            "selector_leads": [
                {"purpose": "user", "css": form.user_selector},
                {"purpose": "password", "css": form.password_selector},
                {"purpose": "submit", "css": form.submit_selector},
            ],
            "post_url": form.post_url or None,
            "requires_exact_post_approval": True,
            "login_not_attempted": True,
        }))

    return ToolSpec(
        name="xss_admin_page_inspect",
        description=(
            "Passively render an exact approved HTTPS administrator HTML GET. "
            "Return one stable visible login form's value-free selector_leads and explicit POST "
            "action when present. Never reads input values, submits, authenticates, "
            "or approves the POST. JavaScript-only transport remains REVIEW."
        ),
        parameters={
            "type": "object",
            "properties": {
                "source_call_id": {"type": "string", "minLength": 1},
                "page_url": {"type": "string", "minLength": 1},
            },
            "required": ["source_call_id", "page_url"],
            "additionalProperties": False,
        },
        handler=handler, url_params=("page_url",), timeout_s=30,
    )
