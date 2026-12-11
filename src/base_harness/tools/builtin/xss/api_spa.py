"""Bounded, black-box proof of a JSON GET input rendered by a SPA interaction.

The model selects references and indices from an earlier passive browser snapshot.
Only the program creates the probe, fills a visible text control, clicks one
observed button, and links naturally received API GETs to the HTTP records.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qsl, urlsplit, urlunsplit
from uuid import uuid4

from base_harness.auth_contract import canonical_http_origin
from base_harness.config import PolicyConfig
from base_harness.redaction import is_sensitive_name, mask_text, mask_url, sanitize_output_text
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.transactions import REFERENCE_KEY, Record, TransactionStore
from base_harness.types import EvidenceRef, Finding, ToolContext, ToolOutput, ToolSpec, Verdict

from .browser_runtime import (
    BROWSER_BLOCK_REASONS,
    BROWSER_BLOCKED_RESOURCE_TYPES,
    BROWSER_SCOPE_BLOCK_REASONS,
    REFLECTED_BROWSER_MAX_REQUESTS,
    BrowserObservationRequest,
    BrowserObservationResult,
    BrowserObserver,
    LoginFormSnapshot,
    XssSpaAuthRequired,
    _result_valid,
    _safe_visible_hash_link,
    playwright_browser_observer,
)
from .document_links import (
    DocumentLink,
    InputLinkChange,
    _safe_document_href,
    correlate_input_link_changes,
)
from .http_chain import _origin, _repeat_safe_plain_get, _sent_at
from .js_discovery import _spa_navigation_paths_for_source
from .probe_plan import _replace_marker, _target
from .verdict import XssObservationStore, bind_xss_scan_finding

_MARKER = re.compile(r"[A-Za-z0-9_-]{8,80}\Z")
_PARAMETER = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}\Z")
_PROBE_ID = re.compile(r"__xss_probe_[a-f0-9]{12}\Z")
_DIGEST = re.compile(r"[a-f0-9]{64}\Z")
_LINK_MARKER = re.compile(r"XSSLINK_[a-f0-9]{12}\Z")
_LOGIN_FORM_SELECTOR = re.compile(
    r'(?:input|button)(?:\[(?:id|name)="[A-Za-z_][A-Za-z0-9_-]{0,63}"\]'
    r'|\[type="(?:text|email|password|submit)"\]|:not\(\[type\]\))\Z'
)


def _safe_revealed_login_form(form: LoginFormSnapshot, display_url: str) -> bool:
    selectors = (form.user_selector, form.password_selector, form.submit_selector)
    if (
        any(_LOGIN_FORM_SELECTOR.fullmatch(value) is None for value in selectors)
        or any(mask_text(value) != value for value in selectors)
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
            parts.scheme == "https" and _origin(form.post_url) == _origin(display_url)
            and parts.username is None and parts.password is None
            and parts.path.startswith("/") and not parts.query and not parts.fragment
            and form.post_url == f"{parts.scheme}://{parts.netloc}{parts.path}"
            and mask_url(form.post_url) == form.post_url
        )
    except ValueError:
        return False


def _valid_document_input_change(
    display_url: str,
    change: object,
    inputs: tuple[tuple[str, str, str], ...],
    links: tuple[DocumentLink, ...],
) -> bool:
    """Reconstruct the one-link mutation from private hrefs before projecting it."""
    if (
        not isinstance(change, InputLinkChange)
        or type(change.input_index) is not int
        or not 0 <= change.input_index < len(inputs)
        or inputs[change.input_index][0] != change.input_signature
        or type(change.anchor_index) is not int
        or not isinstance(change.document_url, str)
        or not isinstance(change.query_keys, tuple)
        or not isinstance(change.before_href, str)
        or not isinstance(change.after_href, str)
        or not isinstance(change.before_href_sha256, str)
        or not isinstance(change.after_href_sha256, str)
        or not isinstance(change.changed_query_key, str)
    ):
        return False
    old = next((link for link in links if link.anchor_index == change.anchor_index), None)
    if (
        old is None or old.href != change.before_href
        or old.href_sha256 != change.before_href_sha256
        or _safe_document_href(display_url, change.after_href)
        != (change.document_url, change.query_keys)
        or hashlib.sha256(change.after_href.encode("utf-8")).hexdigest()
        != change.after_href_sha256
    ):
        return False
    try:
        marker = dict(parse_qsl(
            urlsplit(change.after_href).query,
            keep_blank_values=True, strict_parsing=True,
        )).get(change.changed_query_key)
    except ValueError:
        return False
    if not isinstance(marker, str) or _LINK_MARKER.fullmatch(marker) is None:
        return False
    changed = DocumentLink(
        anchor_index=old.anchor_index,
        document_url=change.document_url,
        query_keys=change.query_keys,
        href_sha256=change.after_href_sha256,
        href=change.after_href,
    )
    after = tuple(changed if link.anchor_index == old.anchor_index else link for link in links)
    reconstructed = correlate_input_link_changes(
        links, after,
        input_index=change.input_index, input_signature=change.input_signature,
        marker=marker, network_requests_during_change=0,
        display_url_unchanged=True,
    )
    return (
        len(reconstructed) == 1
        and reconstructed[0].public() == change.public()
        and reconstructed[0].before_href == change.before_href
        and reconstructed[0].after_href == change.after_href
    )


def _record(store: TransactionStore, context: ToolContext, call_id: str) -> Record | None:
    if call_id not in context.evidence_ids:
        return None
    record = store.get(context.run_id, call_id)
    if (
        record is None or record.get("run_id") != context.run_id
        or record.get("transaction_id") != call_id or REFERENCE_KEY in record
    ):
        return None
    return record


def _complete_get(record: Record, media: set[str]) -> tuple[str, str] | None:
    request = record.get("request") or {}
    response = record.get("response") or {}
    body = response.get("body") or {}
    execution = record.get("execution") or {}
    headers = response.get("headers") or []
    types = [
        header.get("value", "").split(";", 1)[0].strip().lower()
        for header in headers
        if isinstance(header, dict) and str(header.get("name", "")).lower() == "content-type"
    ]
    url = request.get("url")
    text = body.get("text")
    if (
        request.get("method") != "GET" or request.get("auth_context_id")
        or not isinstance(url, str) or mask_url(url) != url
        or type(response.get("status")) is not int
        or not 200 <= response["status"] < 300
        or len(types) != 1 or types[0] not in media
        or body.get("state") != "captured" or body.get("truncated") is not False
        or not isinstance(text, str) or len(text) > 1_000_000
        or execution.get("error", True) is not None
        or execution.get("timeout") is not False
        or execution.get("redirects") != []
    ):
        return None
    return url, text


def _query_fields(url: str) -> dict[str, str] | None:
    parts = urlsplit(url)
    if (
        not parts.query or parts.fragment or len(parts.query) > 512
        or ";" in parts.query or re.search(r"%(?![a-fA-F0-9]{2})", parts.query)
    ):
        return None
    raw = parts.query.split("&")
    if any(_PARAMETER.fullmatch(item.partition("=")[0]) is None for item in raw):
        return None
    try:
        pairs = parse_qsl(parts.query, keep_blank_values=True, strict_parsing=True)
    except ValueError:
        return None
    fields = dict(pairs)
    return fields if len(fields) == len(pairs) and not any(
        is_sensitive_name(key) for key in fields
    ) else None


def _probe_value(probe_id: str) -> str:
    return (
        '<img src="data:," '
        f'onerror="window.{probe_id}=1">'
    )


def _json_contains_string(body: str, value: str) -> bool:
    """Require the exact input value in a bounded captured JSON value tree."""
    try:
        document = json.loads(body)
    except ValueError:
        return False
    pending: list[tuple[Any, int]] = [(document, 0)]
    visited = 0
    while pending:
        item, depth = pending.pop()
        visited += 1
        if visited > 4096 or depth > 8:
            return False
        if isinstance(item, str) and item == value:
            return True
        if isinstance(item, dict):
            pending.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            pending.extend((child, depth + 1) for child in item)
    return False


# Reported when the expected API GET was aborted. The scope reason is used only
# when a scope gate refused that exact fetch/xhr GET; a GET that scope approved
# but whose own fetch then redirected, failed or hit a request limit gets the
# second reason, so the explanation matches the recorded reason codes. A code
# outside BROWSER_BLOCK_REASONS (folded to `unrecognized`) supports neither
# claim and gets the third reason.
API_SCOPE_BLOCK_REASON = "브라우저 범위 정책이 검증 대상 API GET을 차단함"
API_NON_SCOPE_BLOCK_REASON = (
    "검증 대상 API GET이 범위 정책이 아닌 사유(요청 한도·리디렉션·네트워크 오류)로 중단됨"
)
API_UNRECOGNIZED_BLOCK_REASON = "검증 대상 API GET이 알 수 없는 사유 코드로 중단됨"
_API_KNOWN_NON_SCOPE_BLOCK_REASONS = BROWSER_BLOCK_REASONS - BROWSER_SCOPE_BLOCK_REASONS
# Same-path GETs with another query, per phase: the first load's click and the
# reload's click are separate evidence and are explained separately.
API_LOAD_QUERY_MISMATCH_REASON = "첫 로드 클릭 후 SPA가 같은 API 경로를 다른 쿼리로 요청함"
API_RELOAD_QUERY_MISMATCH_REASON = "재조회 클릭 후 SPA가 같은 API 경로를 다른 쿼리로 요청함"


def _diagnostic_count(value: object) -> int | None:
    return value if type(value) is int and 0 <= value <= 1_000_000 else None


def _diagnostic_counts(items: object, allowed: frozenset[str]) -> dict[str, int]:
    """Counts keyed only by fixed codes; anything else folds into `unrecognized`."""
    if not isinstance(items, tuple):
        return {}
    counts: dict[str, int] = {}
    for item in items[:32]:
        if not isinstance(item, tuple) or len(item) != 2:
            continue
        count = _diagnostic_count(item[1])
        if count is None:
            continue
        key = item[0] if isinstance(item[0], str) and item[0] in allowed else "unrecognized"
        counts[key] = counts.get(key, 0) + count
    return counts


def _api_spa_network_reasons(result: BrowserObservationResult) -> list[str]:
    """Explain an incomplete API GET from the runtime's own reason codes and phases."""
    reasons: list[str] = []
    blocked = _diagnostic_counts(result.api_blocked_reason_counts, BROWSER_BLOCK_REASONS)
    if any(blocked.get(code) for code in BROWSER_SCOPE_BLOCK_REASONS):
        reasons.append(API_SCOPE_BLOCK_REASON)
    if any(blocked.get(code) for code in _API_KNOWN_NON_SCOPE_BLOCK_REASONS):
        reasons.append(API_NON_SCOPE_BLOCK_REASON)
    if blocked.get("unrecognized"):
        reasons.append(API_UNRECOGNIZED_BLOCK_REASON)
    if result.api_get_count != 1 and _diagnostic_count(result.api_query_mismatch_count):
        reasons.append(API_LOAD_QUERY_MISMATCH_REASON)
    if (
        result.api_reload_get_count != 1
        and _diagnostic_count(result.api_reload_query_mismatch_count)
    ):
        reasons.append(API_RELOAD_QUERY_MISMATCH_REASON)
    return reasons


def _api_spa_browser_diagnostics(
    label: str, result: BrowserObservationResult, expected_digest: str,
) -> dict[str, Any]:
    """Counts, booleans and fixed reason codes only.

    No URL, request path, query, value or body is serialized: even a sanitized
    static path can name a private tenant or deployment.
    """
    reasons = _diagnostic_counts(result.blocked_reason_counts, BROWSER_BLOCK_REASONS)
    blocked = _diagnostic_count(result.blocked_requests)
    return {
        "observation": label,
        "result_valid": _result_valid(result, REFLECTED_BROWSER_MAX_REQUESTS),
        "observation_complete": result.observation_complete is True,
        "network_complete": blocked == 0,
        "requests_seen": _diagnostic_count(result.requests_seen),
        "max_requests": REFLECTED_BROWSER_MAX_REQUESTS,
        "blocked_requests": blocked,
        "blocked_reason_counts": reasons,
        "blocked_resource_types": _diagnostic_counts(
            result.blocked_resource_types, BROWSER_BLOCKED_RESOURCE_TYPES,
        ),
        "blocked_external_count": reasons.get("other_origin", 0),
        "api_get_count": _diagnostic_count(result.api_get_count),
        "api_reload_get_count": _diagnostic_count(result.api_reload_get_count),
        "api_status": _diagnostic_count(result.api_status),
        "api_reload_status": _diagnostic_count(result.api_reload_status),
        "api_body_matches": result.api_body_sha256 == expected_digest,
        "api_reload_body_matches": result.api_reload_body_sha256 == expected_digest,
        "api_blocked_count": _diagnostic_count(result.api_blocked_count),
        "api_blocked_reason_counts": _diagnostic_counts(
            result.api_blocked_reason_counts, BROWSER_BLOCK_REASONS,
        ),
        "api_query_mismatch_count": _diagnostic_count(result.api_query_mismatch_count),
        "api_reload_query_mismatch_count": _diagnostic_count(
            result.api_reload_query_mismatch_count
        ),
        "probe_executed": result.probe_executed is True,
        "dom_element_created": result.dom_element_created is True,
        "reproduced_after_reload": result.reproduced_after_reload is True,
        "execution_before_click": result.api_execution_before_click is True,
        "reload_execution_before_click": result.api_reload_execution_before_click is True,
        "execution_after_response": result.api_execution_after_response is True,
        "reload_execution_after_response": (
            result.api_reload_execution_after_response is True
        ),
        "observation_window_ms": _diagnostic_count(result.observation_window_ms),
    }


def xss_api_spa_plan_tool(
    store: TransactionStore,
    *,
    repeat_safe_target_check: Callable[[str], bool] | None,
) -> ToolSpec:
    """Create one inert local-effect payload from a captured JSON GET marker."""

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        record = _record(store, context, arguments["marker_call_id"])
        captured = _complete_get(record, {"application/json"}) if record else None
        marker, parameter = arguments["marker"], arguments["parameter"]
        if (
            captured is None or _MARKER.fullmatch(marker) is None
            or _PARAMETER.fullmatch(parameter) is None
            or repeat_safe_target_check is None
        ):
            return ToolOutput(
                "JSON GET marker evidence or repeat-safe approval is missing", is_error=True
            )
        url, _body = captured
        fields = _query_fields(url)
        if (
            fields is None or fields.get(parameter) != marker
            or sum(marker in value for value in fields.values()) != 1
            or not repeat_safe_target_check(url)
        ):
            return ToolOutput("marker must occupy one approved JSON GET query field", is_error=True)
        probe_id = "__xss_probe_" + uuid4().hex[:12]
        value = _probe_value(probe_id)
        probe_url = _replace_marker(url, parameter, marker, value, plus_space=True)
        if probe_url is None or not repeat_safe_target_check(probe_url):
            return ToolOutput("planned probe is outside the repeat-safe query scope", is_error=True)
        return ToolOutput(json.dumps({
            "marker_call_id": arguments["marker_call_id"],
            "parameter": parameter,
            "probe_id": probe_id,
            "probe_url": probe_url,
            "value": value,
            "template_id": "api_spa_img_data_onerror_variable_v1",
            "next_tool": "http_request",
        }, ensure_ascii=False))

    return ToolSpec(
        name="xss_api_spa_plan",
        description=(
            "From a same-worker successful JSON GET marker call, generate one bounded "
            "HTML event probe for a separately observed SPA display. Sends no request."
        ),
        parameters={"type": "object", "properties": {
            "marker_call_id": {"type": "string", "minLength": 1},
            "marker": {"type": "string", "pattern": "^[A-Za-z0-9_-]{8,80}$"},
            "parameter": {"type": "string", "pattern": "^[A-Za-z_][A-Za-z0-9_.-]{0,63}$"},
        }, "required": ["marker_call_id", "marker", "parameter"],
            "additionalProperties": False},
        handler=handler,
    )


def xss_spa_inspect_tool(
    store: TransactionStore,
    observations: XssObservationStore,
    observer: BrowserObserver,
    *,
    policy: PolicyConfig,
    auth_store: AuthContextStore | None = None,
) -> ToolSpec:
    """Inspect a literal route, prior visible link, or one local login tab."""

    def navigation_hints(
        source_record: Record, source_url: str, source: str, display_url: str,
    ) -> list[str]:
        parts = urlsplit(display_url)
        plain = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
        selected_segments = set(parts.fragment.split("/")) - {""}
        candidates = [
            plain + "#" + path
            for path in _spa_navigation_paths_for_source(source_record, source_url, source)
            if path != parts.fragment
            and _safe_visible_hash_link(display_url, plain + "#" + path)
        ]
        candidates.sort(key=lambda url: -len(
            selected_segments & (set(urlsplit(url).fragment.split("/")) - {""})
        ))
        return candidates[:6]

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        if observer is playwright_browser_observer:
            return ToolOutput("a run-local network-confined observer is required", is_error=True)
        source_id = arguments.get("source_call_id")
        prior_id = arguments.get("prior_surface_call_id")
        reveal_index = arguments.get("reveal_button_index")
        revealing = reveal_index is not None
        if (
            bool(source_id) == bool(prior_id)
            or (source_id is not None and not isinstance(source_id, str))
            or (prior_id is not None and not isinstance(prior_id, str))
            or (revealing and (
                source_id is not None or type(reveal_index) is not int
                or not 0 <= reveal_index < 24
            ))
        ):
            return ToolOutput(
                "provide exactly one public source call ID or prior surface call ID",
                is_error=True,
            )
        display_url = arguments["display_url"]
        account_id = arguments.get("account_id")
        if account_id is not None and (
            not isinstance(account_id, str) or not 1 <= len(account_id) <= 80
            or mask_text(account_id) != account_id
            or source_id is None or revealing
        ):
            return ToolOutput(json.dumps({
                "status": "REVIEW", "reason_code": "XSS_SPA_AUTH_CONTEXT_UNAVAILABLE",
            }))
        parts = urlsplit(display_url)
        prior = None
        if source_id:
            record = _record(store, context, source_id)
            captured = _complete_get(
                record, {"text/html", "text/javascript", "application/javascript"}
            ) if record else None
            if captured is None:
                return ToolOutput(
                    "public HTML or JavaScript source evidence is missing", is_error=True
                )
            source_url, source = captured
            if _origin(source_url) != _origin(display_url):
                return ToolOutput(
                    "SPA display route lacks same-origin public source or exact GET scope",
                    is_error=True,
                )
        else:
            prior = observations.get(context.run_id, prior_id)
            if (
                prior_id not in context.evidence_ids
                or prior is None or prior.get("source_kind") != "browser_runtime"
                or prior.get("observation_kind") != "spa_surface"
                or prior.get("observation_complete") is not True
                or prior.get("blocked_requests") != 0
                or (revealing and (
                    prior.get("display_url") != display_url
                    or prior.get("inputs") != ()
                    or not isinstance(prior.get("buttons"), tuple)
                    or reveal_index >= len(prior["buttons"])
                    or not isinstance(prior.get("button_roles"), tuple)
                    or reveal_index >= len(prior["button_roles"])
                    or prior["button_roles"][reveal_index] != "tab"
                    or not isinstance(prior["buttons"][reveal_index], tuple)
                    or len(prior["buttons"][reveal_index]) != 3
                    or not isinstance(prior["buttons"][reveal_index][0], str)
                    or _DIGEST.fullmatch(prior["buttons"][reveal_index][0]) is None
                    or not isinstance(prior["buttons"][reveal_index][2], str)
                    or re.fullmatch(
                        r"[\w ·-]{1,80}", prior["buttons"][reveal_index][2]
                    ) is None
                    or mask_text(prior["buttons"][reveal_index][2])
                    != prior["buttons"][reveal_index][2]
                ))
                or (not revealing and (
                    not isinstance(prior.get("links"), tuple)
                    or display_url not in prior["links"]
                    or not _safe_visible_hash_link(prior.get("display_url", ""), display_url)
                ))
            ):
                return ToolOutput(
                    (
                        "SPA display route or reveal button lacks linked prior evidence"
                        if revealing else
                        "SPA display route was not an exact visible link in the prior surface"
                    ),
                    is_error=True,
                )
        route = parts.fragment.partition("?")[0]
        plain_url = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
        if (
            parts.query or "?" in parts.fragment or not route.startswith("/")
            or len(display_url) > 2048
            or display_url != plain_url + "#" + route
            or any(ord(char) <= 32 or ord(char) == 127 for char in display_url)
            or any(char in route for char in "\\%#;")
            or any(segment in {".", ".."} for segment in route.split("/"))
            or (source_id and route not in source)
            or not _repeat_safe_plain_get(plain_url, policy.repeat_safe_get_targets)
            or policy.url_scope_error("display_url", display_url) is not None
        ):
            return ToolOutput(
                "SPA display route lacks same-origin public source or exact GET scope",
                is_error=True,
            )
        auth_headers: dict[str, str] = {}
        auth_cookies: tuple[dict[str, object], ...] = ()
        auth_id = ""
        spa_storage_key = spa_token_field = spa_user_id = ""
        if account_id is not None:
            try:
                if auth_store is None:
                    raise AuthContextError("authentication store unavailable")
                auth_id, spa_storage_key, spa_token_field, spa_user_id = (
                    auth_store.acquire_spa_session(
                        store.cookie_run_id(context.run_id),
                        canonical_http_origin(display_url), account_id,
                    )
                )
                auth_headers = auth_store.inject(auth_id, plain_url, {})
                auth_cookies = auth_store.xss_browser_cookies(auth_id, plain_url)
                if auth_cookies or not any(
                    name.lower() == "authorization" for name in auth_headers
                ):
                    raise AuthContextError("Bearer-only SPA context required")
            except (AuthContextError, TypeError, ValueError):
                return ToolOutput(json.dumps({
                    "status": "REVIEW", "reason_code": "XSS_SPA_AUTH_CONTEXT_UNAVAILABLE",
                }))
        try:
            result = observer(BrowserObservationRequest(
                display_url=display_url,
                probe_id="__xss_probe_" + uuid4().hex[:12],
                observed_value="__harness_surface_inspection__",
                policy=policy,
                timeout_s=min(context.timeout_s, 20),
                max_requests=REFLECTED_BROWSER_MAX_REQUESTS,
                record_blocked_requests=True,
                inspect_visible_controls=True,
                inspect_login_form=revealing,
                reveal_button_index=reveal_index,
                reveal_button_signature=(
                    prior["buttons"][reveal_index][0] if revealing else ""
                ),
                auth_headers=auth_headers, auth_cookies=auth_cookies,
                spa_storage_key=spa_storage_key,
                spa_token_field=spa_token_field, spa_user_id=spa_user_id,
            ))
        except XssSpaAuthRequired as exc:
            return ToolOutput(json.dumps({
                "status": "REVIEW", "reason_code": "XSS_SPA_AUTH_REQUIRED",
                "login_route": exc.login_route,
            }), is_error=False)
        except Exception as exc:
            return ToolOutput(json.dumps({
                "status": "REVIEW", "reason_code": "XSS_SPA_INSPECTION_INCOMPLETE",
                "exception_type": type(exc).__name__,
            }), is_error=False)
        if account_id is not None:
            try:
                if auth_store is None:
                    raise AuthContextError("authentication store unavailable")
                current_id, _, _, _ = auth_store.acquire_spa_session(
                    store.cookie_run_id(context.run_id),
                    canonical_http_origin(display_url), account_id,
                )
                if (
                    current_id != auth_id
                    or auth_store.inject(auth_id, plain_url, {}) != auth_headers
                ):
                    raise AuthContextError("SPA session changed during observation")
            except (AuthContextError, TypeError, ValueError):
                return ToolOutput(json.dumps({
                    "status": "REVIEW", "reason_code": "XSS_SPA_AUTH_CONTEXT_UNAVAILABLE",
                }))
        if (
            not isinstance(result, BrowserObservationResult)
            or not _result_valid(result, REFLECTED_BROWSER_MAX_REQUESTS)
            or result.blocked_requests
            or (revealing and (
                result.reveal_button_clicked is not True
                or result.reproduced_after_reload is not False
            ))
            or (not revealing and result.reveal_button_clicked)
            or any(not _safe_visible_hash_link(display_url, link)
                   for link in result.visible_links)
            or any(
                not isinstance(link, DocumentLink)
                or _safe_document_href(display_url, link.href)
                != (link.document_url, link.query_keys)
                or hashlib.sha256(link.href.encode("utf-8")).hexdigest()
                != link.href_sha256
                for link in result.visible_document_links
            )
            or any(
                not _valid_document_input_change(
                    display_url, change, result.visible_inputs,
                    result.visible_document_links,
                )
                for change in result.visible_document_input_changes
            )
            or len({
                (change.input_index, change.anchor_index)
                for change in result.visible_document_input_changes
            }) != len(result.visible_document_input_changes)
        ):
            return ToolOutput(json.dumps({
                "status": "REVIEW", "reason_code": "XSS_SPA_INSPECTION_INCOMPLETE",
                "blocked_requests": result.blocked_requests
                if isinstance(result, BrowserObservationResult) else None,
            }))
        if revealing:
            prior_label = prior["buttons"][reveal_index][2]
            expected_selector = (
                'button[role="tab"]:text-is('
                + json.dumps(prior_label, ensure_ascii=False) + ')'
            )
            form = result.visible_login_form
            if (
                result.reveal_button_selector != expected_selector
                or not isinstance(form, LoginFormSnapshot)
                or not _safe_revealed_login_form(form, display_url)
            ):
                return ToolOutput(json.dumps({
                    "status": "REVIEW",
                    "reason_code": "XSS_SPA_LOGIN_FORM_UNOBSERVED",
                    "source_surface_call_id": prior_id,
                    "display_url": display_url,
                }))
            observations._record_runtime(context.run_id, context.call_id, {
                "observation_kind": "spa_login_reveal",
                "source_surface_call_id": prior_id,
                "display_url": display_url,
                "observed_at": datetime.now(UTC).isoformat(),
                "activation_selector": expected_selector,
                "login_form": asdict(form),
                "observation_complete": True,
                "blocked_requests": 0,
            })
            return ToolOutput(json.dumps({
                "status": "REVIEW",
                "reason_code": "XSS_SPA_LOGIN_FORM_LOCAL_REVEAL",
                "source_surface_call_id": prior_id,
                "display_url": display_url,
                "form_activation_selector": expected_selector,
                "login_form": {
                    "user_selector": form.user_selector,
                    "password_selector": form.password_selector,
                    "submit_selector": form.submit_selector,
                    "form_action_lead": form.post_url,
                },
                "selector_leads": [
                    {"purpose": "user", "css": form.user_selector},
                    {"purpose": "password", "css": form.password_selector},
                    {"purpose": "submit", "css": form.submit_selector},
                ],
                "single_local_click": True,
                "network_after_click": False,
                "reloaded_after_click": False,
                "next_step": (
                    "Confirm the exact login POST transport from a public source. "
                    "Use selector_leads for the three value-free field selectors. "
                    "These selectors are read-only leads; browser_login must "
                    "validate them again before an approved login POST."
                ),
            }, ensure_ascii=False))
        provenance = (
            {"source_transaction_id": source_id} if source_id
            else {"source_surface_call_id": prior_id}
        )
        observations._record_runtime(context.run_id, context.call_id, {
            "observation_kind": "spa_surface", "display_url": display_url,
            **provenance,
            "observed_at": datetime.now(UTC).isoformat(),
            "inputs": result.visible_inputs, "buttons": result.visible_buttons,
            "button_roles": result.visible_button_roles,
            "form_fields": tuple(asdict(field) for field in result.visible_form_fields),
            "authenticated_surface": account_id is not None,
            "links": result.visible_links,
            "document_links": tuple(
                link.public() for link in result.visible_document_links
            ),
            "document_link_input_changes": tuple(
                change.public() for change in result.visible_document_input_changes
            ),
            "observation_complete": True, "blocked_requests": 0,
        })
        input_status = (
            "READY" if result.visible_inputs and result.visible_buttons
            else "NO_VISIBLE_INPUTS" if not result.visible_inputs
            else "NO_VISIBLE_BUTTONS"
        )
        hints = (
            navigation_hints(record, source_url, source, display_url)
            if source_id and input_status != "READY" else []
        )
        return ToolOutput(json.dumps({
            "surface_call_id": context.call_id,
            "display_url": plain_url + "#" + route,
            "inputs": [
                {"index": index, "kind": row[1], "label": sanitize_output_text(row[2])}
                for index, row in enumerate(result.visible_inputs)
            ],
            "buttons": [
                {"index": index, "kind": row[1], "label": sanitize_output_text(row[2]),
                 **({"role": "tab"} if (
                     index < len(result.visible_button_roles)
                     and result.visible_button_roles[index] == "tab"
                 ) else {})}
                for index, row in enumerate(result.visible_buttons)
            ],
            "links": list(result.visible_links),
            "document_links": [
                link.public() for link in result.visible_document_links
            ],
            "document_link_input_changes": [
                change.public() for change in result.visible_document_input_changes
            ],
            "form_fields": [asdict(field) for field in result.visible_form_fields],
            "authenticated_surface": account_id is not None,
            "surface_status": "OBSERVED",
            "observation_complete": True,
            "blocked_requests": 0,
            "input_status": input_status,
            "status": "OBSERVED" if input_status == "READY" else "REVIEW",
            "next_step": (
                "Observed form metadata is not a POST transport contract. "
                "Confirm exact multipart names and POST URL from a separate "
                "public source or approved request before writing."
                if account_id is not None else
                "Send a fresh approved marker JSON GET after this surface, then "
                "plan, send the exact probe GET, and verify with these indices."
                if input_status == "READY" else
                "Inspect a source-backed navigation route with visible input and "
                "button, then send a fresh marker JSON GET. Earlier GETs cannot "
                "serve as the verifier baseline."
            ),
            **({"reason_code": "XSS_SPA_INPUT_SURFACE_MISSING",
                "navigation_route_hints": hints} if input_status != "READY" else {}),
        }, ensure_ascii=False))

    return ToolSpec(
        name="xss_spa_inspect",
        description=(
            "Passively inspect a same-origin #/... SPA URL. Use this worker's "
            "successful public HTML/JS GET call ID when the route is literal "
            "in that source, or a prior surface call ID when the exact URL was "
            "returned as a visible link. Both require the root plain GET to be "
            "explicitly repeat-safe. List visible inputs, buttons, and safe "
            "hash links and same-origin document GET leads. A prior same-URL "
            "surface with no inputs may name one visible login-method tab by "
            "reveal_button_index: its stored signature and tab role are checked, "
            "all post-click network is blocked, and value-free login selectors "
            "return as ordered selector_leads in a REVIEW result. A bounded local text "
            "edit can attribute one changed query key to one visible input, with "
            "all network requests blocked and the input restored. No link is clicked. "
            "Document paths and query keys are leads only; each GET needs its own "
            "exact repeat-safe approval. Optional account_id reacquires only a "
            "same-run, fresh identity-verified customer browser login for passive "
            "GET-only inspection; form_fields are value-free DOM metadata, not "
            "POST field names. Empty input or button "
            "lists return REVIEW with navigation route hints, not an API "
            "verification-ready surface. Send the marker JSON GET only after "
            "a READY surface; earlier GETs cannot be the verifier baseline."
        ),
        parameters={"type": "object", "properties": {
            "source_call_id": {"type": "string", "minLength": 1,
                "description": (
                    "Successful public HTML/JS GET call ID from this worker, "
                    "not a prior worker."
                )},
            "prior_surface_call_id": {"type": "string", "minLength": 1,
                "description": (
                    "This worker's completed prior SPA surface call ID. To "
                    "navigate, display_url must be one of its exact visible "
                    "links. With reveal_button_index, display_url must instead "
                    "equal that prior surface's display_url."
                )},
            "display_url": {"type": "string", "minLength": 1,
                "description": (
                    "Full same-origin #/ route URL literally observed in source, "
                    "returned as a visible link, or equal to a prior surface "
                    "when revealing its observed login tab; root / is invalid."
                )},
            "account_id": {"type": "string", "minLength": 1, "maxLength": 80,
                "description": (
                    "Previously verified same-run customer account alias for passive "
                    "authenticated SPA inspection; never a credential or token."
                )},
            "reveal_button_index": {"type": "integer", "minimum": 0, "maximum": 23,
                "description": (
                    "Optional index of a previously observed login-method tab. "
                    "Use only with prior_surface_call_id on the same display_url; "
                    "the trusted prior button signature is rechecked before one "
                    "network-blocked local click. No credentials are entered."
                )},
        }, "required": ["display_url"],
            "additionalProperties": False},
        handler=handler,
        url_params=("display_url",),
        timeout_s=45,
    )


def xss_api_spa_verify_tool(
    store: TransactionStore,
    observations: XssObservationStore,
    observer: BrowserObserver,
    *,
    policy: PolicyConfig,
    repeat_safe_target_check: Callable[[str], bool] | None,
) -> ToolSpec:
    """Replay observed UI actions and bind natural JSON GETs to one XSS finding."""

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        if observer is playwright_browser_observer:
            return ToolOutput("a run-local network-confined observer is required", is_error=True)
        baseline_id, probe_id = arguments["baseline_call_id"], arguments["probe_call_id"]
        surface_id = arguments["surface_call_id"]
        baseline, probe = _record(store, context, baseline_id), _record(store, context, probe_id)
        base = _complete_get(baseline, {"application/json"}) if baseline else None
        injected = _complete_get(probe, {"application/json"}) if probe else None
        surface = observations.get(context.run_id, surface_id)
        marker, parameter, variable = (
            arguments["marker"], arguments["parameter"], arguments["probe_id"]
        )
        if (
            base is None or injected is None or baseline_id == probe_id
            or surface_id not in context.evidence_ids
            or surface is None or surface.get("source_kind") != "browser_runtime"
            or surface.get("observation_kind") != "spa_surface"
            or surface.get("observation_complete") is not True
            or surface.get("blocked_requests") != 0
            or _MARKER.fullmatch(marker) is None
            or _PARAMETER.fullmatch(parameter) is None
            or _PROBE_ID.fullmatch(variable) is None
            or repeat_safe_target_check is None
        ):
            return ToolOutput(
                "API/SPA baseline, probe, or prior surface evidence is missing", is_error=True
            )
        baseline_url, baseline_body = base
        probe_url, probe_body = injected
        try:
            surface_at = datetime.fromisoformat(surface["observed_at"])
        except (KeyError, TypeError, ValueError):
            surface_at = None
        baseline_at, probe_at = _sent_at(baseline), _sent_at(probe)
        fields, probe_fields = _query_fields(baseline_url), _query_fields(probe_url)
        expected_value = _probe_value(variable)
        if (
            fields is None or probe_fields is None
            or list(fields) != list(probe_fields)
            or fields.get(parameter) != marker
            or probe_fields.get(parameter) != expected_value
            or [key for key in fields if fields[key] != probe_fields[key]] != [parameter]
            or _replace_marker(
                baseline_url, parameter, marker, expected_value, plus_space=True
            ) != probe_url
            or _target(baseline_url) != _target(probe_url)
            or _origin(baseline_url) != _origin(surface.get("display_url", ""))
            or not repeat_safe_target_check(baseline_url)
            or not repeat_safe_target_check(probe_url)
            or surface_at is None or surface_at.tzinfo is None
            or baseline_at is None or probe_at is None
            or not surface_at < baseline_at < probe_at
            or probe_at > datetime.now(UTC) + timedelta(seconds=1)
        ):
            return ToolOutput(
                "API requests do not form one approved field substitution", is_error=True
            )
        if (
            not _json_contains_string(baseline_body, marker)
            or not _json_contains_string(probe_body, expected_value)
        ):
            finding = Finding(
                check="xss", verdict=Verdict.REVIEW,
                title="SPA 검색 입력 XSS 점검",
                target=surface["display_url"],
                rationale="저장된 JSON 응답에서 선택한 입력값이 확인되지 않습니다.",
                evidence=(
                    EvidenceRef(surface_id, "공개 화면의 입력·버튼 관찰"),
                    EvidenceRef(baseline_id, "기준 JSON GET"),
                    EvidenceRef(probe_id, "프로브 JSON GET"),
                ),
                reason_code="XSS_API_SPA_RESPONSE_VALUE_MISSING",
                missing_evidence=("두 자연 JSON 응답의 정확한 입력값",),
                limitations=("관찰된 한 공개 SPA 입력·클릭과 JSON GET에 한정한다.",),
            )
            finding = bind_xss_scan_finding(
                finding, context, variant="api_spa",
                observed_targets=[surface["display_url"], baseline_url, probe_url],
            )
            return ToolOutput(json.dumps(asdict(finding), ensure_ascii=False), findings=(finding,))
        inputs, buttons = surface.get("inputs"), surface.get("buttons")
        input_index, button_index = arguments["input_index"], arguments["button_index"]
        if (
            type(input_index) is not int or type(button_index) is not int
            or not isinstance(inputs, tuple) or not isinstance(buttons, tuple)
            or not 0 <= input_index < len(inputs)
            or not 0 <= button_index < len(buttons)
            or not all(
                isinstance(row, tuple) and len(row) == 3 and _DIGEST.fullmatch(row[0])
                for row in (inputs[input_index], buttons[button_index])
            )
        ):
            return ToolOutput("select exact indices from the observed SPA surface", is_error=True)
        display_url = surface["display_url"]
        results: list[BrowserObservationResult] = []
        error_kind = ""
        try:
            for api_url, value in ((baseline_url, marker), (probe_url, expected_value)):
                result = observer(BrowserObservationRequest(
                    display_url=display_url,
                    probe_id=variable,
                    observed_value=value,
                    policy=policy,
                    timeout_s=min(context.timeout_s, 20),
                    max_requests=REFLECTED_BROWSER_MAX_REQUESTS,
                    record_blocked_requests=True,
                    interaction_input_index=input_index,
                    interaction_button_index=button_index,
                    interaction_input_signature=inputs[input_index][0],
                    interaction_button_signature=buttons[button_index][0],
                    expected_api_url=api_url,
                ))
                if not isinstance(result, BrowserObservationResult):
                    raise ValueError("invalid browser result type")
                results.append(result)
        except Exception as exc:
            error_kind = type(exc).__name__

        observed_at = datetime.now(UTC)
        reasons: list[str] = []
        diagnostics: list[dict[str, Any]] = []
        if error_kind or len(results) != 2:
            reasons.append("브라우저 관찰이 완료되지 않음")
        if observed_at <= probe_at:
            reasons.append("브라우저 관찰 시각이 API 프로브보다 이르거나 같음")
        if len(results) == 2 and not error_kind:
            control, effect = results
            for label, result, expected_body in zip(
                ("baseline", "probe"), results, (baseline_body, probe_body), strict=True
            ):
                if not _result_valid(result, REFLECTED_BROWSER_MAX_REQUESTS):
                    reasons.append("브라우저 관찰 또는 네트워크 범위가 불완전함")
                expected_digest = hashlib.sha256(expected_body.encode("utf-8")).hexdigest()
                diagnostics.append(
                    _api_spa_browser_diagnostics(label, result, expected_digest)
                )
                reasons.extend(_api_spa_network_reasons(result))
                if (
                    result.api_get_count != 1 or result.api_reload_get_count != 1
                    or not 200 <= result.api_status < 300
                    or not 200 <= result.api_reload_status < 300
                    or result.api_body_sha256 != expected_digest
                    or result.api_reload_body_sha256 != expected_digest
                ):
                    reasons.append(
                        "브라우저의 자연 JSON GET 응답이 저장 HTTP 응답과 일치하지 않음"
                    )
            if (
                control.probe_executed or control.dom_element_created
                or control.probe_before_render is not None
                or control.probe_after_render is not None
                or control.probe_after_reload is not None
                or control.reproduced_after_reload is not True
            ):
                reasons.append("기준 화면의 실행 신호가 오염됨")
            if (
                effect.probe_executed is not True
                or effect.dom_element_created is not True
                or effect.reproduced_after_reload is not True
                or effect.probe_before_render is not None
                or effect.probe_after_render != 1
                or effect.probe_after_reload != 1
            ):
                reasons.append("표시 화면의 고유 실행 신호가 재현되지 않음")
            if (
                effect.api_execution_before_click is not False
                or effect.api_reload_execution_before_click is not False
                or effect.api_execution_after_response is not True
                or effect.api_reload_execution_after_response is not True
            ):
                reasons.append("고유 실행이 버튼 클릭 후 API 응답 뒤에 일어났다는 근거가 없음")
        complete = not reasons
        observation = {
            "observation_kind": "api_spa", "display_url": display_url,
            "source_transaction_id": probe_id, "baseline_transaction_id": baseline_id,
            "surface_observation_call_id": surface_id,
            "observed_value": expected_value, "probe_id": variable,
            "observed_at": observed_at.isoformat(),
            "input_index": input_index, "button_index": button_index,
            "api_baseline_url_sha256": hashlib.sha256(baseline_url.encode()).hexdigest(),
            "api_probe_url_sha256": hashlib.sha256(probe_url.encode()).hexdigest(),
            "baseline_api_response_sha256": results[0].api_body_sha256 if results else "",
            "probe_api_response_sha256": results[1].api_body_sha256 if len(results) == 2 else "",
            "baseline_probe_executed": results[0].probe_executed if results else False,
            "probe_executed": results[1].probe_executed if len(results) == 2 else False,
            "dom_element_created": results[1].dom_element_created if len(results) == 2 else False,
            "reproduced_after_reload": (
                results[1].reproduced_after_reload if len(results) == 2 else False
            ),
            "api_execution_before_click": (
                results[1].api_execution_before_click if len(results) == 2 else False
            ),
            "api_reload_execution_before_click": (
                results[1].api_reload_execution_before_click
                if len(results) == 2 else False
            ),
            "api_execution_after_response": (
                results[1].api_execution_after_response if len(results) == 2 else False
            ),
            "api_reload_execution_after_response": (
                results[1].api_reload_execution_after_response
                if len(results) == 2 else False
            ),
            "observation_complete": complete,
            "blocked_requests": sum(result.blocked_requests for result in results),
            "response_modified": False, "devtools_injected": False,
        }
        observations._record_runtime(context.run_id, context.call_id, observation)
        verdict = Verdict.FAIL if complete else Verdict.REVIEW
        reason_code = "XSS_BROWSER_EXECUTION" if complete else "XSS_API_SPA_EVIDENCE_INCOMPLETE"
        finding = Finding(
            check="xss", verdict=verdict, title="SPA 검색 입력 XSS 점검",
            target=display_url,
            rationale=(
                "관찰된 입력·버튼 조작 후 같은 JSON GET이 자연 발생했고 "
                "프로브의 고유 실행 신호가 재조회 후에도 재현됐습니다."
                if complete else "API 요청과 SPA 실행 증거의 연결이 불완전합니다."
            ),
            # Only this worker's earlier evidence calls, in this order (BUG-24b). The browser
            # observation is this verdict call's own, which is never evidence: it stays under
            # this call ID in the observation store and as `observation_call_id` below.
            # AgentLoop attests and settlement proves exactly these three references.
            evidence=(
                EvidenceRef(surface_id, "공개 화면의 입력·버튼 관찰"),
                EvidenceRef(baseline_id, "기준 JSON GET"),
                EvidenceRef(probe_id, "프로브 JSON GET"),
            ),
            reason_code=reason_code, missing_evidence=tuple(dict.fromkeys(reasons)),
            limitations=("관찰된 한 공개 SPA 입력·클릭과 JSON GET에 한정한다.",),
            remediation=(
                "사용자 입력을 HTML로 해석하지 말고 텍스트로 삽입한다."
                if complete else ""
            ),
        )
        finding = bind_xss_scan_finding(
            finding, context, variant="api_spa",
            observed_targets=[display_url, baseline_url, probe_url],
        )
        return ToolOutput(json.dumps({
            **asdict(finding), "observation_call_id": context.call_id,
            "display_url": display_url,
            "browser_error_type": error_kind,
            "browser_diagnostics": diagnostics,
        }, ensure_ascii=False), findings=(finding,))

    return ToolSpec(
        name="xss_api_spa_verify",
        description=(
            "Program-owned XSS verdict for a same-worker JSON GET marker/probe and "
            "previously observed SPA controls. Replays only one visible input and button."
        ),
        parameters={"type": "object", "properties": {
            "surface_call_id": {"type": "string", "minLength": 1},
            "baseline_call_id": {"type": "string", "minLength": 1},
            "probe_call_id": {"type": "string", "minLength": 1},
            "marker": {"type": "string", "pattern": "^[A-Za-z0-9_-]{8,80}$"},
            "parameter": {"type": "string", "pattern": "^[A-Za-z_][A-Za-z0-9_.-]{0,63}$"},
            "probe_id": {"type": "string", "pattern": "^__xss_probe_[a-f0-9]{12}$"},
            "input_index": {"type": "integer", "minimum": 0, "maximum": 23},
            "button_index": {"type": "integer", "minimum": 0, "maximum": 23},
        }, "required": [
            "surface_call_id", "baseline_call_id", "probe_call_id", "marker",
            "parameter", "probe_id", "input_index", "button_index",
        ], "additionalProperties": False},
        handler=handler,
        timeout_s=50,
    )
