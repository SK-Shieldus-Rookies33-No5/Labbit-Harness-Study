"""Optional, program-owned browser observation for a stored XSS display path.

The model supplies references and a display URL, never observation facts or credentials.
Registration requires an explicit policy and an operator-owned observer that confines
browser networking. No live observer is registered by default.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http.cookies import SimpleCookie
from pathlib import Path
from time import monotonic
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit
from uuid import UUID, uuid4

from base_harness.auth_contract import canonical_http_origin
from base_harness.config import PolicyConfig, url_path_is_ambiguous
from base_harness.prompts import load_prompt
from base_harness.redaction import is_sensitive_name, mask_text, mask_url, sanitize_output_text
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.builtin.common.request_budget import NetworkRequestBudget
from base_harness.tools.transactions import REFERENCE_KEY, TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from .document_links import (
    DocumentLink,
    InputLinkChange,
    collect_visible_document_links,
    correlate_input_link_changes,
)
from .http_chain import (
    _account,
    _json_document,
    _origin,
    _sent_at,
    _write_account_id,
    inspect_http_chain,
)
from .verdict import _canonical_target

if TYPE_CHECKING:
    from .verdict import XssObservationStore

_PROBE_ID = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]{7,79}\Z")
_READ_METHODS = {"GET", "HEAD", "OPTIONS"}
_MAX_REQUESTS = 60
REFLECTED_BROWSER_MAX_REQUESTS = 128
_MIN_OBSERVATION_WINDOW_MS = 1000
_DEFAULT_OBSERVATION_WINDOW_MS = 2500
_ABSENT = "__harness_probe_absent__"
_NULL = "__harness_probe_null__"
_NON_PRIMITIVE = "__harness_non_primitive__"


@dataclass(frozen=True, slots=True)
class BrowserObservationRequest:
    display_url: str
    probe_id: str
    observed_value: str = field(repr=False)
    policy: PolicyConfig = field(repr=False)
    timeout_s: float = 20.0
    max_requests: int = _MAX_REQUESTS
    network_budget: NetworkRequestBudget | None = field(default=None, repr=False, compare=False)
    auth_headers: Mapping[str, str] = field(default_factory=dict, repr=False)
    auth_cookies: tuple[dict[str, object], ...] = field(default=(), repr=False, compare=False)
    # Read-only SPA restoration from this run's verified browser login.
    # The Bearer value remains in auth_headers and is never a model argument.
    spa_storage_key: str = field(default="", repr=False, compare=False)
    spa_token_field: str = field(default="", repr=False, compare=False)
    spa_user_id: str = field(default="", repr=False, compare=False)
    record_blocked_requests: bool = False
    baseline_control: bool = False
    # Stored-GET replay must never turn a queryless display into a query-based write.
    require_queryless_subrequests: bool = False
    # Operator-selected third-party CSS/fonts only; default keeps same-origin scope.
    external_static_origins: tuple[str, ...] = ()
    # Explicit run AND server opt-in for the local LabbitSign read-only health GET.
    # The model cannot supply this capability through a tool argument.
    local_signer_status: bool = False
    # Operator-declared same-origin GET paths with no query or fragment. These
    # are browser subrequests only; the top-level display target remains scoped.
    repeat_safe_read_paths: tuple[str, ...] = ()
    # Operator-approved same-origin GET paths and their exact query key names.
    # Values can vary, but undeclared keys, methods, origins, and paths cannot.
    repeat_safe_query_rules: tuple[tuple[str, tuple[str, ...]], ...] = ()
    # Reflected/DOM URL checks may revisit their exact display URL. All other
    # same-origin subrequests must be queryless GETs, including recovered assets.
    exact_display_or_queryless_get: bool = False
    # Operator-approved, exact same-origin font path + numeric version query.
    # Never expands fetch/script requests or browser navigation.
    versioned_font_paths: tuple[str, ...] = ()
    # A separate mutating ToolSpec must consume one approval before setting this
    # reference. Browser replay of a POST is a new state-changing request.
    post_replay_approval_ref: str = field(default="", repr=False, compare=False)
    request_method: str = "GET"
    request_body: str | None = field(default=None, repr=False, compare=False)
    request_content_type: str | None = None
    # Only headers required by the approved form submission may be replayed.
    # Browser-managed Origin, Cookie, and Authorization stay under context control.
    navigation_headers: Mapping[str, str] = field(default_factory=dict, repr=False)
    # API-to-SPA proof: indices/signatures come from a prior passive observation.
    # No model-supplied CSS or JavaScript is executed in the browser.
    inspect_visible_controls: bool = False
    inspect_login_form: bool = False
    # One previously observed, tab-role button may reveal a local login form.
    # Its digest is supplied by the trusted surface store, never by the model.
    reveal_button_index: int | None = None
    reveal_button_signature: str = ""
    interaction_input_index: int | None = None
    interaction_button_index: int | None = None
    interaction_input_signature: str = ""
    interaction_button_signature: str = ""
    expected_api_url: str = ""
    # The exact expected_api_url, re-approved by the run-local capability layer
    # with the same repeat-safe GET check that gates http_request. It lifts only
    # the query-name restriction for that one fetch/xhr GET; host and path scope
    # still apply. Never a model argument; the bounded observer always resets it.
    approved_api_get_url: str = ""
    # Program-owned administrator interactions for linked customer writes.
    admin_action: str = ""
    admin_action_selector: str = ""


@dataclass(frozen=True, slots=True)
class LoginFormSnapshot:
    """Read-only selectors and an explicit form action, never field values."""

    user_selector: str
    password_selector: str
    submit_selector: str
    post_url: str


@dataclass(frozen=True, slots=True)
class FormFieldSnapshot:
    """A DOM field's static attributes, never its current or option value."""

    form_index: int
    tag: str
    kind: str
    element_id: str
    name: str
    label: str
    visible: bool


@dataclass(frozen=True, slots=True)
class BrowserObservationResult:
    observation_complete: bool
    render_mode: str
    literal_value_visible: bool
    dom_element_created: bool
    probe_executed: bool
    reproduced_after_reload: bool
    probe_before_render: str | int | float | bool | None
    probe_after_render: str | int | float | bool | None
    probe_after_reload: str | int | float | bool | None
    requests_seen: int = 0
    observation_window_ms: int = 0
    blocked_requests: int = 0
    # Path-only, bounded diagnostics. Never include a query, fragment or other origin.
    blocked_request_paths: tuple[str, ...] = ()
    blocked_reason_counts: tuple[tuple[str, int], ...] = ()
    blocked_resource_types: tuple[tuple[str, int], ...] = ()
    blocked_other_origins: tuple[str, ...] = ()
    # In-process recovery candidates from browser-initiated, same-origin GETs.
    # These are never serialized into the public observation or finding.
    recovery_static_paths: tuple[str, ...] = field(default=(), repr=False, compare=False)
    recovery_versioned_font_paths: tuple[str, ...] = field(
        default=(), repr=False, compare=False
    )
    recovery_external_static_urls: tuple[str, ...] = field(
        default=(), repr=False, compare=False
    )
    # Full URL hashes preserve baseline/probe comparison without exposing a
    # third-party query or token in an observation record.
    blocked_font_url_hashes: tuple[str, ...] = field(
        default=(), repr=False, compare=False
    )
    navigation_method: str = "GET"
    navigation_post_body_sha256: str = ""
    navigation_post_count: int = 0
    # Hash of the target's POST HTML entity bytes returned by route.fetch().
    # Dynamic HTML may differ from an earlier HTTP probe response.
    navigation_response_body_sha256: str = ""
    visible_inputs: tuple[tuple[str, str, str], ...] = ()
    visible_buttons: tuple[tuple[str, str, str], ...] = ()
    # Only the allowlisted tab role is exposed; arbitrary DOM attributes stay private.
    visible_button_roles: tuple[str, ...] = ()
    visible_form_fields: tuple[FormFieldSnapshot, ...] = ()
    visible_login_form: LoginFormSnapshot | None = None
    login_form_stable_after_reload: bool = False
    reveal_button_clicked: bool = False
    reveal_button_selector: str = ""
    visible_links: tuple[str, ...] = ()
    visible_document_links: tuple[DocumentLink, ...] = field(
        default=(), repr=False, compare=False,
    )
    visible_document_input_changes: tuple[InputLinkChange, ...] = field(
        default=(), repr=False, compare=False,
    )
    api_get_count: int = 0
    api_status: int = 0
    api_body_sha256: str = ""
    api_reload_get_count: int = 0
    api_reload_status: int = 0
    api_reload_body_sha256: str = ""
    api_execution_before_click: bool = False
    api_reload_execution_before_click: bool = False
    api_execution_after_response: bool = False
    api_reload_execution_after_response: bool = False
    # Count-only API/SPA diagnostics, never URLs. api_blocked_count counts aborts
    # of the expected API GET itself (fetch/xhr GET to exactly expected_api_url);
    # api_blocked_reason_counts says which fixed reason code aborted it, so a scope
    # block is distinguishable from an approved request that later failed on its
    # redirect, network or budget check. The query mismatch counts are same-path
    # GETs after the click whose query differs from the expected URL, split by the
    # first load and the reload.
    api_blocked_count: int = 0
    api_query_mismatch_count: int = 0
    api_reload_query_mismatch_count: int = 0
    api_blocked_reason_counts: tuple[tuple[str, int], ...] = ()
    admin_action: str = ""
    admin_action_completed: bool = False
    admin_probe_before_action: bool | None = None


BrowserObserver = Callable[[BrowserObservationRequest], BrowserObservationResult]


class XssSpaAuthRequired(RuntimeError):
    """A public SPA route redirected to a same-origin login screen."""

    def __init__(self, login_route: str) -> None:
        self.login_route = login_route
        super().__init__("SPA authentication required")


def _spa_auth_redirect(display_url: str, actual_url: str) -> str | None:
    """Return only a queryless login route; never reveal redirect parameters."""
    try:
        expected, actual = urlsplit(display_url), urlsplit(actual_url)
        route = actual.fragment.partition("?")[0]
        if (
            _origin(display_url) != _origin(actual_url)
            or not expected.fragment.startswith("/")
            or actual.scheme != expected.scheme or actual.netloc != expected.netloc
            or actual.path != expected.path or actual.query
            or route != "/login"
        ):
            return None
        return urlunsplit((actual.scheme, actual.netloc, actual.path, "", "/login"))
    except ValueError:
        return None


def _perform_admin_action(
    page: Any, request: BrowserObservationRequest, timeout_ms: int,
) -> tuple[bool, bool]:
    """Act only on a unique, visible probe-bound element; return pre-action fire."""
    action = request.admin_action
    selector = request.admin_action_selector
    if action not in {"click_payload", "ctrl_z", "attachment_preview"}:
        raise RuntimeError("unsupported administrator action")
    if action == "click_payload":
        if selector:
            raise RuntimeError("payload click cannot use a caller selector")
        selector = f'[onclick*="{request.probe_id}"]'
    elif (
        not isinstance(selector, str) or not 1 <= len(selector) <= 200
        or any(ord(char) < 32 or ord(char) == 127 for char in selector)
    ):
        raise RuntimeError("administrator action selector unavailable")
    locator = page.locator(selector)
    deadline = monotonic() + min(3.0, timeout_ms / 1000)
    while locator.count() == 0 and monotonic() < deadline:
        page.wait_for_timeout(100)
    if locator.count() != 1 or not locator.is_visible() or not locator.is_enabled():
        raise RuntimeError("administrator action target is not unique and visible")
    if action == "ctrl_z":
        safe = locator.evaluate(
            """el => {
              const tag = el.tagName;
              const hint = [el.getAttribute('aria-label'), el.id,
                typeof el.className === 'string' ? el.className : '',
                el.innerText, el.parentElement?.innerText].join(' ').slice(0, 1000);
              return ['DIV','SECTION','ARTICLE','SPAN'].includes(tag) &&
                /(미리보기|preview|답변 안내)/i.test(hint);
            }""",
        )
        if safe is not True:
            raise RuntimeError("administrator focus target is not a preview region")
    elif action == "attachment_preview":
        safe = locator.evaluate(
            """(el, probe) => {
              if (!['BUTTON','A'].includes(el.tagName)) return false;
              const label = (el.innerText || el.getAttribute('aria-label') || '').trim();
              if (!/(미리보기|preview)/i.test(label)) return false;
              for (let parent = el, depth = 0; parent && depth < 6;
                   parent = parent.parentElement, depth++) {
                if ((parent.innerText || '').includes(probe)) return true;
              }
              return false;
            }""",
            request.probe_id,
        )
        if safe is not True:
            raise RuntimeError("image preview is not linked to the stored filename")
    fired_before = page.evaluate("name => window[name] !== undefined", request.probe_id)
    if type(fired_before) is not bool:
        raise RuntimeError("administrator pre-action probe state unavailable")
    locator.click(timeout=timeout_ms)
    if action == "ctrl_z":
        fired_after_focus = page.evaluate(
            "name => window[name] !== undefined", request.probe_id
        )
        if type(fired_after_focus) is not bool:
            raise RuntimeError("administrator focus probe state unavailable")
        fired_before = fired_before or fired_after_focus
        page.keyboard.press("Control+z")
    return True, fired_before

_VISIBLE_INPUT_SELECTOR = 'input[type="text"],input[type="search"],input:not([type]),textarea'
_VISIBLE_BUTTON_SELECTOR = 'button,input[type="submit"]'


def _visible_controls(page: Any) -> tuple[
    tuple[tuple[str, str, str], ...], tuple[tuple[str, str, str], ...],
    tuple[str, ...],
]:
    """Return bounded, stable control identities without reading input values."""
    def collect(
        selector: str, limit: int,
    ) -> tuple[tuple[tuple[str, str, str], ...], tuple[str, ...]]:
        rows = page.evaluate(
            """([selector, limit]) => Array.from(document.querySelectorAll(selector))
              .filter(el => el.getClientRects().length > 0 &&
                getComputedStyle(el).visibility !== 'hidden' && !el.disabled)
              .slice(0, limit).map(el => [
                el.tagName.toLowerCase(), (el.getAttribute('type') || '').toLowerCase(),
                (el.getAttribute('name') || '').slice(0, 80),
                (el.getAttribute('placeholder') || '').slice(0, 80),
                (el.getAttribute('aria-label') || '').slice(0, 80),
                (el.textContent || '').trim().slice(0, 80),
                (el.getAttribute('role') || '').slice(0, 24)
              ])""",
            [selector, limit],
        )
        result: list[tuple[str, str, str]] = []
        roles: list[str] = []
        if not isinstance(rows, list):
            raise ValueError("invalid browser control snapshot")
        for row in rows:
            if not isinstance(row, list) or len(row) != 7 or not all(
                isinstance(value, str) for value in row
            ):
                raise ValueError("invalid browser control identity")
            signature = hashlib.sha256(
                json.dumps(row[:6], ensure_ascii=False).encode("utf-8")
            ).hexdigest()
            kind = row[1] or row[0]
            label = row[4] or row[3] or row[5] or row[2]
            result.append((signature, kind[:24], label[:80]))
            roles.append("tab" if row[6].lower() == "tab" else "")
        return tuple(result), tuple(roles)

    inputs, _ = collect(_VISIBLE_INPUT_SELECTOR, 24)
    buttons, button_roles = collect(_VISIBLE_BUTTON_SELECTOR, 24)
    return inputs, buttons, button_roles


def _form_field_inventory(page: Any) -> tuple[FormFieldSnapshot, ...]:
    """Inventory bounded form structure without reading control or option values."""
    rows = page.evaluate(
        """() => Array.from(document.querySelectorAll('form')).slice(0, 4)
          .flatMap((form, formIndex) => Array.from(
            form.querySelectorAll('input,textarea,select')
          ).slice(0, 32).filter(el => {
            const kind = (el.getAttribute('type') || '').toLowerCase();
            return kind !== 'password' && kind !== 'hidden';
          }).map(el => {
            const label = Array.from(document.querySelectorAll('label'))
              .find(item => el.id && item.htmlFor === el.id)
              || el.closest('label');
            return [formIndex, el.tagName.toLowerCase(),
              (el.getAttribute('type') || '').toLowerCase(),
              (el.getAttribute('id') || '').slice(0, 81),
              (el.getAttribute('name') || '').slice(0, 81),
              ((label && label.textContent) || el.getAttribute('aria-label') || '')
                .trim().slice(0, 81),
              el.getClientRects().length > 0 &&
                getComputedStyle(el).visibility === 'visible' && !el.disabled];
          })).slice(0, 24)"""
    )
    if not isinstance(rows, list) or len(rows) > 24:
        raise ValueError("invalid form field inventory")
    fields: list[FormFieldSnapshot] = []
    for row in rows:
        if (
            not isinstance(row, list) or len(row) != 7
            or type(row[0]) is not int or not 0 <= row[0] < 4
            or not all(isinstance(item, str) for item in row[1:6])
            or type(row[6]) is not bool
            or row[1] not in {"input", "textarea", "select"}
            or len(row[2]) > 24 or len(row[3]) > 80 or len(row[4]) > 80
            or len(row[5]) > 80
        ):
            raise ValueError("invalid form field inventory")
        kind, element_id, name, label = row[2:6]
        if kind in {"password", "hidden"}:
            raise ValueError("private form field in inventory")
        safe_attr = re.compile(r"[A-Za-z_][A-Za-z0-9_.:\[\]-]{0,79}\Z")
        fields.append(FormFieldSnapshot(
            form_index=row[0], tag=row[1], kind=kind or row[1],
            element_id=(element_id if safe_attr.fullmatch(element_id)
                        and not is_sensitive_name(element_id) else ""),
            name=(name if safe_attr.fullmatch(name)
                  and not is_sensitive_name(name) else ""),
            label=sanitize_output_text(label), visible=row[6],
        ))
    return tuple(fields)


_LOGIN_SELECTOR_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,63}\Z")


def _visible_login_form(page: Any, display_url: str) -> LoginFormSnapshot | None:
    """Observe one stable form without reading input values or submitting it."""
    rows = page.evaluate(
        """() => Array.from(document.forms).slice(0, 8).map(form => ({
          method: (form.getAttribute('method') || '').slice(0, 16),
          action: (form.getAttribute('action') || '').slice(0, 256),
          controls: Array.from(form.querySelectorAll('input,button')).slice(0, 32)
            .map(el => ({
              tag: el.tagName.toLowerCase(),
              type: (el.getAttribute('type') || '').toLowerCase().slice(0, 24),
              id: (el.getAttribute('id') || '').slice(0, 80),
              name: (el.getAttribute('name') || '').slice(0, 80),
              visible: el.getClientRects().length > 0 &&
                getComputedStyle(el).visibility === 'visible' &&
                getComputedStyle(el).display !== 'none',
              enabled: !el.disabled
            }))
        }))""",
    )
    if not isinstance(rows, list) or len(rows) > 8:
        raise ValueError("invalid login form snapshot")

    def select(control: dict[str, Any], *, allow_disabled: bool = False) -> str | None:
        tag, kind = control["tag"], control["type"]
        candidates = [
            f'{tag}[{attribute}="{control[attribute]}"]'
            for attribute in ("id", "name")
            if _LOGIN_SELECTOR_NAME.fullmatch(control[attribute]) is not None
        ]
        if tag == "input" and kind in {"password", "text", "email", "submit"}:
            candidates.append(f'input[type="{kind}"]')
        elif tag == "input" and kind == "":
            candidates.append("input:not([type])")
        elif tag == "button" and kind == "submit":
            candidates.append('button[type="submit"]')
        elif tag == "button" and kind == "":
            candidates.append("button:not([type])")
        for candidate in candidates:
            locator = page.locator(candidate)
            if (
                locator.count() == 1 and locator.is_visible()
                and (allow_disabled or locator.is_enabled())
            ):
                return candidate
        return None

    forms: list[LoginFormSnapshot] = []
    for row in rows:
        if (
            not isinstance(row, dict) or set(row) != {"method", "action", "controls"}
            or not isinstance(row["method"], str)
            or not isinstance(row["action"], str)
            or not isinstance(row["controls"], list)
            or len(row["controls"]) > 32
        ):
            raise ValueError("invalid login form snapshot")
        controls = row["controls"]
        if any(
            not isinstance(item, dict)
            or set(item) != {"tag", "type", "id", "name", "visible", "enabled"}
            or any(not isinstance(item[name], str) or len(item[name]) > 80
                   for name in ("tag", "type", "id", "name"))
            or item["tag"] not in {"input", "button"}
            or re.fullmatch(r"[a-z0-9_-]{0,24}", item["type"]) is None
            or type(item["visible"]) is not bool
            or type(item["enabled"]) is not bool
            for item in controls
        ):
            raise ValueError("invalid login form control")
        passwords = [item for item in controls if item["visible"] and item["enabled"]
                     and item["tag"] == "input" and item["type"] == "password"]
        users = [item for item in controls if item["visible"] and item["enabled"]
                 and item["tag"] == "input" and item["type"] in {"", "text", "email"}]
        submits = [item for item in controls if item["visible"] and (
            (item["tag"] == "button" and item["type"] in {"", "submit"})
            or (item["tag"] == "input" and item["type"] == "submit")
        )]
        if len(passwords) != 1 or len(users) != 1 or len(submits) != 1:
            continue
        selectors = (
            select(users[0]), select(passwords[0]),
            select(submits[0], allow_disabled=True),
        )
        if any(selector is None for selector in selectors) or len(set(selectors)) != 3:
            continue
        post_url = ""
        if row["method"].upper() == "POST" and row["action"]:
            try:
                candidate = urljoin(display_url, row["action"])
                parts = urlsplit(candidate)
                if (
                    parts.scheme == "https" and _origin(candidate) == _origin(display_url)
                    and parts.username is None and parts.password is None
                    and parts.path.startswith("/") and not parts.query and not parts.fragment
                    and mask_url(candidate) == candidate
                    and not any(char in candidate for char in "*\\;%")
                    and candidate == f"{parts.scheme}://{parts.netloc}{parts.path}"
                ):
                    post_url = candidate
            except ValueError:
                pass
        forms.append(LoginFormSnapshot(*selectors, post_url))
    return forms[0] if len(forms) == 1 else None


def _safe_visible_hash_link(display_url: str, href: object) -> bool:
    """Accept only a queryless hash route on the observed page's exact GET path."""
    if not isinstance(href, str) or not 1 <= len(href) <= 2048:
        return False
    if any(ord(char) <= 32 or ord(char) == 127 for char in href):
        return False
    try:
        page, link = urlsplit(display_url), urlsplit(href)
        route = link.fragment
        plain_url = urlunsplit((link.scheme, link.netloc, link.path or "/", "", ""))
        return (
            _origin(display_url) is not None
            and _origin(display_url) == _origin(href)
            and link.username is None and link.password is None
            and not link.query
            and (page.path or "/") == (link.path or "/")
            and href == plain_url + "#" + route
            and route.startswith("/")
            and not any(char in route for char in "\\%#;?")
            and all(segment not in {".", ".."} and not is_sensitive_name(segment)
                    for segment in route.split("/") if segment)
            and mask_url(href) == href
        )
    except ValueError:
        return False


def _visible_hash_links(page: Any, display_url: str) -> tuple[str, ...]:
    """Collect bounded visible anchor targets; never read text or follow links."""
    hrefs = page.evaluate(
        """() => Array.from(document.querySelectorAll('a[href]'))
          .filter(el => el.getClientRects().length > 0 &&
            getComputedStyle(el).visibility === 'visible' &&
            !el.closest('[hidden],[aria-hidden="true"]'))
          .slice(0, 128).map(el => el.href.slice(0, 2049))"""
    )
    if not isinstance(hrefs, list):
        raise ValueError("invalid visible link snapshot")
    links: list[str] = []
    for href in hrefs:
        if _safe_visible_hash_link(display_url, href) and href not in links:
            links.append(href)
            if len(links) == 24:
                break
    return tuple(links)


def _visible_element(page: Any, selector: str, index: int) -> Any:
    handle = page.evaluate_handle(
        """([selector, index]) => Array.from(document.querySelectorAll(selector))
          .filter(el => el.getClientRects().length > 0 &&
            getComputedStyle(el).visibility !== 'hidden' && !el.disabled)[index] || null""",
        [selector, index],
    ).as_element()
    if handle is None:
        raise ValueError("observed browser control disappeared")
    return handle


def _safe_local_input_value(field: Any, marker: str) -> str | None:
    """Read a bounded ordinary text input so it can be restored exactly."""
    row = field.evaluate(
        """el => ({tag: el.tagName, type: (el.type || '').toLowerCase(),
          value: el.value, name: el.name || '', autocomplete: el.autocomplete || '',
          readOnly: !!el.readOnly, maxLength: el.maxLength})"""
    )
    if not isinstance(row, dict):
        return None
    value = row.get("value")
    if (
        row.get("tag") not in {"INPUT", "TEXTAREA"}
        or row.get("type") not in {"text", "search", "textarea"}
        or row.get("readOnly") is not False
        or not isinstance(value, str) or len(value) > 120
        or mask_text(value) != value
        or not isinstance(row.get("name"), str)
        or is_sensitive_name(row["name"])
        or not isinstance(row.get("autocomplete"), str)
        or is_sensitive_name(row["autocomplete"])
        or type(row.get("maxLength")) is not int
        or (0 <= row["maxLength"] < len(marker))
    ):
        return None
    return value


def _observe_local_input_link_changes(
    page: Any,
    display_url: str,
    inputs: tuple[tuple[str, str, str], ...],
    initial_links: tuple[DocumentLink, ...],
    counts: dict[str, int],
    local_change_window: dict[str, bool],
) -> tuple[InputLinkChange, ...]:
    """Edit up to four visible inputs while routing every new request to abort."""
    if not initial_links or not 1 <= len(inputs) <= 4 or len(initial_links) >= 24:
        return ()
    if _visible_controls(page)[0] != inputs or (
        collect_visible_document_links(page, display_url) != initial_links
    ):
        return ()
    changes: list[InputLinkChange] = []
    local_change_window["active"] = True
    for index, (signature, _kind, _label) in enumerate(inputs):
        marker = "XSSLINK_" + uuid4().hex[:12]
        field = _visible_element(page, _VISIBLE_INPUT_SELECTOR, index)
        original = _safe_local_input_value(field, marker)
        if original is None or original == marker:
            continue
        before = collect_visible_document_links(page, display_url)
        if before != initial_links:
            return ()
        prior_requests = counts["seen"]
        try:
            field.fill(marker)
            page.wait_for_timeout(150)
            after = collect_visible_document_links(page, display_url)
            stable_route = page.url == display_url
        finally:
            field.fill(original)
            page.wait_for_timeout(150)
        if (
            page.url != display_url or counts["seen"] != prior_requests
            or collect_visible_document_links(page, display_url) != before
        ):
            return ()
        changes.extend(correlate_input_link_changes(
            before, after,
            input_index=index, input_signature=signature, marker=marker,
            network_requests_during_change=counts["seen"] - prior_requests,
            display_url_unchanged=stable_route,
        ))
    return tuple(changes[:4])


class NetworkRequestBudgetExceeded(RuntimeError):
    """An outbound browser request was denied by the shared network budget."""

    reason_code = "XSS_NETWORK_REQUEST_BUDGET_EXHAUSTED"

    def __init__(self, budget: NetworkRequestBudget) -> None:
        snapshot = budget.snapshot()
        self.limit = snapshot["limit"]
        self.used = snapshot["used"]
        self.denied = snapshot["denied"]
        super().__init__("browser network request budget exhausted")


def _safe_primitive(value: Any) -> str | int | float | bool | None:
    if value is None or isinstance(value, bool | int | float):
        return value
    if isinstance(value, str):
        return value[:80] if len(value) <= 80 else _NON_PRIMITIVE
    return _NON_PRIMITIVE


def _expected_tag(value: str, probe_id: str) -> str | None:
    match = re.search(r"<([A-Za-z][A-Za-z0-9-]{0,31})\b", value)
    if match is None:
        return None
    tag = match.group(1).lower()
    # In media-source variants the handler belongs to <source>, not the
    # wrapping <audio>/<video> element.
    if tag in {"audio", "video"} and any(
        probe_id in source.group(0)
        for source in re.finditer(r"<source\b[^<>]*>", value, flags=re.IGNORECASE)
    ):
        return "source"
    return tag


def _redacted_url(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


STATIC_ASSET_SUFFIXES = frozenset(
    {
        ".css", ".gif", ".ico", ".jpeg", ".jpg", ".js", ".mjs",
        ".otf", ".png", ".svg", ".ttf", ".webp", ".woff", ".woff2",
    }
)


def normalize_external_static_origin(value: str) -> str:
    """Accept one exact HTTPS DNS origin without userinfo, path, or query."""
    if not isinstance(value, str) or value != value.strip() or len(value) > 253:
        raise ValueError("external static origin must be an exact HTTPS origin")
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError as exc:
        raise ValueError("external static origin must be an exact HTTPS origin") from exc
    host = parts.hostname or ""
    labels = host.split(".")
    if (
        parts.scheme != "https"
        or not host
        or len(labels) < 2
        or any(
            not 1 <= len(label) <= 63
            or re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label)
            is None
            for label in labels
        )
        or parts.username is not None
        or parts.password is not None
        or parts.path
        or parts.query
        or parts.fragment
        or port not in {None, 443}
    ):
        raise ValueError("external static origin must be an exact HTTPS origin")
    return f"https://{host.lower()}"


def _external_request_headers(
    headers: Mapping[str, str], auth_header_names: frozenset[str] = frozenset()
) -> dict[str, str]:
    """Never forward session headers or the target URL as a third-party Referer."""
    return {
        name: value
        for name, value in headers.items()
        if not is_sensitive_name(name)
        and name.lower() not in auth_header_names
        and name.lower() != "referer"
    }


def _diagnostic_path(url: str, display_origin: tuple[str, str, int]) -> str:
    """Keep useful static paths without leaking URL queries or opaque path tokens."""
    try:
        parts = urlsplit(url)
        if _origin(url) != display_origin:
            return "[other-origin]"
        path = parts.path or "/"
        extension = path.rsplit(".", 1)[-1].lower() if "." in path else ""
        if f".{extension}" not in STATIC_ASSET_SUFFIXES:
            return "[redacted-path]"
        segments = []
        for segment in path.split("/"):
            if (
                len(segment) > 48
                or not re.fullmatch(r"[A-Za-z0-9._~-]*", segment)
                or re.fullmatch(r"[0-9a-fA-F]{16,}", segment)
                or re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}", segment)
                or re.fullmatch(r"[0-9]{7,}", segment)
            ):
                segments.append("[redacted]")
            else:
                segments.append(segment)
        safe = "/".join(segments)
        return safe[:160] if len(safe) <= 160 else "[long-path]"
    except ValueError:
        return "[invalid-url]"


def _url_contains_probe(url: str, probe_id: str) -> bool:
    """Do not confuse URL reflection with the stored value under observation."""
    decoded = url
    for _ in range(5):
        if probe_id in decoded:
            return True
        next_value = unquote(decoded)
        if next_value == decoded:
            break
        decoded = next_value
    return probe_id in decoded


def _browser_request_allowed(
    request: BrowserObservationRequest,
    target: str,
    method: str,
    display_origin: tuple[str, str, int],
    resource_type: str = "other",
) -> bool:
    return _browser_block_reason(
        request, target, method, display_origin, resource_type
    ) is None


def _versioned_font_request_allowed(
    request: BrowserObservationRequest,
    target: str,
    method: str,
    resource_type: str,
) -> bool:
    """Accept only an exact operator-listed static font version URL."""
    if method != "GET" or resource_type != "font":
        return False
    parts = urlsplit(target)
    return (
        parts.path in request.policy.allowed_url_paths
        and Path(parts.path).suffix.lower() in {".woff", ".woff2", ".ttf"}
        and parts.fragment == ""
        and parts.username is None
        and parts.password is None
        and re.fullmatch(r"v=[0-9]+(?:\.[0-9]+){0,3}", parts.query) is not None
        and f"{parts.path}?{parts.query}" in request.versioned_font_paths
        and request.policy.url_scope_error("url", target) is None
    )


def _local_signer_status_allowed(
    request: BrowserObservationRequest,
    target: str,
    method: str,
    resource_type: str,
) -> bool:
    """Confine the optional local helper to one status URL and one nonce field."""
    if request.local_signer_status is not True or resource_type not in {"fetch", "xhr"}:
        return False
    if method not in {"GET", "OPTIONS"}:
        return False
    try:
        parts = urlsplit(target)
        return (
            parts.scheme == "http"
            and parts.netloc == "127.0.0.1:18443"
            and parts.path == "/status"
            and parts.fragment == ""
            and parts.username is None
            and parts.password is None
            and re.fullmatch(r"nonce=[A-Za-z0-9_-]{16,128}", parts.query) is not None
        )
    except ValueError:
        return False


def _approved_query_request(request: BrowserObservationRequest, target: str) -> bool:
    """Reject ambiguous query syntax and every undeclared parameter name."""
    parts = urlsplit(target)
    approved = next(
        (names for path, names in request.repeat_safe_query_rules if path == parts.path),
        None,
    )
    if not approved or len(parts.query) > 512 or ";" in parts.query:
        return False
    if not parts.query:
        return True
    seen: set[str] = set()
    for item in parts.query.split("&"):
        name = item.split("=", 1)[0]
        if (
            re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", name) is None
            or name not in approved or name in seen
        ):
            return False
        seen.add(name)
    return True


# Fixed reason codes the observer records for a blocked browser request. Scope
# reasons come from _browser_block_reason; the others are limits or failures after
# a scope decision (an approved GET whose own fetch redirected or failed).
BROWSER_SCOPE_BLOCK_REASONS = frozenset({
    "other_origin", "path_not_allowed", "query_not_allowed", "invalid_url",
    "non_read_method",
})
BROWSER_BLOCK_REASONS = BROWSER_SCOPE_BLOCK_REASONS | frozenset({
    "request_limit", "network_budget_exhausted", "local_signer_limit",
    "post_replay_limit", "local_input_network", "local_login_reveal_network",
    "browser_get_redirect", "browser_get_network_error", "websocket",
})
BROWSER_BLOCKED_RESOURCE_TYPES = frozenset({
    "document", "stylesheet", "script", "image", "font", "xhr", "fetch", "media",
    "other", "manifest", "websocket",
})


def _api_query_mismatch_request(
    expected_api_url: str, url: str, method: str, resource_type: str,
) -> bool:
    """A fetch/xhr GET to the expected API's scheme, host and path with another query.

    Same request filter as the api_blocked_reason_counts recorder: an image,
    script, stylesheet or navigation GET to the same path is not the SPA's API
    request, so it never explains a missing API GET.
    """
    if method != "GET" or resource_type not in {"fetch", "xhr"} or url == expected_api_url:
        return False
    try:
        parts, expected = urlsplit(url), urlsplit(expected_api_url)
    except ValueError:
        return False
    return (parts.scheme, parts.netloc, parts.path) == (
        expected.scheme, expected.netloc, expected.path,
    )


def _approved_api_get_request(
    request: BrowserObservationRequest, target: str, method: str, resource_type: str,
) -> bool:
    """Accept only the one capability-approved API GET of an API/SPA interaction."""
    return (
        request.interaction_input_index is not None
        and bool(request.approved_api_get_url)
        and target == request.approved_api_get_url == request.expected_api_url
        and method == "GET"
        and resource_type in {"fetch", "xhr"}
    )


def _browser_block_reason(
    request: BrowserObservationRequest,
    target: str,
    method: str,
    display_origin: tuple[str, str, int],
    resource_type: str = "other",
) -> str | None:
    method = method.upper()
    if method not in _READ_METHODS:
        return "non_read_method"
    try:
        target_origin = _origin(target)
        if target_origin != display_origin:
            if (
                display_origin[0] == "https"
                and _local_signer_status_allowed(request, target, method, resource_type)
            ):
                return None
            if (
                method == "GET"
                and resource_type in {"stylesheet", "font"}
                and not request.require_queryless_subrequests
                and 0 < len(request.external_static_origins) <= 4
                and target_origin
                in {
                    _origin(normalize_external_static_origin(origin))
                    for origin in request.external_static_origins
                }
            ):
                return None
            return "other_origin"
        if request.exact_display_or_queryless_get:
            parts = urlsplit(target)
            if url_path_is_ambiguous(parts.path):
                return "path_not_allowed"
            if method != "GET" or (
                (parts.query or parts.fragment)
                and not _versioned_font_request_allowed(request, target, method, resource_type)
                and not (not parts.fragment and _approved_query_request(request, target))
                and not _approved_api_get_request(request, target, method, resource_type)
            ):
                return "query_not_allowed"
        if request.policy.url_scope_error("url", target) is not None:
            parts = urlsplit(target)
            if any(path == parts.path for path, _ in request.repeat_safe_query_rules):
                if (
                    method == "GET"
                    and not parts.fragment
                    and parts.username is None
                    and parts.password is None
                    and _approved_query_request(request, target)
                ):
                    return None
                return "query_not_allowed"
            if parts.path in request.repeat_safe_read_paths:
                if (
                    method == "GET"
                    and not parts.query
                    and not parts.fragment
                    and parts.username is None
                    and parts.password is None
                ):
                    return None
                return "query_not_allowed"
            return "path_not_allowed"
    except ValueError:
        return "invalid_url"
    if request.require_queryless_subrequests and (
        method != "GET" or (target != request.display_url and urlsplit(target).query)
    ):
        return "query_not_allowed"
    return None


def _browser_route_block_reason(
    request: BrowserObservationRequest,
    target: str,
    method: str,
    display_origin: tuple[str, str, int],
    resource_type: str,
    requests_seen: int,
) -> str | None:
    """Reserve one actual send only after the browser and scope limits pass."""
    if requests_seen > request.max_requests:
        return "request_limit"
    reason = _browser_block_reason(
        request, target, method, display_origin, resource_type
    )
    if reason is not None:
        return reason
    if request.network_budget is not None and not request.network_budget.reserve("browser"):
        return "network_budget_exhausted"
    return None


def _result_valid(result: BrowserObservationResult, max_requests: int) -> bool:
    if result.observation_complete is not True or result.render_mode not in {
        "html",
        "text",
        "undetermined",
    }:
        return False
    if result.admin_action:
        if (
            result.admin_action not in {"click_payload", "ctrl_z", "attachment_preview"}
            or type(result.admin_action_completed) is not bool
            or type(result.admin_probe_before_action) is not bool
        ):
            return False
    elif result.admin_action_completed or result.admin_probe_before_action is not None:
        return False
    minimum_requests = (
        1 if result.navigation_method == "POST" or result.reveal_button_clicked else 2
    )
    if (
        type(result.requests_seen) is not int
        or not minimum_requests <= result.requests_seen <= max_requests
    ):
        return False
    if result.navigation_method == "POST":
        if (
            type(result.navigation_post_count) is not int
            or result.navigation_post_count != 1
            or not isinstance(result.navigation_post_body_sha256, str)
            or re.fullmatch(r"[0-9a-f]{64}", result.navigation_post_body_sha256) is None
            or not isinstance(result.navigation_response_body_sha256, str)
            or re.fullmatch(r"[0-9a-f]{64}", result.navigation_response_body_sha256)
            is None
            or result.reproduced_after_reload is not False
            or result.probe_after_reload is not None
        ):
            return False
    elif (
        result.navigation_method != "GET"
        or result.navigation_post_count != 0
        or result.navigation_post_body_sha256
        or result.navigation_response_body_sha256
    ):
        return False
    if type(result.blocked_requests) is not int or result.blocked_requests != 0:
        return False
    if (
        not isinstance(result.blocked_request_paths, tuple)
        or len(result.blocked_request_paths) > 12
        or any(
            not isinstance(path, str) or len(path) > 160 or "?" in path or "#" in path
            for path in result.blocked_request_paths
        )
    ):
        return False
    if (
        not isinstance(result.visible_links, tuple)
        or len(result.visible_links) > 24
        or any(not isinstance(link, str) or len(link) > 2048
               for link in result.visible_links)
    ):
        return False
    if (
        (result.visible_login_form is not None
         and not isinstance(result.visible_login_form, LoginFormSnapshot))
        or type(result.login_form_stable_after_reload) is not bool
        or (result.login_form_stable_after_reload and result.visible_login_form is None)
        or type(result.reveal_button_clicked) is not bool
        or not isinstance(result.reveal_button_selector, str)
        or len(result.reveal_button_selector) > 200
        or (result.reveal_button_clicked != bool(result.reveal_button_selector))
    ):
        return False
    if (
        not isinstance(result.visible_button_roles, tuple)
        or (result.visible_button_roles and (
            len(result.visible_button_roles) != len(result.visible_buttons)
            or any(role not in {"", "tab"} for role in result.visible_button_roles)
        ))
    ):
        return False
    if (
        not isinstance(result.visible_form_fields, tuple)
        or len(result.visible_form_fields) > 24
        or any(
            not isinstance(item, FormFieldSnapshot)
            or not 0 <= item.form_index < 4
            or item.tag not in {"input", "textarea", "select"}
            or item.kind in {"password", "hidden"}
            or any(len(value) > 80 for value in (
                item.kind, item.element_id, item.name, item.label,
            ))
            or type(item.visible) is not bool
            for item in result.visible_form_fields
        )
    ):
        return False
    if (
        not isinstance(result.visible_document_links, tuple)
        or len(result.visible_document_links) > 24
        or any(not isinstance(link, DocumentLink) for link in result.visible_document_links)
    ):
        return False
    if (
        not isinstance(result.visible_document_input_changes, tuple)
        or len(result.visible_document_input_changes) > 4
        or any(
            not isinstance(change, InputLinkChange)
            for change in result.visible_document_input_changes
        )
    ):
        return False
    if (
        type(result.observation_window_ms) is not int
        or result.observation_window_ms < _MIN_OBSERVATION_WINDOW_MS
        or result.observation_window_ms > 10000
    ):
        return False
    if any(
        type(value) is not bool
        for value in (
            result.literal_value_visible,
            result.dom_element_created,
            result.probe_executed,
            result.reproduced_after_reload,
        )
    ):
        return False
    for value in (
        result.probe_before_render,
        result.probe_after_render,
        result.probe_after_reload,
    ):
        if not (
            value is None
            or type(value) in {str, int, float, bool}
            and (not isinstance(value, str) or len(value) <= 80)
            and (not isinstance(value, float) or math.isfinite(value))
        ):
            return False
    return True


_POST_NAVIGATION_HEADERS = frozenset(
    {"x-csrf-token", "x-xsrf-token", "x-requested-with"}
)


def _post_navigation_payload(request: BrowserObservationRequest) -> bytes | None:
    """Validate a single, approved form POST before opening a browser."""
    if request.request_method == "GET":
        if (
            request.request_body is not None
            or request.request_content_type is not None
            or request.post_replay_approval_ref
            or request.navigation_headers
        ):
            raise ValueError("GET browser observation cannot carry POST replay data")
        return None
    if request.request_method != "POST":
        raise ValueError("only GET or an approved form POST can be observed")
    if (
        not isinstance(request.post_replay_approval_ref, str)
        or re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", request.post_replay_approval_ref)
        is None
    ):
        raise ValueError("browser POST replay requires a separate approval reference")
    if (
        not isinstance(request.request_content_type, str)
        or re.fullmatch(
            r"application/x-www-form-urlencoded(?:;\s*charset=utf-8)?",
            request.request_content_type,
            flags=re.IGNORECASE,
        ) is None
    ):
        raise ValueError("only form-urlencoded POST documents can be observed")
    if not isinstance(request.request_body, str):
        raise ValueError("browser POST replay requires an exact request body")
    try:
        body = request.request_body.encode("utf-8")
    except UnicodeError as exc:
        raise ValueError("browser POST body must be UTF-8") from exc
    if not 1 <= len(body) <= 16_384 or b"\x00" in body:
        raise ValueError("browser POST body exceeds the supported form bounds")
    if any(char in request.request_body for char in "\r\n"):
        raise ValueError("browser POST body must be URL encoded")
    if (
        not isinstance(request.navigation_headers, Mapping)
        or len(request.navigation_headers) > 3
        or any(
            not isinstance(name, str)
            or name.lower() not in _POST_NAVIGATION_HEADERS
            or not isinstance(value, str)
            or not 1 <= len(value) <= 2048
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
            for name, value in request.navigation_headers.items()
        )
    ):
        raise ValueError("unsupported browser POST navigation headers")
    parts = urlsplit(request.display_url)
    if parts.fragment or parts.username is not None or parts.password is not None:
        raise ValueError("browser POST URL must be an exact HTTP target")
    return body


def _approved_post_document(
    request: BrowserObservationRequest,
    *,
    target: str,
    method: str,
    resource_type: str,
    is_navigation: bool,
    is_main_frame: bool,
    sent_count: int,
) -> bool:
    return (
        request.request_method == "POST"
        and bool(request.post_replay_approval_ref)
        and method == "POST"
        and resource_type == "document"
        and target == request.display_url
        and is_navigation
        and is_main_frame
        and sent_count == 0
    )


def _spa_bootstrap_script(request: BrowserObservationRequest) -> str:
    """Restore only a verified Bearer and principal into the target top frame."""
    fields = (request.spa_storage_key, request.spa_token_field, request.spa_user_id)
    if not any(fields):
        return ""
    authorizations = [value for name, value in request.auth_headers.items()
                      if name.lower() == "authorization"]
    try:
        user_valid = str(UUID(request.spa_user_id)) == request.spa_user_id
        origin = canonical_http_origin(request.display_url)
        parts = urlsplit(request.display_url)
        transport_safe = parts.scheme == "https" or parts.hostname in {
            "127.0.0.1", "localhost", "::1",
        }
    except (TypeError, ValueError, AttributeError):
        user_valid, origin, transport_safe = False, "", False
    if (
        not all(fields) or not request.inspect_visible_controls
        or request.request_method != "GET" or request.admin_action
        or request.interaction_input_index is not None
        or re.fullmatch(r"[A-Za-z0-9._-]{1,100}", request.spa_storage_key) is None
        or re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]{0,63}", request.spa_token_field) is None
        or not user_valid or not transport_safe or len(authorizations) != 1
        or re.fullmatch(r"Bearer [A-Za-z0-9._~+/=-]{8,4096}", authorizations[0]) is None
        or request.auth_cookies
    ):
        raise ValueError("verified SPA browser bootstrap is unavailable")
    token = authorizations[0][7:]
    return (
        "(() => {"
        f"if (window !== window.top || location.origin !== {json.dumps(origin)}) return;"
        "try { const pair = Object.create(null);"
        f"pair[{json.dumps(request.spa_token_field)}] = {json.dumps(token)};"
        f"pair.user = {{id:{json.dumps(request.spa_user_id)}}};"
        f"sessionStorage.setItem({json.dumps(request.spa_storage_key)},"
        "JSON.stringify(pair)); } catch (_) {}"
        "})();"
    )


def playwright_browser_observer(request: BrowserObservationRequest) -> BrowserObservationResult:
    """Observe GET twice, or one separately approved form POST navigation.

    All browser requests are routed through the same host/path policy. Service workers
    are blocked because their requests can bypass Playwright routing. The POST's real
    server response is observed at its target origin; the launcher is an inert,
    locally fulfilled document at that origin and is never treated as evidence.
    The POST fetch disables automatic redirects before fulfilling the browser's
    navigation with the unmodified server response. Any browser follow-up POST
    is blocked by the one-request limit.
    """
    if request.timeout_s < 5:
        raise ValueError("browser observation needs at least 5 seconds")
    spa_bootstrap = _spa_bootstrap_script(request)
    interactive = request.interaction_input_index is not None
    revealing = request.reveal_button_index is not None
    if interactive and (
        request.inspect_visible_controls
        or request.request_method != "GET"
        or type(request.interaction_input_index) is not int
        or type(request.interaction_button_index) is not int
        or not 0 <= request.interaction_input_index < 24
        or not 0 <= request.interaction_button_index < 24
        or re.fullmatch(r"[0-9a-f]{64}", request.interaction_input_signature) is None
        or re.fullmatch(r"[0-9a-f]{64}", request.interaction_button_signature) is None
        or not request.expected_api_url
        or _origin(request.expected_api_url) != _origin(request.display_url)
        or urlsplit(request.expected_api_url).fragment
        or (
            request.approved_api_get_url
            and request.approved_api_get_url != request.expected_api_url
        )
    ):
        raise ValueError("API display interaction needs one observed read-only control pair")
    if not interactive and (
        request.interaction_button_index is not None
        or request.interaction_input_signature
        or request.interaction_button_signature
        or request.expected_api_url
        or request.approved_api_get_url
    ):
        raise ValueError("API display interaction is incomplete")
    post_body = _post_navigation_payload(request)
    if revealing and (
        not request.inspect_visible_controls or not request.inspect_login_form
        or interactive or post_body is not None or request.admin_action
        or type(request.reveal_button_index) is not int
        or not 0 <= request.reveal_button_index < 24
        or re.fullmatch(r"[0-9a-f]{64}", request.reveal_button_signature) is None
    ):
        raise ValueError("local login reveal needs one observed tab button")
    if not revealing and request.reveal_button_signature:
        raise ValueError("local login reveal button is incomplete")
    if request.inspect_login_form and (
        not request.inspect_visible_controls or interactive or post_body is not None
        or request.admin_action
    ):
        raise ValueError("login form inspection must be passive GET")
    if request.admin_action:
        if (
            request.admin_action not in {"click_payload", "ctrl_z", "attachment_preview"}
            or interactive or post_body is not None or request.inspect_visible_controls
            or (request.admin_action == "click_payload" and request.admin_action_selector)
            or (request.admin_action != "click_payload" and not request.admin_action_selector)
        ):
            raise ValueError("administrator interaction is incomplete")
    elif request.admin_action_selector:
        raise ValueError("administrator selector requires an action")
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise RuntimeError("Playwright is not installed; browser observation unavailable") from exc

    display_origin = _origin(request.display_url)
    if (
        display_origin is None
        or request.policy.url_scope_error("display_url", request.display_url) is not None
    ):
        raise ValueError("display URL outside browser scope")
    if len(request.external_static_origins) > 4 or any(
        normalize_external_static_origin(origin) != origin
        for origin in request.external_static_origins
    ):
        raise ValueError("external static origins must be exact HTTPS origins")
    same_origin_auth_headers = {
        name: value for name, value in request.auth_headers.items()
        if name.lower() != "cookie"
        # The SPA restores its Bearer in same-origin sessionStorage. Its app
        # decides which API requests need that header.
        and (not spa_bootstrap or name.lower() != "authorization")
    }
    cookie_values = [
        value for name, value in request.auth_headers.items() if name.lower() == "cookie"
    ]
    tag = (
        "img" if request.admin_action == "attachment_preview"
        else _expected_tag(request.observed_value, request.probe_id)
    )
    snapshot_name = "__harness_before_" + uuid4().hex
    execution_time_name = "__harness_execution_at_" + uuid4().hex
    init_script = spa_bootstrap + (
        f"window[{json.dumps(snapshot_name)}] = "
        f"window[{json.dumps(request.probe_id)}] === undefined ? "
        f"{json.dumps(_ABSENT)} : window[{json.dumps(request.probe_id)}];"
    )
    if interactive:
        init_script += (
            f"window[{json.dumps(execution_time_name)}]=null;"
            "{let firstValue;"
            f"Object.defineProperty(window,{json.dumps(request.probe_id)},{{"
            "configurable:true,get(){return firstValue;},set(value){"
            f"if(window[{json.dumps(execution_time_name)}]===null)"
            f"window[{json.dumps(execution_time_name)}]=performance.now();"
            "firstValue=value;}});}"
        )
    counts = {"seen": 0, "blocked": 0}
    api_blocked_reasons: dict[str, int] = {}
    # Same-path, different-query GETs after the click: [first load, reload].
    api_query_mismatches = [0, 0]
    api_phase = {"reload": 0}

    def record_api_block(target: str, method: str, resource_type: str, reason: str) -> None:
        # Only the natural API GET itself is the verifier's evidence. A navigation,
        # script or non-GET request to the same URL is a different request.
        if (
            interactive
            and target == request.expected_api_url
            and method.upper() == "GET"
            and resource_type in {"fetch", "xhr"}
        ):
            api_blocked_reasons[reason] = api_blocked_reasons.get(reason, 0) + 1

    local_change_window = {"active": False}
    local_reveal_window = {"active": False}
    local_status = {"sent": 0, "pending": 0, "error": ""}
    post_sent = {"count": 0}
    post_response_digest = {"value": ""}
    bootstrap = {"pending": post_body is not None}
    budget_denied_before = request.network_budget.denied if request.network_budget else 0
    blocked_reasons: dict[str, int] = {}
    blocked_types: dict[str, int] = {}
    blocked_origins: list[str] = []
    blocked_paths: list[str] = []
    recovery_static_paths: list[str] = []
    recovery_versioned_font_paths: list[str] = []
    recovery_external_static_urls: list[str] = []
    blocked_font_url_hashes: list[str] = []
    visible_inputs: tuple[tuple[str, str, str], ...] = ()
    visible_buttons: tuple[tuple[str, str, str], ...] = ()
    visible_button_roles: tuple[str, ...] = ()
    visible_form_fields: tuple[FormFieldSnapshot, ...] = ()
    visible_login_form: LoginFormSnapshot | None = None
    login_form_stable_after_reload = False
    reveal_button_clicked = False
    reveal_button_selector = ""
    visible_links: tuple[str, ...] = ()
    visible_document_links: tuple[DocumentLink, ...] = ()
    visible_document_input_changes: tuple[InputLinkChange, ...] = ()
    api_observations: list[tuple[int, int, str]] = []
    api_execution_boundaries: list[tuple[bool, bool]] = []
    observation_window_ms = min(
        _DEFAULT_OBSERVATION_WINDOW_MS,
        max(_MIN_OBSERVATION_WINDOW_MS, int(request.timeout_s * 100)),
    )
    navigation_timeout_ms = max(
        1000,
        int((request.timeout_s * 1000 - 2 * observation_window_ms - 2000) / 2),
    )

    with sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(headless=True, channel="chrome")
        except Exception as chrome_error:
            if not Path(playwright.chromium.executable_path).exists():
                raise RuntimeError("Chrome or Playwright Chromium unavailable") from chrome_error
            browser = playwright.chromium.launch(headless=True)
        try:
            context = browser.new_context(
                service_workers="block",
            )
            if request.auth_cookies:
                context.add_cookies(list(request.auth_cookies))
            elif cookie_values:
                cookies = SimpleCookie()
                for value in cookie_values:
                    cookies.load(value)
                origin = urlsplit(request.display_url)
                context.add_cookies(
                    [
                        {
                            "name": name,
                            "value": morsel.value,
                            "url": f"{origin.scheme}://{origin.netloc}/",
                        }
                        for name, morsel in cookies.items()
                    ]
                )

            def route_request(route: Any) -> None:
                target = route.request.url
                method = route.request.method
                resource_type = route.request.resource_type
                if (
                    bootstrap["pending"]
                    and method == "GET"
                    and resource_type == "document"
                    and target == request.display_url
                    and route.request.is_navigation_request()
                ):
                    bootstrap["pending"] = False
                    route.fulfill(
                        status=200,
                        content_type="text/html; charset=utf-8",
                        body="<!doctype html><html><body></body></html>",
                    )
                    return
                counts["seen"] += 1
                if local_change_window["active"] or local_reveal_window["active"]:
                    counts["blocked"] += 1
                    reason = (
                        "local_login_reveal_network"
                        if local_reveal_window["active"] else "local_input_network"
                    )
                    blocked_reasons[reason] = blocked_reasons.get(reason, 0) + 1
                    route.abort()
                    return
                approved_post = (
                    post_body is not None
                    and method == "POST"
                    and _approved_post_document(
                        request,
                        target=target,
                        method=method,
                        resource_type=resource_type,
                        is_navigation=route.request.is_navigation_request(),
                        is_main_frame=(
                            route.request.is_navigation_request()
                            and route.request.frame == page.main_frame
                        ),
                        sent_count=post_sent["count"],
                    )
                )
                if (request.auth_cookies or cookie_values) and _origin(target) != display_origin:
                    reason = "other_origin"
                elif method == "POST":
                    if not approved_post:
                        reason = (
                            "post_replay_limit"
                            if post_body is not None and post_sent["count"]
                            else "non_read_method"
                        )
                    elif counts["seen"] > request.max_requests:
                        reason = "request_limit"
                    elif (
                        request.network_budget is not None
                        and not request.network_budget.reserve("browser")
                    ):
                        reason = "network_budget_exhausted"
                    else:
                        reason = None
                else:
                    if (
                        _local_signer_status_allowed(request, target, method, resource_type)
                        and local_status["sent"] >= 16
                    ):
                        reason = "local_signer_limit"
                    else:
                        reason = _browser_route_block_reason(
                            request,
                            target,
                            method,
                            display_origin,
                            resource_type,
                            counts["seen"],
                        )
                if reason is not None:
                    counts["blocked"] += 1
                    blocked_reasons[reason] = blocked_reasons.get(reason, 0) + 1
                    record_api_block(target, method, resource_type, reason)
                    resource_type = route.request.resource_type
                    if resource_type not in {
                        "document", "stylesheet", "script", "image", "font",
                        "xhr", "fetch", "media", "other", "manifest",
                    }:
                        resource_type = "other"
                    blocked_types[resource_type] = blocked_types.get(resource_type, 0) + 1
                    path = _diagnostic_path(target, display_origin)
                    if path not in blocked_paths and len(blocked_paths) < 12:
                        blocked_paths.append(path)
                    if reason == "other_origin" and len(blocked_origins) < 6:
                        parts = urlsplit(target)
                        origin = f"{parts.scheme}://{parts.netloc}"
                        if (
                            parts.scheme in {"http", "https"}
                            and parts.username is None
                            and parts.password is None
                            and re.fullmatch(r"[A-Za-z0-9.:-]{1,200}", parts.netloc)
                            and origin not in blocked_origins
                        ):
                            blocked_origins.append(origin)
                    route.abort()
                else:
                    if approved_post:
                        post_sent["count"] += 1
                        headers = {
                            name: value
                            for name, value in route.request.headers.items()
                            if name.lower() != "content-length"
                        }
                        headers.update(same_origin_auth_headers)
                        headers["content-type"] = request.request_content_type or ""
                        headers.update(request.navigation_headers)
                        server_response = route.fetch(
                            headers=headers,
                            method="POST",
                            post_data=post_body,
                            max_redirects=0,
                            max_retries=0,
                            timeout=max(1000, int(request.timeout_s * 1000 / 2)),
                        )
                        if server_response.url != target:
                            route.abort()
                            raise RuntimeError("browser POST response left the exact target")
                        # Chromium can follow a fulfilled 307/308 POST without
                        # re-entering this route, so never expose a redirect to it.
                        if (
                            not 200 <= server_response.status < 300
                            or not server_response.headers.get("content-type", "")
                            .lower()
                            .startswith("text/html")
                        ):
                            route.abort()
                            raise RuntimeError("browser POST response was not successful HTML")
                        body_bytes = server_response.body()
                        if len(body_bytes) > 1_000_000:
                            route.abort()
                            raise RuntimeError("browser POST response exceeds observation limit")
                        post_response_digest["value"] = hashlib.sha256(
                            body_bytes
                        ).hexdigest()
                        route.fulfill(response=server_response)
                    elif (
                        display_origin[0] == "https"
                        and _origin(target) != display_origin
                        and _local_signer_status_allowed(
                            request, target, method, resource_type,
                        )
                    ):
                        # A browser inside Docker cannot reach the Windows
                        # loopback helper. Fulfill only this exact read-only
                        # request from its validated natural host response.
                        from .local_signer_status import fetch_local_signer_status

                        local_status["sent"] += 1
                        local_status["pending"] += 1
                        try:
                            browser_headers = route.request.headers
                            expected_origin = (
                                f"https://{display_origin[1]}"
                                + (f":{display_origin[2]}" if display_origin[2] != 443 else "")
                            )
                            if browser_headers.get("origin") != expected_origin:
                                raise ValueError("local status browser Origin mismatch")
                            if browser_headers.get("access-control-request-headers"):
                                raise ValueError("local status preflight header request unsupported")
                            pna_value = browser_headers.get(
                                "access-control-request-private-network"
                            )
                            if pna_value not in {None, "true"} or (
                                method != "OPTIONS" and pna_value is not None
                            ) or (
                                method == "OPTIONS"
                                and browser_headers.get("access-control-request-method") != "GET"
                            ):
                                raise ValueError("local status preflight mismatch")
                            nonce = urlsplit(target).query.split("=", 1)[1]
                            status, headers, body = fetch_local_signer_status(
                                nonce, expected_origin, method=method,
                                pna_requested=pna_value == "true",
                            )
                            route.fulfill(status=status, headers=headers, body=body)
                        except (OSError, ValueError) as exc:
                            local_status["error"] = type(exc).__name__
                            route.abort()
                        finally:
                            local_status["pending"] -= 1
                    else:
                        # Playwright routes only the first hop of a redirect. Fetch
                        # exactly that hop ourselves for every approved read,
                        # including registered external CSS/fonts, so a server
                        # redirect cannot send an unapproved browser request.
                        external = _origin(target) != display_origin
                        if external:
                            headers = _external_request_headers(
                                route.request.headers,
                                frozenset(name.lower() for name in request.auth_headers),
                            )
                        else:
                            headers = dict(route.request.headers)
                            headers.update(same_origin_auth_headers)
                        try:
                            server_response = route.fetch(
                                headers=headers,
                                max_redirects=0,
                                max_retries=0,
                                timeout=max(1000, int(request.timeout_s * 1000 / 2)),
                            )
                        except Exception:
                            reason = "browser_get_network_error"
                        else:
                            reason = (
                                "browser_get_redirect"
                                if server_response.url != target
                                or 300 <= server_response.status < 400
                                else None
                            )
                        if reason is not None:
                            counts["blocked"] += 1
                            blocked_reasons[reason] = blocked_reasons.get(reason, 0) + 1
                            # Scope approved this GET; its own fetch redirected or
                            # failed. Record that reason, not a scope block.
                            record_api_block(target, method, resource_type, reason)
                            kind = resource_type if resource_type in {
                                "document", "stylesheet", "script", "image", "font",
                                "xhr", "fetch", "media", "other", "manifest",
                            } else "other"
                            blocked_types[kind] = blocked_types.get(kind, 0) + 1
                            path = _diagnostic_path(target, display_origin)
                            if path not in blocked_paths and len(blocked_paths) < 12:
                                blocked_paths.append(path)
                            route.abort()
                        else:
                            route.fulfill(response=server_response)

            context.route("**/*", route_request)
            if not hasattr(context, "route_web_socket"):
                raise RuntimeError("Playwright WebSocket routing is required")

            # WebSockets can send state-changing messages outside HTTP method guards.
            def block_websocket(websocket: Any) -> None:
                counts["seen"] += 1
                counts["blocked"] += 1
                blocked_reasons["websocket"] = blocked_reasons.get("websocket", 0) + 1
                blocked_types["websocket"] = blocked_types.get("websocket", 0) + 1
                if "[websocket]" not in blocked_paths and len(blocked_paths) < 12:
                    blocked_paths.append("[websocket]")
                websocket.close()

            context.route_web_socket("**/*", block_websocket)
            page = context.new_page()
            page.add_init_script(script=init_script)
            matching_responses: list[Any] = []
            capture_api = {"active": False}
            preinteraction_api = {"count": 0}
            if interactive:

                def collect_api_request(browser_request: Any) -> None:
                    if browser_request.method != "GET":
                        return
                    if browser_request.url == request.expected_api_url:
                        if not capture_api["active"]:
                            preinteraction_api["count"] += 1
                        return
                    if capture_api["active"] and _api_query_mismatch_request(
                        request.expected_api_url, browser_request.url,
                        browser_request.method, browser_request.resource_type,
                    ):
                        # Count only: an SPA that adds, reorders or re-encodes
                        # query fields never matches the exact expected URL.
                        api_query_mismatches[api_phase["reload"]] += 1

                def collect_api_response(response: Any) -> None:
                    if (
                        capture_api["active"]
                        and response.url == request.expected_api_url
                        and response.request.method == "GET"
                    ):
                        matching_responses.append(response)

                page.on("request", collect_api_request)
                page.on("response", collect_api_response)

            def load_and_observe(reload: bool) -> tuple[bool, bool, bool, Any, Any, bool, bool | None]:
                nonlocal visible_inputs, visible_buttons, visible_button_roles
                nonlocal visible_form_fields
                nonlocal visible_links, visible_document_links
                nonlocal visible_login_form, login_form_stable_after_reload
                nonlocal reveal_button_clicked, reveal_button_selector
                admin_action_completed = False
                admin_probe_before_action: bool | None = None
                preinteraction_api["count"] = 0
                api_phase["reload"] = 1 if reload else 0
                if post_body is not None:
                    if reload:
                        raise RuntimeError("browser POST replay cannot be reloaded")
                    launcher = page.goto(
                        request.display_url,
                        wait_until="domcontentloaded",
                        timeout=navigation_timeout_ms,
                    )
                    if launcher is None or not 200 <= launcher.status < 300:
                        raise RuntimeError("browser POST launcher unavailable")
                    with page.expect_navigation(
                        wait_until="domcontentloaded", timeout=navigation_timeout_ms
                    ) as navigation:
                        page.evaluate(
                            """target => {
                              const form = document.createElement('form');
                              form.method = 'POST';
                              form.enctype = 'application/x-www-form-urlencoded';
                              form.action = target;
                              document.body.appendChild(form);
                              form.submit();
                            }""",
                            request.display_url,
                        )
                    response = navigation.value
                else:
                    response = (
                        page.reload(wait_until="domcontentloaded", timeout=navigation_timeout_ms)
                        if reload
                        else page.goto(
                            request.display_url,
                            wait_until="domcontentloaded",
                            timeout=navigation_timeout_ms,
                        )
                    )
                if (
                    response is None
                    or not 200 <= response.status < 300
                    or not (response.header_value("content-type") or "")
                    .lower()
                    .startswith("text/html")
                    or _origin(page.url) != display_origin
                    or request.policy.url_scope_error("url", page.url) is not None
                    or (
                        post_body is not None
                        and (
                            response.request.method != "POST"
                            or response.url != request.display_url
                            or post_sent["count"] != 1
                        )
                    )
                    or (counts["blocked"] and not request.record_blocked_requests)
                ):
                    raise RuntimeError("browser navigation incomplete or outside read-only scope")
                if request.inspect_visible_controls and page.url != request.display_url:
                    login_route = _spa_auth_redirect(request.display_url, page.url)
                    if login_route is not None:
                        raise XssSpaAuthRequired(login_route)
                    raise RuntimeError("SPA display URL changed before passive observation")
                if revealing:
                    # The prior surface named one exact button. Recheck its
                    # identity and tab semantics in this fresh browser before
                    # the sole local click. No request is allowed afterwards.
                    control_deadline = monotonic() + min(3.0, request.timeout_s / 4)
                    while True:
                        inputs, buttons, button_roles = _visible_controls(page)
                        if (
                            request.reveal_button_index < len(buttons)
                            and buttons[request.reveal_button_index][0]
                            == request.reveal_button_signature
                        ) or monotonic() >= control_deadline:
                            break
                        page.wait_for_timeout(100)
                    if (
                        inputs or request.reveal_button_index >= len(buttons)
                        or buttons[request.reveal_button_index][0]
                        != request.reveal_button_signature
                    ):
                        raise RuntimeError("observed login tab changed")
                    label = buttons[request.reveal_button_index][2]
                    if re.fullmatch(r"[\w ·-]{1,80}", label) is None:
                        raise RuntimeError("login tab label is not a safe selector")
                    selector = (
                        'button[role="tab"]:text-is('
                        + json.dumps(label, ensure_ascii=False) + ')'
                    )
                    button = _visible_element(
                        page, _VISIBLE_BUTTON_SELECTOR, request.reveal_button_index
                    )
                    safe_tab = button.evaluate("""el =>
                      el.tagName === 'BUTTON' && el.getAttribute('role') === 'tab' &&
                      el.getAttribute('aria-selected') === 'false' &&
                      !el.hasAttribute('formaction') &&
                      ((el.getAttribute('type') || '').toLowerCase() === 'button' ||
                        (!el.getAttribute('type') && !el.closest('form')))
                    """)
                    unique = page.locator(selector)
                    if (
                        safe_tab is not True or unique.count() != 1
                        or not unique.is_visible() or not unique.is_enabled()
                    ):
                        raise RuntimeError("observed button is not a safe login tab")
                    local_reveal_window["active"] = True
                    button.click(timeout=navigation_timeout_ms)
                    reveal_button_clicked = True
                    reveal_button_selector = selector
                    if page.url != request.display_url or len(context.pages) != 1:
                        raise RuntimeError("login tab changed display URL or opened a page")
                if interactive:
                    # The SPA can finish domcontentloaded before its local
                    # status probe reveals the search form. Wait only for the
                    # previously observed exact control pair.
                    control_deadline = monotonic() + min(3.0, request.timeout_s / 4)
                    while True:
                        inputs, buttons, _ = _visible_controls(page)
                        if (
                            request.interaction_input_index < len(inputs)
                            and request.interaction_button_index < len(buttons)
                            and inputs[request.interaction_input_index][0]
                            == request.interaction_input_signature
                            and buttons[request.interaction_button_index][0]
                            == request.interaction_button_signature
                        ):
                            break
                        if monotonic() >= control_deadline:
                            break
                        page.wait_for_timeout(100)
                    if (
                        request.interaction_input_index >= len(inputs)
                        or request.interaction_button_index >= len(buttons)
                        or inputs[request.interaction_input_index][0]
                        != request.interaction_input_signature
                        or buttons[request.interaction_button_index][0]
                        != request.interaction_button_signature
                    ):
                        raise RuntimeError("observed browser controls changed")
                    if request.inspect_visible_controls and not reload:
                        visible_inputs, visible_buttons = inputs, buttons
                        visible_button_roles = button_roles
                    field = _visible_element(
                        page, _VISIBLE_INPUT_SELECTOR, request.interaction_input_index
                    )
                    button = _visible_element(
                        page, _VISIBLE_BUTTON_SELECTOR, request.interaction_button_index
                    )
                    field.fill(request.observed_value)
                    before_click_execution = page.evaluate(
                        "name => window[name] !== null", execution_time_name
                    )
                    matching_responses.clear()
                    prior_api_requests = preinteraction_api["count"]
                    capture_api["active"] = True
                    button.click(timeout=navigation_timeout_ms)
                    if page.url != request.display_url:
                        raise RuntimeError("SPA display URL changed after the observed click")
                if request.admin_action:
                    admin_action_completed, admin_probe_before_action = _perform_admin_action(
                        page, request, navigation_timeout_ms,
                    )
                    if page.url != request.display_url:
                        raise RuntimeError("administrator action changed display URL")
                page.wait_for_timeout(observation_window_ms)
                if revealing and len(context.pages) != 1:
                    raise RuntimeError("login tab opened another page")
                if local_status["error"] or local_status["pending"]:
                    raise RuntimeError("local signer status bridge failed closed")
                if request.inspect_visible_controls and not reload and not interactive:
                    if page.url != request.display_url:
                        login_route = _spa_auth_redirect(request.display_url, page.url)
                        if login_route is not None:
                            raise XssSpaAuthRequired(login_route)
                        raise RuntimeError("SPA display URL changed during passive observation")
                    visible_inputs, visible_buttons, visible_button_roles = (
                        _visible_controls(page)
                    )
                    visible_form_fields = _form_field_inventory(page)
                    visible_links = _visible_hash_links(page, request.display_url)
                    visible_document_links = collect_visible_document_links(
                        page, request.display_url,
                    )
                    if request.inspect_login_form:
                        visible_login_form = _visible_login_form(page, request.display_url)
                elif request.inspect_login_form and reload:
                    login_form_stable_after_reload = (
                        visible_login_form is not None
                        and visible_login_form == _visible_login_form(page, request.display_url)
                    )
                if interactive:
                    capture_api["active"] = False
                    if page.url != request.display_url:
                        raise RuntimeError("SPA display URL changed after the observed click")
                    after_response_execution = page.evaluate(
                        """([name, url]) => {
                          const assigned = window[name];
                          if (typeof assigned !== 'number') return false;
                          return performance.getEntriesByName(url, 'resource').some(
                            entry => entry.responseEnd > 0 && assigned >= entry.responseEnd
                          );
                        }""",
                        [execution_time_name, request.expected_api_url],
                    )
                    api_execution_boundaries.append((
                        bool(before_click_execution), bool(after_response_execution)
                    ))
                    if prior_api_requests or len(matching_responses) != 1:
                        api_observations.append((len(matching_responses), 0, ""))
                    else:
                        matched = matching_responses[0]
                        media = (matched.header_value("content-type") or "").lower()
                        body = matched.body()
                        if (
                            not 200 <= matched.status < 300
                            or not media.startswith("application/json")
                            or len(body) > 1_000_000
                        ):
                            api_observations.append((1, matched.status, ""))
                        else:
                            api_observations.append((
                                1, matched.status, hashlib.sha256(body).hexdigest()
                            ))
                if counts["blocked"] and not request.record_blocked_requests:
                    raise RuntimeError("browser made a blocked request during observation")
                before, after, literal, element = page.evaluate(
                    """([probeId, snapshotName, expectedValue, expectedTag,
                          absent, nullValue, other]) => {
                      const primitive = value => {
                        if (value === undefined) return absent;
                        if (value === null) return nullValue;
                        if (['boolean', 'number'].includes(typeof value)) return value;
                        if (typeof value === 'string' && value.length <= 80) return value;
                        return other;
                      };
                      const before = primitive(window[snapshotName]);
                      const after = primitive(window[probeId]);
                      const literalText = !!document.body &&
                        (document.body.innerText || '').includes(expectedValue);
                      const literalControl = Array.from(
                        document.querySelectorAll('input:not([type="hidden"]),textarea')
                      ).some(el => typeof el.value === 'string' &&
                        el.value.includes(expectedValue) && el.getClientRects().length > 0);
                      const literal = literalText || literalControl;
                      const element = !!expectedTag &&
                        Array.from(document.querySelectorAll(expectedTag)).some(el =>
                          Array.from(el.attributes).some(attr => attr.value.includes(probeId)) ||
                          (expectedTag === 'script' && (el.textContent || '').includes(probeId)));
                      return [before, after, literal, element];
                    }""",
                    [
                        request.probe_id,
                        snapshot_name,
                        request.observed_value,
                        tag,
                        _ABSENT,
                        _NULL,
                        _NON_PRIMITIVE,
                    ],
                )
                before, after = _safe_primitive(before), _safe_primitive(after)
                if counts["blocked"] and not request.record_blocked_requests:
                    raise RuntimeError("browser made a blocked request during observation")
                executed = before == _ABSENT and after not in {
                    _ABSENT,
                    _NULL,
                    _NON_PRIMITIVE,
                }
                return (
                    bool(literal), bool(element), executed, before, after,
                    admin_action_completed, admin_probe_before_action,
                )

            try:
                first = load_and_observe(False)
                second = load_and_observe(True) if post_body is None and not revealing else None
                if (
                    request.network_budget is not None
                    and request.network_budget.denied > budget_denied_before
                ):
                    raise NetworkRequestBudgetExceeded(request.network_budget)
                if counts["blocked"] and not request.record_blocked_requests:
                    raise RuntimeError("browser made a blocked request during observation")
                if (
                    request.inspect_visible_controls and not interactive and not revealing
                    and second is not None and not counts["blocked"]
                ):
                    visible_document_input_changes = _observe_local_input_link_changes(
                        page, request.display_url, visible_inputs,
                        visible_document_links, counts, local_change_window,
                    )
                if local_change_window["active"] and counts["blocked"]:
                    raise RuntimeError("browser requested network during local input inspection")
            except Exception as exc:
                if (
                    not isinstance(exc, NetworkRequestBudgetExceeded)
                    and request.network_budget is not None
                    and request.network_budget.denied > budget_denied_before
                ):
                    raise NetworkRequestBudgetExceeded(request.network_budget) from exc
                raise
            context.close()
        finally:
            browser.close()

    first_literal, first_element, first_executed, first_before, first_after = first[:5]
    first_action_completed, first_probe_before_action = first[5:]
    if second is None:
        second_literal, second_element, second_executed = False, False, False
        second_before, second_after = _ABSENT, _ABSENT
        second_action_completed, second_probe_before_action = False, None
    else:
        second_literal, second_element, second_executed, second_before, second_after = second[:5]
        second_action_completed, second_probe_before_action = second[5:]
    if first_element:
        render_mode = "html"
    elif first_literal:
        render_mode = "text"
    else:
        render_mode = "undetermined"
    return BrowserObservationResult(
        observation_complete=True,
        render_mode=render_mode,
        literal_value_visible=first_literal,
        dom_element_created=first_element,
        probe_executed=first_executed,
        reproduced_after_reload=(post_body is None and not revealing and
            first_literal == second_literal
            and first_element == second_element
            and first_executed == second_executed
            and second_before == _ABSENT
            and first_after == second_after
            and (not request.admin_action or (
                first_action_completed and second_action_completed
                and first_probe_before_action is False
                and second_probe_before_action is False
            ))
        ),
        probe_before_render=None if first_before == _ABSENT else first_before,
        probe_after_render=None if first_after == _ABSENT else first_after,
        probe_after_reload=None if second_after == _ABSENT else second_after,
        requests_seen=counts["seen"],
        observation_window_ms=observation_window_ms,
        blocked_requests=counts["blocked"],
        admin_action=request.admin_action,
        admin_action_completed=first_action_completed,
        admin_probe_before_action=first_probe_before_action,
        blocked_request_paths=tuple(blocked_paths),
        blocked_reason_counts=tuple(sorted(blocked_reasons.items())),
        blocked_resource_types=tuple(sorted(blocked_types.items())),
        blocked_other_origins=tuple(blocked_origins),
        recovery_static_paths=tuple(recovery_static_paths),
        recovery_versioned_font_paths=tuple(recovery_versioned_font_paths),
        recovery_external_static_urls=tuple(recovery_external_static_urls),
        blocked_font_url_hashes=tuple(sorted(blocked_font_url_hashes)),
        navigation_method=request.request_method,
        navigation_post_body_sha256=(
            hashlib.sha256(post_body).hexdigest() if post_body is not None else ""
        ),
        navigation_post_count=post_sent["count"],
        navigation_response_body_sha256=post_response_digest["value"],
        visible_inputs=visible_inputs,
        visible_buttons=visible_buttons,
        visible_button_roles=visible_button_roles,
        visible_form_fields=visible_form_fields,
        visible_login_form=visible_login_form,
        login_form_stable_after_reload=login_form_stable_after_reload,
        reveal_button_clicked=reveal_button_clicked,
        reveal_button_selector=reveal_button_selector,
        visible_links=visible_links,
        visible_document_links=visible_document_links,
        visible_document_input_changes=visible_document_input_changes,
        api_get_count=api_observations[0][0] if api_observations else 0,
        api_status=api_observations[0][1] if api_observations else 0,
        api_body_sha256=api_observations[0][2] if api_observations else "",
        api_reload_get_count=api_observations[1][0] if len(api_observations) > 1 else 0,
        api_reload_status=api_observations[1][1] if len(api_observations) > 1 else 0,
        api_reload_body_sha256=api_observations[1][2] if len(api_observations) > 1 else "",
        api_execution_before_click=(
            api_execution_boundaries[0][0] if api_execution_boundaries else False
        ),
        api_reload_execution_before_click=(
            api_execution_boundaries[1][0] if len(api_execution_boundaries) > 1 else False
        ),
        api_execution_after_response=(
            api_execution_boundaries[0][1] if api_execution_boundaries else False
        ),
        api_reload_execution_after_response=(
            api_execution_boundaries[1][1]
            if len(api_execution_boundaries) > 1 else False
        ),
        api_blocked_count=sum(api_blocked_reasons.values()),
        api_query_mismatch_count=api_query_mismatches[0],
        api_reload_query_mismatch_count=api_query_mismatches[1],
        api_blocked_reason_counts=tuple(sorted(api_blocked_reasons.items())),
    )


def xss_browser_observe_tool(
    store: TransactionStore,
    observations: XssObservationStore,
    observer: BrowserObserver | None = None,
    *,
    policy: PolicyConfig | None = None,
    auth_store: AuthContextStore | None = None,
) -> ToolSpec:
    """Build an opt-in browser observation ToolSpec."""

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        # Browser routing alone does not mediate every redirect hop. Never send
        # registered credentials through the implicit, unconstrained transport.
        if observer is None or observer is playwright_browser_observer:
            return ToolOutput("A network-confined operator observer is required", is_error=True)
        if policy is None:
            return ToolOutput("browser policy is required", is_error=True)
        write_id, read_id = arguments["write_call_id"], arguments["read_call_id"]
        if write_id == read_id or any(
            call_id not in context.evidence_ids for call_id in (write_id, read_id)
        ):
            return ToolOutput("Use distinct successful HTTP calls from this run", is_error=True)
        write, read = store.get(context.run_id, write_id), store.get(context.run_id, read_id)
        if (
            write is None
            or read is None
            or any(
                record.get("run_id") != context.run_id
                or record.get("transaction_id") != expected
                or REFERENCE_KEY in record
                for record, expected in ((write, write_id), (read, read_id))
            )
        ):
            return ToolOutput("HTTP transaction missing from this run", is_error=True)
        facts, _ = inspect_http_chain(write, read, store.ids(context.run_id))
        if not all(facts.values()):
            return ToolOutput("Stored XSS HTTP chain is incomplete", is_error=True)

        display_url = arguments["display_url"]
        try:
            parsed = urlsplit(display_url)
            userinfo = parsed.username is not None or parsed.password is not None
        except ValueError:
            return ToolOutput("invalid display URL", is_error=True)
        read_url = (read.get("request") or {}).get("url", "")
        if (
            userinfo
            or _canonical_target(display_url) != display_url
            or (context.scan_target and display_url != context.scan_target)
            or _origin(display_url) != _origin(read_url)
            or policy.url_scope_error("display_url", display_url) is not None
        ):
            return ToolOutput("display URL outside same-origin browser scope", is_error=True)
        probe_id = arguments["probe_id"]
        if not _PROBE_ID.fullmatch(probe_id):
            return ToolOutput("invalid probe identifier", is_error=True)
        if _url_contains_probe(display_url, probe_id):
            return ToolOutput("probe identifier must not appear in display URL", is_error=True)
        read_response = _json_document(((read.get("response") or {}).get("body") or {}).get("text"))
        account_id = _write_account_id(write)
        account = _account(read_response, account_id)
        nickname = account.get("nickname") if account else None
        if not isinstance(nickname, str) or probe_id not in nickname:
            return ToolOutput("probe not found in trusted HTTP nickname", is_error=True)
        read_at = _sent_at(read)
        if read_at is None:
            return ToolOutput("HTTP read timestamp missing", is_error=True)

        registered_id = arguments.get("auth_context_id", "")
        request = read.get("request") or {}
        read_auth_id = request.get("auth_context_id", "")
        if registered_id != read_auth_id:
            return ToolOutput(
                "browser authentication context does not match HTTP read", is_error=True
            )
        raw_headers = request.get("headers") or []
        has_raw_auth = any(
            isinstance(header, dict)
            and str(header.get("name", "")).lower() in {"authorization", "cookie", "x-api-key"}
            for header in raw_headers
        )
        if has_raw_auth and not registered_id:
            return ToolOutput("registered browser auth context required", is_error=True)
        try:
            auth_headers = (
                auth_store.inject(registered_id, display_url, {})
                if registered_id and auth_store is not None
                else {}
            )
            auth_cookies = (
                auth_store.xss_browser_cookies(registered_id, display_url)
                if registered_id and auth_store is not None else ()
            )
        except AuthContextError:
            return ToolOutput("browser auth context unavailable or outside scope", is_error=True)
        if registered_id and not auth_headers:
            return ToolOutput("registered browser auth context unavailable", is_error=True)

        current_headers = {name.lower(): value for name, value in auth_headers.items()}
        captured_headers = sorted(
            (header["name"].lower(), header["value"])
            for header in raw_headers
            if header["name"].lower() in current_headers or is_sensitive_name(header["name"])
        )
        if not current_headers or captured_headers != sorted(current_headers.items()):
            return ToolOutput("Browser credentials differ from the stored read", is_error=True)
        if (write.get("request") or {}).get("auth_context_id") != request.get("auth_context_id"):
            return ToolOutput("Stored HTTP authentication contexts differ", is_error=True)

        observation_request = BrowserObservationRequest(
            display_url=display_url,
            probe_id=probe_id,
            observed_value=nickname,
            policy=policy,
            timeout_s=min(context.timeout_s, 20),
            auth_headers=auth_headers,
            auth_cookies=auth_cookies,
        )
        try:
            result = observer(observation_request)
        except NetworkRequestBudgetExceeded as exc:
            return ToolOutput(
                json.dumps({
                    "reason_code": exc.reason_code,
                    "limit": exc.limit,
                    "used": exc.used,
                    "denied": exc.denied,
                }),
                is_error=True,
            )
        except Exception as exc:
            # The error class is enough for the model; URLs, headers and browser output
            # can contain secrets and must not be reflected into tool logs.
            return ToolOutput(f"browser observation failed: {type(exc).__name__}", is_error=True)
        if not isinstance(result, BrowserObservationResult) or not _result_valid(
            result, observation_request.max_requests
        ):
            return ToolOutput("browser observation incomplete", is_error=True)
        observed_at = datetime.now(UTC)
        if observed_at <= read_at:
            return ToolOutput("browser observation predates HTTP read", is_error=True)
        observation = {
            "write_transaction_id": write_id,
            "source_transaction_id": read_id,
            "account_id": account_id,
            "observed_value": nickname,
            "probe_id": probe_id,
            "display_url": display_url,
            "observed_at": observed_at.isoformat(),
            "render_mode": result.render_mode,
            "literal_value_visible": result.literal_value_visible,
            "dom_element_created": result.dom_element_created,
            "probe_executed": result.probe_executed,
            "reproduced_after_reload": result.reproduced_after_reload,
            "probe_before_render": result.probe_before_render,
            "probe_after_render": result.probe_after_render,
            "probe_after_reload": result.probe_after_reload,
            "observation_complete": True,
            "response_modified": False,
            "devtools_injected": False,
            "auth_context_id": registered_id,
            "requests_seen": result.requests_seen,
            "observation_window_ms": result.observation_window_ms,
            "blocked_requests": result.blocked_requests,
        }
        try:
            observations._record_runtime(context.run_id, context.call_id, observation)
        except ValueError:
            return ToolOutput("duplicate browser observation call ID", is_error=True)
        return ToolOutput(
            json.dumps(
                {
                    "source_kind": "browser_runtime",
                    "observation_call_id": context.call_id,
                    "source_transaction_id": read_id,
                    "display_url": _redacted_url(display_url),
                    "observed_at": observed_at.isoformat(),
                    "observation_complete": True,
                    "render_mode": result.render_mode,
                    "literal_value_visible": result.literal_value_visible,
                    "dom_element_created": result.dom_element_created,
                    "probe_executed": result.probe_executed,
                    "reproduced_after_reload": result.reproduced_after_reload,
                    "requests_seen": result.requests_seen,
                    "observation_window_ms": result.observation_window_ms,
                }
            )
        )

    return ToolSpec(
        name="xss_browser_observe",
        description=load_prompt("tools/xss_browser_observe/description.md"),
        parameters={
            "type": "object",
            "properties": {
                "write_call_id": {"type": "string", "minLength": 1},
                "read_call_id": {"type": "string", "minLength": 1},
                "display_url": {"type": "string", "minLength": 1},
                "probe_id": {"type": "string", "minLength": 8, "maxLength": 80},
                "auth_context_id": {"type": "string", "minLength": 1},
            },
            "required": ["write_call_id", "read_call_id", "display_url", "probe_id"],
            "additionalProperties": False,
        },
        handler=handler,
        url_params=("display_url",),
    )
