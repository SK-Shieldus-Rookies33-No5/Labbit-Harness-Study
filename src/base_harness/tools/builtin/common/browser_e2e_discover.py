"""Bounded, read-only authenticated browser inventory for E2E form candidates."""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from threading import Lock
from typing import TYPE_CHECKING, Any, Protocol
from urllib.parse import urldefrag, urlsplit

from base_harness.config import CredentialReference, PolicyConfig
from base_harness.protocols import PolicyGuard
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

if TYPE_CHECKING:
    from base_harness.tools.browser_session import BrowserSessions, DocToken, SessionGate

from .browser_permissions import (
    forward_without_redirect,
    grant_scoped_loopback_access,
    guard_check,
    read_request_spec,
    route_companion_status,
    sanitize_metadata,
    sanitize_url_metadata,
    valid_companion_status_url,
)
from .credential_refs import (
    CredentialResolutionError,
    is_password_input_handle,
    resolve_login_credentials,
    snapshot_login_credentials,
)
from .e2e_body import E2EPreparationError, _browser, _origin

# A GET to one of these may end the session or change state; discovery never follows it.
_SIDE_EFFECT_WORDS = (
    r"log[ _-]?out|log[ _-]?off|sign[ _-]?out|sign[ _-]?off|disconnect|delete|remove|"
    r"destroy|revoke|unsubscribe|deactivate|"
    r"로그아웃|탈퇴|삭제|연결 ?해제"
)
_SIDE_EFFECT_TEXT = re.compile(rf"(?:{_SIDE_EFFECT_WORDS})", re.IGNORECASE)
_SIDE_EFFECT_URL = re.compile(
    r"(?:^|[/_.\-=?&#])(?:logout|log-out|log_out|logoff|signout|sign-out|sign_out|"
    r"signoff|disconnect|delete|remove|destroy|revoke|unsubscribe|deactivate)"
    r"(?:$|[/_.\-=?&#])",
    re.IGNORECASE,
)

_INSPECT = """() => {
  const SIDE_EFFECT = new RegExp(SIDE_EFFECT_WORDS, 'i');
  const SIDE_EFFECT_URL = new RegExp(SIDE_EFFECT_URL_SOURCE, 'i');
  const selector = (el) => {
    if (el.id && document.querySelectorAll('#' + CSS.escape(el.id)).length === 1)
      return '#' + CSS.escape(el.id);
    const path = [];
    for (let p = el; p && p !== document.documentElement; p = p.parentElement) {
      const siblings = [...p.parentElement.children];
      path.unshift(p.tagName.toLowerCase() + ':nth-child(' + (siblings.indexOf(p) + 1) + ')');
    }
    return 'html > ' + path.join(' > ');
  };
  const fields = (root) => [...root.querySelectorAll('input,textarea,select')]
    .filter(el => el.type !== 'hidden' && !el.disabled && el.getClientRects().length)
    .map(el => ({selector: selector(el), type: el.type || el.tagName.toLowerCase(),
                 name: el.name || ''}));
  // getAttribute: a control named "method" or "action" shadows form.method/form.action.
  const formAction = (form) => {
    const raw = form.getAttribute('action');
    if (raw === null) return '';
    try { return new URL(raw, document.baseURI).href; } catch (_) { return ''; }
  };
  const forms = [...document.querySelectorAll('form')].slice(0, 30).map(form => ({
    form_selector: selector(form),
    method: String(form.getAttribute('method') || 'get').toUpperCase(),
    declared_action_url: formAction(form),
    fields: fields(form).slice(0, 20),
    submit_selectors: [...form.querySelectorAll('button,input[type=submit]')]
      .filter(el => el.getClientRects().length).slice(0, 10).map(selector)
  }));
  const outside = fields(document).filter(item => !document.querySelector(item.selector).form);
  const buttons = [...document.querySelectorAll('button,input[type=submit]')]
    .filter(el => !el.form && !el.disabled && el.getClientRects().length
      && el.getAttribute('role') !== 'tab' && !el.hasAttribute('aria-controls')
      && !el.hasAttribute('data-bs-toggle')
      && !el.closest('nav, [role=navigation], header, aside'))
    .slice(0, 30).map(selector);
  const tabs = [...document.querySelectorAll(
    '[role=tab],button[aria-controls],[data-bs-toggle=tab]')]
    .filter(el => !el.disabled && el.getClientRects().length);
  const navigation = [...document.querySelectorAll(
    'nav button, [role=navigation] button, header button, aside button')]
    .filter(el => !el.disabled && el.getClientRects().length
      && !SIDE_EFFECT.test(el.textContent || '')
      && !SIDE_EFFECT.test(el.getAttribute('aria-label') || ''))
    .sort((a,b) => Number(Boolean(b.closest('nav, [role=navigation]')))
      - Number(Boolean(a.closest('nav, [role=navigation]'))))
    .slice(0, 30).map(selector);
  const anchors = [...document.querySelectorAll('a[href]')].slice(0, 200);
  const sideEffectLink = (el) => SIDE_EFFECT.test(el.textContent || '')
    || SIDE_EFFECT.test(el.getAttribute('aria-label') || '')
    || SIDE_EFFECT.test(el.getAttribute('title') || '')
    || SIDE_EFFECT_URL.test(el.href || '')
    || el.hasAttribute('download') || el.hasAttribute('data-method');
  const links = anchors.filter(el => !sideEffectLink(el)).map(el => el.href);
  const skipped_link_count = anchors.length - links.length;
  return {forms, unbound_fields: outside.slice(0, 20), skipped_link_count,
          unbound_submit_selectors: buttons, links,
          tab_selectors: tabs.slice(0, 10).map(selector),
          navigation_selectors: navigation,
          element_cap_reached: document.querySelectorAll('form').length > 30
            || document.querySelectorAll('a[href]').length > 200 || tabs.length > 10
            || navigation.length >= 30};
}""".replace("SIDE_EFFECT_WORDS", json.dumps(_SIDE_EFFECT_WORDS)).replace(
    "SIDE_EFFECT_URL_SOURCE", json.dumps(_SIDE_EFFECT_URL.pattern),
)


def side_effect_url(url: str) -> bool:
    """True for a link path such as /logout or /account/delete."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return True
    return bool(_SIDE_EFFECT_URL.search(f"{parts.path}?{parts.query}#{parts.fragment}"))


_ROUTE_GROUP = re.compile(r"[A-Za-z0-9_-]{1,40}\Z")
_MAX_SELECTOR = 200

# Rendering subresources of a document (BUG-23). A single-page app renders its login form and
# its pages only after its script and style bundles load, and their hashed URLs cannot be
# approved in advance (routing also disables the browser cache, so every page reloads them).
# In login mode they are fetched as `browser_login` fetches them: GET, the exact login origin,
# in policy scope, never a side-effect URL. Documents, XHR/fetch and every other request type
# still spend an http_request GET grant.
STATIC_SUBRESOURCE_TYPES = frozenset({
    "script", "stylesheet", "image", "font", "media", "manifest", "texttrack",
})
_MAX_BLOCKED_GET_SAMPLES = 10
# Fixed recovery guidance per login-mode failure stage; no page text or selector is echoed.
_STAGE_HINTS = {
    "login_page": (
        "the login page did not load; login_page_url needs an http_request GET approval and "
        "must answer 200 without a redirect"
    ),
    "login_activation": (
        "a login_activations selector was not visible and unique in time; re-inspect the "
        "rendered login page"
    ),
    "login_fields": (
        "user_selector, password_selector or login_submit_selector was not visible and unique "
        "in time, or the password field is not type=password; re-inspect the rendered form"
    ),
    "login_submit": (
        "the submit click did not produce exactly one 2xx response from login_url; check that "
        "login_url is the POST the form really sends"
    ),
    "login_success": (
        "login_success_selector did not appear, or the page kept loading; omit it or use one "
        "observed after a successful login"
    ),
    "deadline": "the call ran out of time; lower max_pages or resume from pending_page_urls",
}


def _clean_inventory(data: Any, secrets: tuple[str, ...]) -> dict[str, Any]:
    """Bound raw DOM metadata before it is stored or returned.

    A selector that is oversized or carries a credential is dropped (a truncated selector
    would not be usable); names and types are bounded; form actions lose query values.
    """
    if not isinstance(data, dict):
        raise TypeError("page inspection returned no object")

    def selector(value: Any) -> str:
        if not isinstance(value, str) or not value or len(value) > _MAX_SELECTOR:
            return ""
        return value if sanitize_metadata(value, secrets, limit=_MAX_SELECTOR) == value else ""

    def fields(items: Any) -> list[dict[str, str]]:
        cleaned = []
        for item in items if isinstance(items, list) else []:
            if not isinstance(item, dict) or not (picked := selector(item.get("selector"))):
                continue
            cleaned.append({
                "selector": picked,
                "type": sanitize_metadata(item.get("type"), secrets, limit=24),
                "name": sanitize_metadata(item.get("name"), secrets, limit=80),
            })
        return cleaned

    def selectors(items: Any) -> list[str]:
        return [picked for item in (items if isinstance(items, list) else [])
                if (picked := selector(item))]

    forms = []
    for form in data.get("forms", []) if isinstance(data.get("forms"), list) else []:
        if not isinstance(form, dict) or not (form_selector := selector(form.get("form_selector"))):
            continue
        action = form.get("declared_action_url")
        forms.append({
            "form_selector": form_selector,
            "method": sanitize_metadata(form.get("method"), secrets, limit=10),
            "declared_action_url": (
                action if isinstance(action, str) and len(action) <= 2048
                and sanitize_metadata(action, secrets, limit=2048) == action else ""
            ),
            "fields": fields(form.get("fields")),
            "submit_selectors": selectors(form.get("submit_selectors")),
        })
    links = [link for link in data.get("links", []) if isinstance(link, str)][:200]
    return {
        "forms": forms,
        "unbound_fields": fields(data.get("unbound_fields")),
        "unbound_submit_selectors": selectors(data.get("unbound_submit_selectors")),
        "tab_selectors": selectors(data.get("tab_selectors")),
        "navigation_selectors": selectors(data.get("navigation_selectors")),
        "links": links,
        "skipped_link_count": int(data.get("skipped_link_count", 0) or 0),
        "element_cap_reached": bool(data.get("element_cap_reached")),
    }


def _public_page(page: dict[str, Any], secrets: tuple[str, ...]) -> dict[str, Any]:
    """Tool-output copy of one inventoried page: URLs lose query values and secrets."""
    public = dict(page)
    public["page_url"] = sanitize_url_metadata(page.get("page_url"), secrets)
    def public_forms(forms: Any) -> list[dict[str, Any]]:
        return [
            {**form, "declared_action_url": sanitize_url_metadata(
                form.get("declared_action_url"), secrets,
            )}
            for form in (forms if isinstance(forms, list) else [])
        ]

    public["forms"] = public_forms(page.get("forms", []))
    if "tab_surfaces" in page:
        public["tab_surfaces"] = [
            {**surface, "forms": public_forms(surface.get("forms", []))}
            for surface in page.get("tab_surfaces", [])
        ]
    return public


def _public_candidate(
    item: dict[str, Any],
    run_id: str = "",
    account_label: Callable[[str, str, str], str] | None = None,
) -> dict[str, Any]:
    """Catalog entry for tool output: URLs lose query values, userinfo, secrets and fragments.

    A session row's `account_id` is the private account ID (it may be an operator username)
    that the row's provenance check compares; the output carries `account_label`'s display
    alias instead."""
    public = dict(item)
    owner = public.pop("_owner", None)
    if (
        account_label is not None and "account_id" in public
        and isinstance(owner, tuple) and len(owner) >= 3 and owner[0] == "session"
    ):
        public["account_id"] = account_label(run_id, owner[1], public["account_id"])
    public_urls = public.pop("_public_urls", None) or {}
    for key in ("page_url", "declared_action_url", "observed_target_url"):
        if key in public:
            public[key] = (
                public_urls[key] if key in public_urls
                else sanitize_url_metadata(public[key])
            )
    return public


Owner = tuple[str, ...]


def credential_owner(credential_id: str) -> Owner:
    """Catalog owner of a login-mode candidate."""
    return ("credential", credential_id)


def _as_owner(owner: str | Owner) -> Owner:
    return credential_owner(owner) if isinstance(owner, str) else tuple(owner)


class RowSeal(Protocol):
    def mask(self, value: Any) -> Any: ...

    def seal_row(self, row: Mapping[str, Any]) -> dict[str, Any] | None: ...


class BrowserE2ECatalog:
    """Run-local form inventory; a DOM action is never treated as a verified transport.

    Rows are keyed by owner before candidate ID: `("credential", credential_id)` in login
    mode, `("session", origin, account_id, principal_id)` in session mode, so a candidate of
    one account or mode is "not found" for any other.
    """

    def __init__(
        self, *, account_label: Callable[[str, str, str], str] | None = None,
    ) -> None:
        self._entries: dict[str, dict[Owner, dict[str, dict[str, Any]]]] = {}
        self._lock = Lock()
        # `AuthContextStore.account_label`: maps a session row's private account ID to the
        # model-visible alias in `list`. None returns rows unchanged (no auth store).
        self._account_label = account_label

    def add_page(
        self,
        run_id: str,
        owner: str | Owner,
        page: dict[str, Any],
        *,
        secrets: Sequence[str] = (),
        session: Mapping[str, Any] | None = None,
        seal: RowSeal | None = None,
    ) -> int:
        """Insert the page's candidates; returns how many were refused by `seal`.

        A session row (`session` given) carries host-stamped provenance fields and is
        masked and verified by `seal` before insertion; a row that fails (or whose seal
        raises) is not stored, and the page's other rows are still inserted.
        """
        key = _as_owner(owner)
        credential_id = key[1] if key[0] == "credential" and len(key) == 2 else ""
        url = page["page_url"]
        public_page_url = sanitize_url_metadata(url, secrets)
        candidates = []
        for surface in [page, *page.get("tab_surfaces", [])]:
            activations = surface.get("activation_selectors", [])
            candidates.extend({
                "kind": "form", "form_selector": form["form_selector"],
                "fields": form["fields"],
                "submit_selectors": [submit_selector],
                "declared_action_url": form["declared_action_url"],
                "transport_verified": False,
                "activation_selectors": activations,
                "_public_urls": {
                    "page_url": public_page_url,
                    "declared_action_url": sanitize_url_metadata(
                        form["declared_action_url"], secrets,
                    ),
                },
            } for form in surface.get("forms", [])
              for submit_selector in form["submit_selectors"])
            if surface.get("unbound_submit_selectors"):
                candidates.extend({
                    "kind": "unbound", "form_selector": "",
                    "fields": surface["unbound_fields"],
                    "submit_selectors": [submit_selector],
                    "declared_action_url": "", "transport_verified": False,
                    "activation_selectors": activations,
                    "_public_urls": {
                        "page_url": public_page_url,
                        "declared_action_url": "",
                    },
                } for submit_selector in surface["unbound_submit_selectors"])
        refused = 0
        if session is not None and (
            key[0] != "session" or len(key) < 3 or session.get("account_id") != key[2]
            or not isinstance(session.get("session_ref"), str) or not session["session_ref"]
        ):
            # Provenance must name the owner's account and the session: a mismatched or
            # incomplete row is never stored.
            return len(candidates)
        with self._lock:
            entries = self._entries.setdefault(run_id, {}).setdefault(key, {})
            for item in candidates:
                if session is None:
                    identity = (
                        f"{credential_id}\0{url}\0{item['form_selector']}\0"
                        f"{item['kind']}\0{item['activation_selectors']}\0"
                        f"{item['submit_selectors'][0]}"
                    )
                    head = {"candidate_id": "", "credential_id": credential_id}
                else:
                    identity = (
                        f"session-1\0{json.dumps(list(key))}\0{url}\0{item['form_selector']}\0"
                        f"{item['kind']}\0{item['activation_selectors']}\0"
                        f"{item['submit_selectors'][0]}"
                    )
                    head = {"candidate_id": "", **session}
                candidate_id = hashlib.sha256(identity.encode()).hexdigest()[:20]
                if candidate_id in entries:
                    continue
                head["candidate_id"] = candidate_id
                row = {**head, "page_url": url, "status": "pending", **item}
                if seal is not None:
                    # Sealing is the last step: every field, derived ones included, is in
                    # the row that is masked and verified; nothing is added afterwards.
                    # A seal that raises refuses only this row; discovery goes on.
                    try:
                        row["url_masked"] = seal.mask(url) != url
                        sealed = seal.seal_row(row)
                    except Exception:
                        sealed = None
                    if sealed is None:
                        refused += 1
                        continue
                    row = sealed
                row["_owner"] = key
                entries[candidate_id] = row
        return refused

    def _row(self, run_id: str, owner: str | Owner, candidate_id: str) -> dict[str, Any] | None:
        return self._entries.get(run_id, {}).get(_as_owner(owner), {}).get(candidate_id)

    def matches(
        self, run_id: str, candidate_id: str, owner: str | Owner,
        page_url: str, submit_selector: str, target_url: str,
        activation_selectors: list[str],
    ) -> bool:
        with self._lock:
            item = self._row(run_id, owner, candidate_id)
            if not item:
                return False
            if item["page_url"] != page_url or submit_selector not in item["submit_selectors"]:
                return False
            if item["activation_selectors"] != activation_selectors:
                return False
            if item["status"] in {"attempted_indeterminate", "unsealed"}:
                return False  # a sent write with an unknown effect is never replayed by ID
            observed_target = item.get("observed_target_url")
            return not observed_target or observed_target == target_url

    @staticmethod
    def _set_observed_target(
        item: dict[str, Any], target_url: str, secrets: Sequence[str],
    ) -> None:
        prev_target = item.get("observed_target_url")
        public_urls = item.setdefault("_public_urls", {})
        prev_public = public_urls.get("observed_target_url")
        sanitized = sanitize_url_metadata(target_url, secrets)
        if prev_target == target_url and prev_public == "[REDACTED]":
            public_urls["observed_target_url"] = "[REDACTED]"
        else:
            public_urls["observed_target_url"] = sanitized
        item["observed_target_url"] = target_url
        item["transport_verified"] = True

    def _observe(
        self, item: dict[str, Any], target_url: str, secrets: Sequence[str], *,
        status: str | None, seal: RowSeal | None,
    ) -> None:
        """Write one observation to a row (caller holds the lock).

        A login-mode row is updated in place as before. A session row is rebuilt as a draft,
        and the whole draft is masked and verified by `seal` as the final step before it
        replaces the stored row, so a raw target URL is never stored in a sealed catalog.
        A draft that cannot be sealed (or no seal) keeps the status change, which still
        blocks replay, and records the target only as `[REDACTED]`, which matches no URL.
        A seal that raises fails closed: the row becomes `unsealed` (never `attempted_*`,
        `executed` or `pending`), is never replayed by ID, and no draft field is kept.
        """
        owner = item.get("_owner", ())
        if not (owner and owner[0] == "session"):
            if status is not None:
                item["status"] = status
            self._set_observed_target(item, target_url, secrets)
            return
        draft = {key: value for key, value in item.items() if key != "_owner"}
        draft["_public_urls"] = dict(draft.get("_public_urls") or {})
        if status is not None:
            draft["status"] = status
        self._set_observed_target(draft, target_url, secrets)
        try:
            sealed = seal.seal_row(draft) if seal is not None else None
        except Exception:
            item["status"] = "unsealed"
            item["observed_target_url"] = "[REDACTED]"
            item.setdefault("_public_urls", {})["observed_target_url"] = "[REDACTED]"
            item["transport_verified"] = False
            item["observation_refused"] = True
            return
        if sealed is None:
            if status is not None:
                item["status"] = status
            item["observed_target_url"] = "[REDACTED]"
            item.setdefault("_public_urls", {})["observed_target_url"] = "[REDACTED]"
            item["transport_verified"] = False
            item["observation_refused"] = True
            return
        sealed["_owner"] = owner
        item.clear()
        item.update(sealed)

    def _owned(self, run_id: str, candidate_id: str, owner: str | Owner | None) -> dict[str, Any]:
        if owner is not None:
            item = self._row(run_id, owner, candidate_id)
            if item is None:
                raise KeyError(candidate_id)
            return item
        found = self._find(run_id, candidate_id)
        if found is None:
            raise KeyError(candidate_id)
        return found

    def _find(self, run_id: str, candidate_id: str) -> dict[str, Any] | None:
        by_owner = self._entries.get(run_id, {})
        for key in sorted(by_owner):
            if candidate_id in by_owner[key]:
                return by_owner[key][candidate_id]
        return None

    def mark_attempted(
        self,
        run_id: str,
        candidate_id: str,
        target_url: str,
        *,
        secrets: Sequence[str] = (),
        owner: str | Owner | None = None,
        seal: RowSeal | None = None,
    ) -> None:
        """The target POST left the browser but the flow did not complete."""
        with self._lock:
            item = self._owned(run_id, candidate_id, owner)
            self._observe(item, target_url, secrets, status="attempted_indeterminate",
                          seal=seal)

    def mark_executed(
        self,
        run_id: str,
        candidate_id: str,
        target_url: str,
        *,
        secrets: Sequence[str] = (),
        owner: str | Owner | None = None,
        seal: RowSeal | None = None,
    ) -> None:
        with self._lock:
            item = self._owned(run_id, candidate_id, owner)
            self._observe(item, target_url, secrets, status="executed", seal=seal)

    def get(
        self, run_id: str, candidate_id: str, owner: str | Owner | None = None,
    ) -> dict[str, Any] | None:
        """One row by owner. `owner=None` is introspection only: tools always pass one."""
        with self._lock:
            item = (
                self._row(run_id, owner, candidate_id) if owner is not None
                else self._find(run_id, candidate_id)
            )
            if not item:
                return None
            copy = dict(item)
            copy.pop("_public_urls", None)
            copy.pop("_owner", None)
            return copy

    def record_probe(
        self,
        run_id: str,
        candidate_id: str,
        target_url: str,
        *,
        secrets: Sequence[str] = (),
        owner: str | Owner | None = None,
        seal: RowSeal | None = None,
    ) -> None:
        with self._lock:
            item = self._owned(run_id, candidate_id, owner)
            self._observe(item, target_url, secrets, status=None, seal=seal)

    def list(self, run_id: str, *, pending_only: bool, offset: int, limit: int) -> dict[str, Any]:
        with self._lock:
            values = sorted(
                (
                    item for rows in self._entries.get(run_id, {}).values()
                    for item in rows.values()
                ),
                key=lambda item: (item["candidate_id"], item["_owner"]),
            )
            pending = [item for item in values if item["status"] == "pending"]
            selected = pending if pending_only else values
            return {
                "total_count": len(values), "pending_count": len(pending),
                "offset": offset, "returned_count": len(selected[offset:offset + limit]),
                "candidates": [
                    _public_candidate(item, run_id, self._account_label)
                    for item in selected[offset:offset + limit]
                ],
                "more": offset + limit < len(selected),
            }


def browser_e2e_catalog_tool(store: TransactionStore, catalog: BrowserE2ECatalog) -> ToolSpec:
    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        return ToolOutput(json.dumps(catalog.list(
            store.cookie_run_id(context.run_id),
            pending_only=bool(args.get("pending_only", True)),
            offset=args.get("offset", 0), limit=args.get("limit", 20),
        )))

    return ToolSpec(
        name="browser_e2e_catalog",
        description=(
            "Page through authenticated browser form candidates discovered in this run. "
            "Pending candidates need an independently verified POST URL and approved execution."
        ),
        parameters={
            "type": "object",
            "properties": {
                "pending_only": {"type": "boolean"},
                "offset": {"type": "integer", "minimum": 0},
                "limit": {"type": "integer", "minimum": 1, "maximum": 20},
            },
            "additionalProperties": False,
        },
        handler=handler,
    )


def _discover_runner(
    policy: PolicyConfig,
    guard: PolicyGuard,
    store: TransactionStore,
    credentials: Mapping[str, CredentialReference],
    catalog: BrowserE2ECatalog,
) -> tuple[Callable[..., ToolOutput | dict[str, Any]], tuple[str, ...]]:
    """One crawl body for both modes. With `gate=None` it executes the login-mode statements
    in their original order; with a gate it skips the login and spends every handler-side
    grant through `gate.authorize`."""
    credential_map, credential_ids = snapshot_login_credentials(credentials)
    visited_by_run: dict[tuple[Any, ...], set[str]] = {}
    pending_by_run: dict[tuple[Any, ...], set[str]] = {}
    lock = Lock()

    def run(
        args: dict[str, Any], context: ToolContext, *, gate: SessionGate | None = None,
    ) -> ToolOutput | dict[str, Any]:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            return ToolOutput("Browser E2E discovery requires Playwright", is_error=True)
        if gate is not None:
            try:
                origin = gate.binding.origin
                urls = [args["url"], *args.get("seed_urls", [])]
                if any(
                    _origin(url) != origin or policy.url_scope_error("url", url) is not None
                    or urlsplit(url).query
                    or (urlsplit(url).fragment and not urlsplit(url).fragment.startswith("/"))
                    for url in urls
                ) or not valid_companion_status_url(
                    args.get("companion_status_url", ""), policy,
                ):
                    raise E2EPreparationError("scope", "URL outside exact origin/scope")
            except (E2EPreparationError, TypeError, ValueError) as exc:
                return ToolOutput(f"Browser E2E discovery rejected: {type(exc).__name__}",
                                  is_error=True)
        else:
            try:
                origin = _origin(args["login_page_url"])
                parts = urlsplit(args["login_page_url"])
                if parts.scheme != "https" and parts.hostname not in {
                    "127.0.0.1", "localhost", "::1",
                }:
                    raise E2EPreparationError("scope", "HTTPS or loopback required")
                if args.get("url", args["login_url"]) != args["login_url"]:
                    raise E2EPreparationError("scope", "approval URL must be login URL")
                urls = [args["login_page_url"], args["login_url"], *args["seed_urls"]]
                if any(
                    _origin(url) != origin or policy.url_scope_error("url", url) is not None
                    or urlsplit(url).query
                    or (urlsplit(url).fragment and not urlsplit(url).fragment.startswith("/"))
                    for url in urls
                ) or urlsplit(args["login_url"]).fragment or not valid_companion_status_url(
                    args.get("companion_status_url", ""), policy,
                ):
                    raise E2EPreparationError("scope", "URL outside exact origin/scope")
                resolved = resolve_login_credentials(
                    {"credential_id": args["credential_id"]}, credential_map,
                    login_url=args["login_url"], page_url=args["login_page_url"],
                )
            except (E2EPreparationError, CredentialResolutionError, TypeError, ValueError) as exc:
                # Both error types carry fixed, non-secret reasons; anything else is named only.
                detail = (
                    f" at {exc.stage}: {exc}" if isinstance(exc, E2EPreparationError)
                    else f": {exc}" if isinstance(exc, CredentialResolutionError) else ""
                )
                return ToolOutput(
                    f"Browser E2E discovery rejected: {type(exc).__name__}{detail}",
                    is_error=True,
                )

        run_id = store.cookie_run_id(context.run_id)
        attempt_key: tuple[Any, ...] = (
            (run_id, args["credential_id"]) if gate is None else (run_id, gate.binding.owner)
        )
        with lock:
            visited = set(visited_by_run.get(attempt_key, set()))
            pending = set(pending_by_run.get(attempt_key, set()))
        if gate is None:
            store.register_run_secrets(context.run_id, resolved.password)
        seeds = args["seed_urls"] if gate is None else [args["url"], *args.get("seed_urls", [])]
        queue = deque(sorted(pending | set(seeds)))
        queued = set(queue)
        observed: dict[str, Any] = {
            "phase": "login" if gate is None else "crawl", "login_posts": 0, "requests": 0,
            "redirects_blocked": 0, "skipped_side_effect_links": 0,
            "stage": "browser", "static_subresources": 0, "blocked_get_urls": [],
        }
        pages: list[dict[str, Any]] = []
        blocked_pages: set[str] = set()
        max_pages = min(int(args.get("max_pages", 20)), 30)
        secrets = (resolved.password,) if gate is None else gate.seal.values()
        # The one spend path: in session mode liveness and spend share one store section.
        spend: Callable[[str, Callable[[], bool]], bool] = (
            gate.authorize if gate is not None else (lambda _url, check: check())
        )
        forward: Callable[[Any, Callable[[str], bool]], str] = (
            gate.forward if gate is not None else forward_without_redirect
        )
        # Finish (and close the browser) before the executor's own timeout fires.
        budget_s = min(context.timeout_s or 90, 90)
        deadline = time.monotonic() + max(1.0, budget_s - 2)

        def remaining_ms() -> int:
            remaining = int((deadline - time.monotonic()) * 1000)
            if remaining < 1000:
                raise E2EPreparationError("deadline", "discovery timed out")
            return min(remaining, 10000)

        def safe_url(
            url: str, *, allow_query: bool = False, allow_hash: bool = True,
        ) -> bool:
            try:
                parsed = urlsplit(url)
                return (
                    _origin(url) == origin and (allow_query or not parsed.query)
                    and (not parsed.fragment or allow_hash and parsed.fragment.startswith("/"))
                    and policy.url_scope_error("url", url) is None
                )
            except (E2EPreparationError, TypeError, ValueError):
                return False

        def note_blocked_get(url: str) -> None:
            """Login mode: keep a bounded, sanitized sample of refused GETs for recovery."""
            if gate is not None:
                return
            samples = observed["blocked_get_urls"]
            try:
                shown = (
                    sanitize_url_metadata(urldefrag(url).url, secrets)
                    if _origin(url) == origin else "[outside-origin]"
                )
            except (E2EPreparationError, TypeError, ValueError):
                shown = "[invalid-url]"
            if shown not in samples and len(samples) < _MAX_BLOCKED_GET_SAMPLES:
                samples.append(shown)

        def read_allowed(url: str) -> bool:
            allowed = spend(url, lambda: guard_check(
                guard, read_request_spec(), {"method": "GET", "url": url}, context.run_id,
            ).allowed)
            if not allowed and (gate is None or not gate.lost_reason):
                observed["blocked_get_count"] = observed.get("blocked_get_count", 0) + 1
                observed["page_blocked_gets"] = observed.get("page_blocked_gets", 0) + 1
                note_blocked_get(url)
            return allowed

        def static_subresource(request: Any) -> bool:
            """Login mode only: a rendering subresource that needs no GET grant (BUG-23)."""
            if gate is not None:
                return False
            try:
                resource_type = str(request.resource_type)
            except Exception:
                return False
            return resource_type in STATIC_SUBRESOURCE_TYPES and not side_effect_url(request.url)

        def redirect_hop_allowed(url: str) -> bool:
            observed["requests"] += 1
            if (
                gate is None and observed["phase"] == "crawl"
                and urldefrag(url).url == urldefrag(args["login_page_url"]).url
            ):
                observed["login_bounce"] = True  # the server sent us back to login
                return False
            return (
                observed["requests"] <= 500
                and safe_url(url, allow_query=True, allow_hash=False)
                and not side_effect_url(url) and read_allowed(url)
            )

        def _companion(route: Any) -> bool:
            def handle(candidate: Any) -> bool:
                return route_companion_status(
                    candidate, args.get("companion_status_url", ""), policy, guard,
                    context.run_id,
                )
            if gate is not None:
                # Session mode: the grant is spent through `gate.authorize`, the request is
                # sent host-side with no cookie jar.
                return gate.companion(
                    route, args.get("companion_status_url", ""), policy, guard, context.run_id,
                )
            return handle(route)

        def route_request(route: Any) -> None:
            request = route.request
            observed["requests"] += 1
            if observed["requests"] > 500:
                route.abort()
                return
            if _companion(route):
                return
            if not safe_url(request.url, allow_query=True, allow_hash=False):
                if request.method == "GET":
                    note_blocked_get(request.url)
                route.abort()
            elif request.method == "GET" and static_subresource(request):
                observed["static_subresources"] += 1
                if forward(route, redirect_hop_allowed) == "redirect_blocked":
                    observed["redirects_blocked"] += 1
            elif request.method == "GET":
                if read_allowed(request.url):
                    if forward(route, redirect_hop_allowed) == "redirect_blocked":
                        observed["redirects_blocked"] += 1
                else:
                    route.abort()
            elif (
                gate is None
                and request.method == "POST" and request.url == args["login_url"]
                and observed["phase"] == "login" and observed["login_posts"] == 0
            ):
                observed["login_posts"] += 1
                if forward_without_redirect(route, lambda _url: False) != "delivered":
                    observed["redirects_blocked"] += 1
            else:
                route.abort()

        try:
            with sync_playwright() as playwright:
                browser = _browser(playwright)
                try:
                    browser_context = browser.new_context(service_workers="block")
                    grant_scoped_loopback_access(browser_context, policy, origin)
                    browser_context.route(
                        "**/*", route_request if gate is None else gate.guard_route(route_request),
                    )
                    if not hasattr(browser_context, "route_web_socket"):
                        raise E2EPreparationError("browser", "WebSocket routing required")
                    browser_context.route_web_socket("**/*", lambda socket: socket.close())
                    page = browser_context.new_page()

                    def visible_unique(selector: str) -> Any:
                        control = page.locator(selector)
                        control.first.wait_for(state="visible", timeout=remaining_ms())
                        if control.count() != 1:
                            raise E2EPreparationError("selector", "selector is not unique")
                        return control

                    if gate is not None:
                        gate.install(browser_context, page)
                    if gate is None:
                        observed["stage"] = "login_page"
                        page.goto(args["login_page_url"], wait_until="domcontentloaded",
                                  timeout=remaining_ms())
                        observed["stage"] = "login_activation"
                        for selector in args.get("login_activations", []):
                            visible_unique(selector).click(timeout=remaining_ms())
                        observed["stage"] = "login_fields"
                        user = visible_unique(args["user_selector"])
                        password = visible_unique(args["password_selector"])
                        submit = visible_unique(args["login_submit_selector"])
                        if not is_password_input_handle(password):
                            raise E2EPreparationError(
                                "login", "password field is not type=password",
                            )
                        user.fill(resolved.user_id, timeout=remaining_ms())
                        password.fill(resolved.password, timeout=remaining_ms())
                        observed["stage"] = "login_submit"
                        with page.expect_response(
                            lambda response: response.url == args["login_url"]
                            and response.request.method == "POST", timeout=remaining_ms(),
                        ) as pending_login:
                            submit.click(timeout=remaining_ms())
                        observed["login_status"] = pending_login.value.status
                        if observed["login_posts"] != 1 or not (
                            200 <= pending_login.value.status < 300
                        ):
                            raise E2EPreparationError("login", "login did not succeed")
                        login_body = pending_login.value.request.post_data or ""
                        try:
                            login_json = json.loads(login_body)
                        except (TypeError, ValueError):
                            login_json = {}
                        def field_names(value: Any) -> set[str]:
                            if isinstance(value, dict):
                                return {str(key).lower() for key in value} | set().union(*(
                                    field_names(item) for item in value.values()
                                ))
                            if isinstance(value, list):
                                return set().union(*(field_names(item) for item in value))
                            return set()
                        names = field_names(login_json)
                        observed["login_secret_plaintext_present"] = (
                            resolved.password in login_body
                        )
                        observed["login_ciphertext_field_present"] = any(
                            "ciphertext" in name or "encrypted" in name for name in names
                        )
                        observed["stage"] = "login_success"
                        if args.get("login_success_selector"):
                            visible_unique(args["login_success_selector"])
                        else:
                            page.wait_for_load_state("networkidle", timeout=remaining_ms())
                        fragment = urlsplit(page.url).fragment
                        observed["post_login_route_group"] = (
                            fragment.split("/", 2)[1] if fragment.startswith("/")
                            and len(fragment.split("/", 2)) > 1 else ""
                        )
                        observed["phase"] = "crawl"
                        observed["stage"] = "crawl"
                        if safe_url(page.url) and page.url != args["login_page_url"]:
                            queue.append(page.url)
                            queued.add(page.url)
                    while queue and len(pages) < max_pages:
                        if deadline - time.monotonic() < 8:
                            break
                        url = queue.popleft()
                        if url in visited or not safe_url(url):
                            continue
                        if side_effect_url(url):
                            observed["skipped_side_effect_links"] += 1
                            visited.add(url)
                            continue
                        observed["page_blocked_gets"] = 0
                        observed["login_bounce"] = False
                        if gate is not None:
                            if gate.lost_reason:
                                observed["session_lost"] = True
                                blocked_pages.add(url)
                                break
                            gate.begin_page(page, url)
                        try:
                            response = page.goto(url, wait_until="domcontentloaded",
                                                 timeout=remaining_ms())
                            try:
                                page.wait_for_load_state(
                                    "networkidle", timeout=min(remaining_ms(), 2500),
                                )
                            except Exception:
                                page.wait_for_timeout(200)
                        except E2EPreparationError:
                            blocked_pages.add(url)  # deadline: keep what was gathered
                            break
                        except Exception:
                            pages.append({"page_url": url, "status": 0, "forms": [],
                                          "blocked": "navigation_or_permission"})
                            blocked_pages.add(url)
                            continue
                        if (gate is not None and bool(gate.lost_reason)) or gate is None and (
                            observed["login_bounce"] or (
                                urldefrag(page.url).url
                                == urldefrag(args["login_page_url"]).url
                                and urldefrag(url).url != urldefrag(page.url).url
                            )
                        ):
                            # The session ended; later pages would all bounce to login.
                            observed["session_lost"] = True
                            blocked_pages.add(url)
                            break
                        load_blocked_gets = observed["page_blocked_gets"]
                        # A 3xx here is a redirect that was not followed (unchecked hop).
                        if (response is not None and response.status >= 300) or page.url != url:
                            pages.append({"page_url": url, "status": response.status if response
                                          else 0, "forms": [], "blocked": "page_unavailable"})
                            visited.add(url)
                            continue
                        try:
                            # The document token is taken before the inventory and its credit
                            # read with it after: forms and credited requests share a document.
                            doc = gate.document(page) if gate is not None else None
                            data = _clean_inventory(page.evaluate(_INSPECT), secrets)
                            forms = []
                            for form in data["forms"]:
                                declared = urldefrag(form["declared_action_url"]).url
                                form["declared_action_url"] = declared if safe_url(declared) else ""
                                form["transport_verified"] = False
                                forms.append(form)
                            page_data = {
                                "page_url": url, "status": response.status if response else 0,
                                "spa_navigation": response is None,
                                "forms": forms,
                                "unbound_fields": data["unbound_fields"],
                                "unbound_submit_selectors": data["unbound_submit_selectors"],
                                "element_cap_reached": data["element_cap_reached"],
                                "tab_surfaces": [],
                            }
                            signatures = {json.dumps((forms, data["unbound_fields"],
                                                      data["unbound_submit_selectors"]))}
                            main_credit, replaced = 0, False
                            if gate is not None:
                                main_credit = gate.credited(doc)
                                current_doc = gate.document(page)
                                replaced = doc is not None and (
                                    current_doc is None
                                    or current_doc.generation != doc.generation
                                )
                            links = list(data["links"])
                            navigation_routes: list[str] = []
                            for selector in data["navigation_selectors"][:12]:
                                if deadline - time.monotonic() < 8:
                                    break
                                try:
                                    control = page.locator(selector)
                                    if control.count() != 1 or not control.is_visible():
                                        continue
                                    control.click(timeout=min(remaining_ms(), 1000))
                                    page.wait_for_timeout(50)
                                    if page.url != url:
                                        if safe_url(page.url):
                                            navigation_routes.append(page.url)
                                    else:
                                        expanded = _clean_inventory(
                                            page.evaluate(_INSPECT), secrets,
                                        )
                                        links.extend(expanded["links"])
                                        new_controls = [
                                            child for child in expanded["navigation_selectors"]
                                            if child not in data["navigation_selectors"]
                                        ][:5]
                                        for child in new_controls:
                                            if deadline - time.monotonic() < 8:
                                                break
                                            child_control = page.locator(child)
                                            if child_control.count() != 1 or not (
                                                child_control.is_visible()
                                            ):
                                                continue
                                            child_control.click(timeout=min(remaining_ms(), 1000))
                                            page.wait_for_timeout(50)
                                            if page.url != url and safe_url(page.url):
                                                navigation_routes.append(page.url)
                                            page.goto(url, wait_until="domcontentloaded",
                                                      timeout=min(remaining_ms(), 3000))
                                            control = page.locator(selector)
                                            if control.count() != 1 or not control.is_visible():
                                                break
                                            control.click(timeout=min(remaining_ms(), 1000))
                                    page.goto(url, wait_until="domcontentloaded",
                                              timeout=min(remaining_ms(), 3000))
                                except E2EPreparationError as exc:
                                    if exc.stage == "deadline":
                                        raise
                                    page_data["navigation_blocked_count"] = (
                                        page_data.get("navigation_blocked_count", 0) + 1
                                    )
                                except Exception:
                                    page_data["navigation_blocked_count"] = (
                                        page_data.get("navigation_blocked_count", 0) + 1
                                    )
                            page_data["navigation_route_count"] = len(navigation_routes)
                            for selector in data["tab_selectors"]:
                                if deadline - time.monotonic() < 8:
                                    break
                                try:
                                    # Each tab surface needs its own credit: the document
                                    # before the click must be the one inventoried after it,
                                    # and that document must hold an authenticated request.
                                    tab_before = (
                                        gate.document(page) if gate is not None else None
                                    )
                                    visible_unique(selector).click(timeout=remaining_ms())
                                    page.wait_for_timeout(50)
                                    if page.url != url:
                                        raise E2EPreparationError(
                                            "tab", "tab navigated away from current page"
                                        )
                                    tab_data = _clean_inventory(page.evaluate(_INSPECT), secrets)
                                    tab_forms = []
                                    for form in tab_data["forms"]:
                                        declared = urldefrag(form["declared_action_url"]).url
                                        form["declared_action_url"] = (
                                            declared if safe_url(declared) else ""
                                        )
                                        form["transport_verified"] = False
                                        tab_forms.append(form)
                                    signature = json.dumps((
                                        tab_forms, tab_data["unbound_fields"],
                                        tab_data["unbound_submit_selectors"],
                                    ))
                                    tab_fresh = gate is None or _tab_document_credited(
                                        gate, tab_before, gate.document(page),
                                    )
                                    if signature not in signatures and not tab_fresh:
                                        signatures.add(signature)
                                        page_data["unverified_tab_surface_count"] = (
                                            page_data.get("unverified_tab_surface_count", 0)
                                            + 1
                                        )
                                    elif signature not in signatures:
                                        signatures.add(signature)
                                        page_data["tab_surfaces"].append({
                                            "activation_selectors": [selector],
                                            "forms": tab_forms,
                                            "unbound_fields": tab_data["unbound_fields"],
                                            "unbound_submit_selectors": tab_data[
                                                "unbound_submit_selectors"
                                            ],
                                        })
                                    links.extend(tab_data["links"])
                                    page_data["element_cap_reached"] |= tab_data[
                                        "element_cap_reached"
                                    ]
                                except E2EPreparationError as exc:
                                    if exc.stage == "deadline":
                                        raise
                                    page_data["tab_blocked_count"] = (
                                        page_data.get("tab_blocked_count", 0) + 1
                                    )
                                except Exception:
                                    page_data["tab_blocked_count"] = (
                                        page_data.get("tab_blocked_count", 0) + 1
                                    )
                        except E2EPreparationError as exc:
                            if exc.stage != "deadline":
                                raise
                            blocked_pages.add(url)  # deadline: keep pages already inventoried
                            break
                        except Exception:
                            # One hostile page must not discard the whole inventory.
                            pages.append({"page_url": url, "status": 0, "forms": [],
                                          "blocked": "inspect_failed"})
                            visited.add(url)
                            continue
                        observed["skipped_side_effect_links"] += int(
                            data.get("skipped_link_count", 0) or 0
                        )
                        page_data["blocked_get_count"] = load_blocked_gets
                        if gate is not None:
                            _stamp_session_page(
                                page_data, gate, url, doc=doc, main_credit=main_credit,
                                replaced=replaced,
                            )
                        pages.append(page_data)
                        if load_blocked_gets:
                            # Rendered without some reads: revisit once they are approved.
                            blocked_pages.add(url)
                        else:
                            visited.add(url)
                        for link in [*links, *navigation_routes]:
                            if side_effect_url(link):
                                observed["skipped_side_effect_links"] += 1
                                continue
                            if safe_url(link) and link not in visited and link not in queued:
                                queue.append(link)
                                queued.add(link)
                finally:
                    if gate is not None:
                        # Resolve every route still in flight before teardown; the page is
                        # never closed over a paused request (Chromium would release it).
                        gate.abort_inflight(strict=False)
                    browser.close()
        except E2EPreparationError as exc:
            if gate is None:
                return _login_mode_failure(observed, exc)
            return ToolOutput(f"Browser E2E discovery failed at {exc.stage}", is_error=True)
        except Exception as exc:
            if gate is None:
                return _login_mode_failure(observed, exc)
            return ToolOutput(f"Browser E2E discovery failed: {type(exc).__name__}",
                              is_error=True)

        remaining = sorted({url for url in queue if url not in visited} | blocked_pages)
        if gate is not None:
            return _session_discover_result(
                gate, catalog, run_id, pages, visited, remaining, observed,
                commit=lambda: _remember(lock, visited_by_run, pending_by_run, attempt_key,
                                         visited, remaining),
            )
        for page_data in pages:
            catalog.add_page(run_id, args["credential_id"], page_data, secrets=secrets)
        with lock:
            visited_by_run.setdefault(attempt_key, set()).update(visited)
            pending_by_run[attempt_key] = set(remaining)
        route_group = observed.get("post_login_route_group", "")
        return ToolOutput(json.dumps({
            "pages": [_public_page(page, secrets) for page in pages],
            "visited_page_count": len(visited),
            "pending_page_urls": [
                sanitize_url_metadata(url, secrets) for url in remaining[:50]
            ],
            "pending_count": len(remaining),
            "candidate_count": catalog.list(
                run_id, pending_only=False, offset=0, limit=1,
            )["total_count"],
            "login_status": observed.get("login_status", 0),
            "login_secret_plaintext_present": observed.get(
                "login_secret_plaintext_present", False,
            ),
            "login_ciphertext_field_present": observed.get(
                "login_ciphertext_field_present", False,
            ),
            "post_login_route_group": (
                route_group if _ROUTE_GROUP.fullmatch(route_group or "") else ""
            ),
            "blocked_get_count": observed.get("blocked_get_count", 0),
            "blocked_get_urls": observed["blocked_get_urls"],
            "static_subresource_count": observed["static_subresources"],
            "redirects_blocked": observed["redirects_blocked"],
            "skipped_side_effect_link_count": observed["skipped_side_effect_links"],
            "session_lost": bool(observed.get("session_lost")),
            "truncated": bool(remaining) or any(page.get("element_cap_reached") for page in pages),
            "note": "Form action is a DOM lead, not a verified POST transport.",
        }))

    return run, credential_ids


def _login_mode_failure(observed: Mapping[str, Any], exc: BaseException) -> ToolOutput:
    """Actionable login-mode failure (BUG-23): the stage reached, a fixed cause and bounded,
    sanitized request counters. A Playwright message (selectors, call log, page text) is never
    echoed; `blocked_get_urls` was sanitized when it was recorded."""
    stage = str(observed.get("stage") or "browser")
    if isinstance(exc, E2EPreparationError):
        cause = str(exc)  # fixed internal reasons only
        if exc.stage in {"deadline", "browser", "input_validation"}:
            stage = exc.stage
    else:
        cause = type(exc).__name__
    hint = _STAGE_HINTS.get(stage, "")
    blocked = list(observed.get("blocked_get_urls", []))
    if blocked:
        hint += (
            "; GETs refused by policy are sampled in blocked_get_urls: request http_request GET "
            "approvals for the ones the page needs, or report the gap"
        )
    diagnostic = {
        "stage": stage,
        "cause": cause,
        "login_post_sent": bool(observed.get("login_posts")),
        "login_status": int(observed.get("login_status", 0) or 0),
        "blocked_get_count": int(observed.get("blocked_get_count", 0) or 0),
        "blocked_get_urls": blocked,
        "static_subresource_count": int(observed.get("static_subresources", 0) or 0),
        "redirects_blocked": int(observed.get("redirects_blocked", 0) or 0),
        "hint": hint.lstrip("; "),
    }
    return ToolOutput(
        f"Browser E2E discovery failed at {stage}: {cause}; diagnostic: "
        + json.dumps(diagnostic, sort_keys=True),
        is_error=True,
    )


def _remember(
    lock: Lock, visited_by_run: dict[tuple[Any, ...], set[str]],
    pending_by_run: dict[tuple[Any, ...], set[str]], key: tuple[Any, ...],
    visited: set[str], remaining: list[str],
) -> None:
    with lock:
        visited_by_run.setdefault(key, set()).update(visited)
        pending_by_run[key] = set(remaining)


def _stamp_session_page(
    page_data: dict[str, Any], gate: SessionGate, url: str, *,
    doc: DocToken | None, main_credit: int, replaced: bool,
) -> None:
    """Host-stamped provenance of one session page (design v5 §4.1)."""
    if doc is None:
        reason = "left_url"
    elif main_credit < 1:
        reason = "document_replaced" if replaced else "no_authenticated_request"
    elif gate.lost_reason or not gate.check(url)[0]:
        reason = "session_lost"
    else:
        reason = ""
    page_data["authenticated"] = not reason
    page_data["authenticated_request_count"] = main_credit if not reason else 0
    if reason:
        page_data["unauthenticated_reason"] = reason
    # Tab surfaces were credited one by one at inventory time (`_tab_document_credited`);
    # an unauthenticated page is not cataloged at all.


def _tab_document_credited(
    gate: SessionGate, before: DocToken | None, after: DocToken | None,
) -> bool:
    """A tab surface is authenticated only when the click did not replace the document
    (same navigation generation before and after) and that very document holds credit.
    Credit is never inherited from an earlier document or an earlier tab's document."""
    return (
        before is not None and after is not None
        and before.generation == after.generation and before.page_url == after.page_url
        and gate.credited(after) >= 1
    )


def _session_discover_result(
    gate: SessionGate,
    catalog: BrowserE2ECatalog,
    run_id: str,
    pages: list[dict[str, Any]],
    visited: set[str],
    remaining: list[str],
    observed: dict[str, Any],
    *,
    commit: Callable[[], None],
) -> dict[str, Any]:
    """Catalog only authenticated pages of a presented session; the mapping is sealed by
    `run_sealed` on its way out."""
    secrets = gate.seal.values()
    binding = gate.binding
    unusable = "" if gate.presented else "session_not_presented"
    refused = 0
    if not unusable:
        for page_data in pages:
            if not page_data.get("authenticated"):
                continue
            refused += catalog.add_page(
                run_id, binding.owner, page_data, secrets=secrets,
                session={
                    "auth_mode": "session", "account_id": binding.account_id,
                    "session_ref": binding.session_ref,
                    "authenticated_request_count": page_data["authenticated_request_count"],
                    "discovered_by": SESSION_DISCOVER_TOOL,
                },
                seal=gate.seal,
            )
    commit()
    public_pages = []
    for page_data in pages:
        public = _public_page(page_data, secrets)
        public.setdefault("authenticated", False)
        if not public["authenticated"]:
            public.setdefault("unauthenticated_reason", "no_authenticated_request")
        public_pages.append(public)
    return {
        "auth_mode": "session",
        # The model sees the display alias; the catalog row above keeps the private ID.
        "account_id": gate.account_label,
        "session_ref": binding.session_ref,
        "pages": public_pages,
        "visited_page_count": len(visited),
        "pending_page_urls": [sanitize_url_metadata(url, secrets) for url in remaining[:50]],
        "pending_count": len(remaining),
        "candidate_count": catalog.list(
            run_id, pending_only=False, offset=0, limit=1,
        )["total_count"],
        "blocked_get_count": observed.get("blocked_get_count", 0),
        "redirects_blocked": observed["redirects_blocked"],
        "skipped_side_effect_link_count": observed["skipped_side_effect_links"],
        "session_lost": bool(gate.lost_reason),
        "lost_reason": gate.lost_reason,
        "session_unusable": unusable,
        "catalog_refused_count": refused,
        **gate.counters(),
        "truncated": bool(remaining) or any(page.get("element_cap_reached") for page in pages),
        "note": (
            "Session discovery: a page is cataloged only when its own document made an "
            "authenticated request that succeeded. Form action is a DOM lead, not a verified "
            "POST transport; discovery output is never verdict evidence."
        ),
    }


def browser_e2e_discover_tool(
    policy: PolicyConfig,
    guard: PolicyGuard,
    store: TransactionStore,
    credentials: Mapping[str, CredentialReference],
    catalog: BrowserE2ECatalog,
) -> ToolSpec:
    """Crawl authenticated same-origin GET pages without sending action POSTs."""
    run, credential_ids = _discover_runner(policy, guard, store, credentials, catalog)

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        out = run(args, context, gate=None)
        return out if isinstance(out, ToolOutput) else ToolOutput(json.dumps(out))

    return ToolSpec(
        name="browser_e2e_discover",
        description=(
            "After an approved login, crawl bounded same-origin GET pages in one isolated "
            "browser session and inventory visible form fields, submit controls, and links. "
            "Action POSTs and WebSockets are blocked. Resume pending pages in later calls. "
            "Declared form actions are unverified leads. No session token format is assumed. "
            "The approval is the login POST: url defaults to login_url. Each page document "
            "and XHR/fetch GET spends an http_request GET grant; the page's own same-origin "
            "scripts, styles, images and fonts load without one. A failure names its stage "
            "and lists refused GETs in blocked_get_urls."
        ),
        parameters={
            "type": "object",
            "properties": {
                "method": {"const": "POST"},
                "url": {
                    "type": "string",
                    "description": "Optional; the approved login POST URL, always equal to "
                                   "login_url. Omit it to use login_url.",
                },
                "login_url": {
                    "type": "string",
                    "description": "The POST URL the login form really sends (observed).",
                },
                "login_page_url": {
                    "type": "string",
                    "description": "The page that renders the login form; needs a GET grant.",
                },
                "companion_status_url": {"type": "string"},
                "seed_urls": {"type": "array", "items": {"type": "string"},
                              "minItems": 1, "maxItems": 10},
                "credential_id": {"type": "string", "enum": list(credential_ids)},
                "login_activations": {"type": "array", "items": {"type": "string"},
                                      "maxItems": 3},
                "user_selector": {"type": "string"},
                "password_selector": {"type": "string"},
                "login_submit_selector": {"type": "string"},
                "login_success_selector": {"type": "string"},
                "max_pages": {"type": "integer", "minimum": 1, "maximum": 30},
            },
            "required": ["login_url", "login_page_url", "seed_urls",
                         "credential_id", "user_selector", "password_selector",
                         "login_submit_selector"],
            "additionalProperties": False,
        },
        handler=handler,
        mutating=True,
        url_params=("url", "login_url", "login_page_url", "companion_status_url"),
        timeout_s=90,
        resolve_arguments=resolve_login_mode_arguments,
    )


def resolve_login_mode_arguments(args: dict[str, Any], _context: ToolContext) -> dict[str, Any]:
    """`ToolSpec.resolve_arguments` of `browser_e2e_discover` (BUG-23).

    The only POST this tool sends is the login POST, so the approved `url` is `login_url`.
    An omitted `url`/`method` is filled before the policy guard checks the call; a `url`
    naming anything else is refused here, before any grant is spent, instead of reaching the
    guard as an unapproved POST to some page."""
    login_url = args.get("login_url")
    if "url" not in args:
        args["url"] = login_url
    elif args["url"] != login_url:
        raise ValueError(
            "url is the approved login POST and must equal login_url; omit url or set it "
            "to login_url"
        )
    args.setdefault("method", "POST")
    return args


SESSION_DISCOVER_TOOL = "browser_e2e_session_discover"
COMPANION_STATUS_URL_DESCRIPTION = (
    "Optional loopback status endpoint (for example http://127.0.0.1:18443/status) that "
    "the target page polls with a single ?nonce= query to unlock normal use. It must be "
    "loopback, in policy scope, and free of query, fragment and userinfo; each GET or CORS "
    "preflight to it needs an http_request GET approval. The host never sends the session "
    "bearer or cookies to it."
)
AUTH_CONTEXT_ID_DESCRIPTION = (
    "Non-secret opaque handle returned by browser_login / auth_context_handoff. It selects "
    "a host-held verified account context and is re-bound to this run, origin and worker "
    "profile on every use. It is not a token: never pass a token, cookie or password here. "
    "Secrets are supplied only through value_env."
)


def browser_e2e_session_discover_tool(
    policy: PolicyConfig,
    guard: PolicyGuard,
    store: TransactionStore,
    catalog: BrowserE2ECatalog,
    sessions: BrowserSessions,
) -> ToolSpec:
    """Session-mode sibling of browser_e2e_discover: no login, no POST, mutating=False."""
    run, _credential_ids = _discover_runner(policy, guard, store, {}, catalog)

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        return sessions.run_sealed(
            SESSION_DISCOVER_TOOL, context, args,
            lambda gate: run(args, context, gate=gate),
        )

    return ToolSpec(
        name=SESSION_DISCOVER_TOOL,
        description=(
            "Crawl bounded same-origin GET pages as an account that browser_login and "
            "auth_context_handoff already verified, with no login and no POST. The host "
            "injects the session per request; the page never holds the real credential. "
            "Each page and redirect hop needs an http_request GET approval. A page is "
            "cataloged only when its own document made an authenticated request that "
            "succeeded; that shows the server accepted the session, not that the page "
            "differs from an anonymous one. Output is a lead source, never verdict evidence. "
            "auth_context_id: " + AUTH_CONTEXT_ID_DESCRIPTION
        ),
        parameters={
            "type": "object",
            "properties": {
                "auth_context_id": {"type": "string"},
                "url": {"type": "string"},
                "seed_urls": {"type": "array", "items": {"type": "string"},
                              "minItems": 0, "maxItems": 9},
                "max_pages": {"type": "integer", "minimum": 1, "maximum": 30},
                "companion_status_url": {
                    "type": "string", "description": COMPANION_STATUS_URL_DESCRIPTION,
                },
            },
            "required": ["auth_context_id", "url"],
            "additionalProperties": False,
        },
        handler=handler,
        mutating=False,
        url_params=("url", "companion_status_url"),
        timeout_s=90,
        resolve_arguments=sessions.preflight_for(SESSION_DISCOVER_TOOL),
    )
