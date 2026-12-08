"""Bounded, read-only authenticated browser inventory for E2E form candidates."""

from __future__ import annotations

import hashlib
import json
import time
from collections import deque
from collections.abc import Mapping
from threading import Lock
from typing import Any
from urllib.parse import urldefrag, urlsplit

from base_harness.config import CredentialReference, PolicyConfig
from base_harness.policy.guard import DefaultPolicyGuard
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from .browser_permissions import (
    grant_scoped_loopback_access,
    route_companion_status,
    valid_companion_status_url,
)
from .credential_refs import (
    CredentialResolutionError,
    is_password_input_handle,
    resolve_login_credentials,
    snapshot_login_credentials,
)
from .e2e_body import E2EPreparationError, _browser, _origin

_INSPECT = """() => {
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
  const forms = [...document.querySelectorAll('form')].slice(0, 30).map(form => ({
    form_selector: selector(form), method: (form.method || 'get').toUpperCase(),
    declared_action_url: form.action || '',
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
      && !/로그아웃|logout|sign out/i.test(el.textContent || ''))
    .sort((a,b) => Number(Boolean(b.closest('nav, [role=navigation]')))
      - Number(Boolean(a.closest('nav, [role=navigation]'))))
    .slice(0, 30).map(selector);
  const links = [...document.querySelectorAll('a[href]')].slice(0, 200)
    .map(el => el.href);
  return {forms, unbound_fields: outside.slice(0, 20),
          unbound_submit_selectors: buttons, links,
          tab_selectors: tabs.slice(0, 10).map(selector),
          navigation_selectors: navigation,
          element_cap_reached: document.querySelectorAll('form').length > 30
            || document.querySelectorAll('a[href]').length > 200 || tabs.length > 10
            || navigation.length >= 30};
}"""


class BrowserE2ECatalog:
    """Run-local form inventory; a DOM action is never treated as a verified transport."""

    def __init__(self) -> None:
        self._entries: dict[str, dict[str, dict[str, Any]]] = {}
        self._lock = Lock()

    def add_page(self, run_id: str, credential_id: str, page: dict[str, Any]) -> None:
        url = page["page_url"]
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
            } for form in surface.get("forms", [])
              for submit_selector in form["submit_selectors"])
            if surface.get("unbound_submit_selectors"):
                candidates.extend({
                    "kind": "unbound", "form_selector": "",
                    "fields": surface["unbound_fields"],
                    "submit_selectors": [submit_selector],
                    "declared_action_url": "", "transport_verified": False,
                    "activation_selectors": activations,
                } for submit_selector in surface["unbound_submit_selectors"])
        with self._lock:
            entries = self._entries.setdefault(run_id, {})
            for item in candidates:
                identity = (
                    f"{credential_id}\0{url}\0{item['form_selector']}\0"
                    f"{item['kind']}\0{item['activation_selectors']}\0"
                    f"{item['submit_selectors'][0]}"
                )
                candidate_id = hashlib.sha256(identity.encode()).hexdigest()[:20]
                entries.setdefault(candidate_id, {
                    "candidate_id": candidate_id, "credential_id": credential_id,
                    "page_url": url, "status": "pending", **item,
                })

    def matches(
        self, run_id: str, candidate_id: str, credential_id: str,
        page_url: str, submit_selector: str, target_url: str,
        activation_selectors: list[str],
    ) -> bool:
        with self._lock:
            item = self._entries.get(run_id, {}).get(candidate_id)
            if not item or item["credential_id"] != credential_id:
                return False
            if item["page_url"] != page_url or submit_selector not in item["submit_selectors"]:
                return False
            if item["activation_selectors"] != activation_selectors:
                return False
            observed_target = item.get("observed_target_url")
            return not observed_target or observed_target == target_url

    def mark_executed(self, run_id: str, candidate_id: str, target_url: str) -> None:
        with self._lock:
            item = self._entries[run_id][candidate_id]
            item["status"] = "executed"
            item["observed_target_url"] = target_url
            item["transport_verified"] = True

    def get(self, run_id: str, candidate_id: str) -> dict[str, Any] | None:
        with self._lock:
            item = self._entries.get(run_id, {}).get(candidate_id)
            return dict(item) if item else None

    def record_probe(self, run_id: str, candidate_id: str, target_url: str) -> None:
        with self._lock:
            item = self._entries[run_id][candidate_id]
            item["observed_target_url"] = target_url
            item["transport_verified"] = True

    def list(self, run_id: str, *, pending_only: bool, offset: int, limit: int) -> dict[str, Any]:
        with self._lock:
            values = sorted(self._entries.get(run_id, {}).values(),
                            key=lambda item: item["candidate_id"])
            pending = [item for item in values if item["status"] == "pending"]
            selected = pending if pending_only else values
            return {
                "total_count": len(values), "pending_count": len(pending),
                "offset": offset, "returned_count": len(selected[offset:offset + limit]),
                "candidates": [dict(item) for item in selected[offset:offset + limit]],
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


def browser_e2e_discover_tool(
    policy: PolicyConfig,
    guard: DefaultPolicyGuard,
    store: TransactionStore,
    credentials: Mapping[str, CredentialReference],
    catalog: BrowserE2ECatalog,
) -> ToolSpec:
    """Crawl authenticated same-origin GET pages without sending action POSTs."""
    credential_map, credential_ids = snapshot_login_credentials(credentials)
    visited_by_run: dict[tuple[str, str], set[str]] = {}
    pending_by_run: dict[tuple[str, str], set[str]] = {}
    lock = Lock()

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            return ToolOutput("Browser E2E discovery requires Playwright", is_error=True)
        try:
            origin = _origin(args["login_page_url"])
            parts = urlsplit(args["login_page_url"])
            if parts.scheme != "https" and parts.hostname not in {
                "127.0.0.1", "localhost", "::1",
            }:
                raise E2EPreparationError("scope", "HTTPS or loopback required")
            if args["url"] != args["login_url"]:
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
            return ToolOutput(f"Browser E2E discovery rejected: {type(exc).__name__}",
                              is_error=True)

        run_id = store.cookie_run_id(context.run_id)
        attempt_key = (run_id, args["credential_id"])
        with lock:
            visited = set(visited_by_run.get(attempt_key, set()))
            pending = set(pending_by_run.get(attempt_key, set()))
        store.register_run_secrets(context.run_id, resolved.password)
        queue = deque(sorted(pending | set(args["seed_urls"])))
        queued = set(queue)
        observed: dict[str, Any] = {"phase": "login", "login_posts": 0, "requests": 0}
        pages: list[dict[str, Any]] = []
        blocked_pages: set[str] = set()
        max_pages = min(int(args.get("max_pages", 20)), 30)
        deadline = time.monotonic() + min(context.timeout_s or 90, 90)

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

        def route_request(route: Any) -> None:
            request = route.request
            observed["requests"] += 1
            if route_companion_status(
                route, args.get("companion_status_url", ""), policy, guard,
                context.run_id,
            ):
                return
            if observed["requests"] > 500 or not safe_url(
                request.url, allow_query=True, allow_hash=False,
            ):
                route.abort()
            elif request.method == "GET":
                read_spec = ToolSpec(
                    name="http_request", description="", parameters={},
                    handler=lambda _args, _context: ToolOutput(""),
                    url_params=("url",),
                )
                decision = guard.check(
                    read_spec, {"method": "GET", "url": request.url},
                    worker_run_id=context.run_id,
                )
                if decision.allowed:
                    route.continue_()
                else:
                    observed["blocked_get_count"] = observed.get("blocked_get_count", 0) + 1
                    route.abort()
            elif (
                request.method == "POST" and request.url == args["login_url"]
                and observed["phase"] == "login" and observed["login_posts"] == 0
            ):
                observed["login_posts"] += 1
                route.continue_()
            else:
                route.abort()

        try:
            with sync_playwright() as playwright:
                browser = _browser(playwright)
                try:
                    browser_context = browser.new_context(service_workers="block")
                    grant_scoped_loopback_access(browser_context, policy, origin)
                    browser_context.route("**/*", route_request)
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

                    page.goto(args["login_page_url"], wait_until="domcontentloaded",
                              timeout=remaining_ms())
                    for selector in args.get("login_activations", []):
                        visible_unique(selector).click(timeout=remaining_ms())
                    user = visible_unique(args["user_selector"])
                    password = visible_unique(args["password_selector"])
                    submit = visible_unique(args["login_submit_selector"])
                    if not is_password_input_handle(password):
                        raise E2EPreparationError("login", "password field is not type=password")
                    user.fill(resolved.user_id, timeout=remaining_ms())
                    password.fill(resolved.password, timeout=remaining_ms())
                    with page.expect_response(
                        lambda response: response.url == args["login_url"]
                        and response.request.method == "POST", timeout=remaining_ms(),
                    ) as pending_login:
                        submit.click(timeout=remaining_ms())
                    if observed["login_posts"] != 1 or not (
                        200 <= pending_login.value.status < 300
                    ):
                        raise E2EPreparationError("login", "login did not succeed")
                    observed["login_status"] = pending_login.value.status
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
                    if safe_url(page.url) and page.url != args["login_page_url"]:
                        queue.append(page.url)
                        queued.add(page.url)
                    while queue and len(pages) < max_pages:
                        if deadline - time.monotonic() < 8:
                            break
                        url = queue.popleft()
                        if url in visited or not safe_url(url):
                            continue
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
                            raise
                        except Exception:
                            pages.append({"page_url": url, "status": 0, "forms": [],
                                          "blocked": "navigation_or_permission"})
                            blocked_pages.add(url)
                            continue
                        if (response is not None and response.status >= 400) or page.url != url:
                            pages.append({"page_url": url, "status": response.status if response
                                          else 0, "forms": [], "blocked": "page_unavailable"})
                            visited.add(url)
                            continue
                        data = page.evaluate(_INSPECT)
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
                                    expanded = page.evaluate(_INSPECT)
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
                                visible_unique(selector).click(timeout=remaining_ms())
                                page.wait_for_timeout(50)
                                if page.url != url:
                                    raise E2EPreparationError(
                                        "tab", "tab navigated away from current page"
                                    )
                                tab_data = page.evaluate(_INSPECT)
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
                                if signature not in signatures:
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
                        pages.append(page_data)
                        visited.add(url)
                        for link in [*links, *navigation_routes]:
                            if safe_url(link) and link not in visited and link not in queued:
                                queue.append(link)
                                queued.add(link)
                finally:
                    browser.close()
        except E2EPreparationError as exc:
            return ToolOutput(f"Browser E2E discovery failed at {exc.stage}", is_error=True)
        except Exception as exc:
            return ToolOutput(f"Browser E2E discovery failed: {type(exc).__name__}",
                              is_error=True)

        remaining = sorted({url for url in queue if url not in visited} | blocked_pages)
        for page_data in pages:
            catalog.add_page(run_id, args["credential_id"], page_data)
        with lock:
            visited_by_run.setdefault(attempt_key, set()).update(visited)
            pending_by_run[attempt_key] = set(remaining)
        return ToolOutput(json.dumps({
            "pages": pages,
            "visited_page_count": len(visited),
            "pending_page_urls": remaining[:50],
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
            "post_login_route_group": observed.get("post_login_route_group", ""),
            "blocked_get_count": observed.get("blocked_get_count", 0),
            "truncated": bool(remaining) or any(page.get("element_cap_reached") for page in pages),
            "note": "Form action is a DOM lead, not a verified POST transport.",
        }))

    return ToolSpec(
        name="browser_e2e_discover",
        description=(
            "After an approved login, crawl bounded same-origin GET pages in one isolated "
            "browser session and inventory visible form fields, submit controls, and links. "
            "Action POSTs and WebSockets are blocked. Resume pending pages in later calls. "
            "Declared form actions are unverified leads. No session token format is assumed."
        ),
        parameters={
            "type": "object",
            "properties": {
                "method": {"const": "POST"},
                "url": {"type": "string"},
                "login_url": {"type": "string"},
                "login_page_url": {"type": "string"},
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
            "required": ["method", "url", "login_url", "login_page_url", "seed_urls",
                         "credential_id", "user_selector", "password_selector",
                         "login_submit_selector"],
            "additionalProperties": False,
        },
        handler=handler,
        mutating=True,
        url_params=("url", "login_url", "login_page_url", "companion_status_url"),
        timeout_s=90,
    )
