"""Abort an app-generated action POST to learn its transport without a write."""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, Any
from urllib.parse import urldefrag, urlsplit

from base_harness.config import CredentialReference, PolicyConfig
from base_harness.protocols import PolicyGuard
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

if TYPE_CHECKING:
    from base_harness.tools.browser_session import BrowserSessions, SessionGate

from .browser_e2e_discover import (
    AUTH_CONTEXT_ID_DESCRIPTION,
    COMPANION_STATUS_URL_DESCRIPTION,
    BrowserE2ECatalog,
    credential_owner,
)
from .browser_permissions import (
    contains_secret_form,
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
from .e2e_body import (
    E2EPreparationError,
    _browser,
    _field_value,
    _origin,
    fill_browser_control,
)
from .e2e_verdict import (
    FieldInput,
    collect_page_ignored_values,
    evaluate_e2e_verdict,
    read_locator_dom_attrs,
    read_request_body_bytes,
)


def _probe_runner(
    policy: PolicyConfig,
    guard: PolicyGuard,
    store: TransactionStore,
    credentials: Mapping[str, CredentialReference],
    catalog: BrowserE2ECatalog,
) -> tuple[Callable[..., ToolOutput], tuple[str, ...]]:
    """One probe body for both modes; `gate=None` runs the login-mode statements unchanged."""
    credential_map, credential_ids = snapshot_login_credentials(credentials)

    def run(
        args: dict[str, Any], context: ToolContext, *, gate: SessionGate | None = None,
    ) -> ToolOutput:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            return ToolOutput("Browser E2E probe requires Playwright", is_error=True)
        if gate is not None:
            try:
                origin = gate.binding.origin
                run_id = gate.binding.run_id
                owner = gate.binding.owner
                candidate = catalog.get(run_id, args["candidate_id"], owner)
                if not candidate:
                    raise E2EPreparationError("candidate", "candidate not found for account")
                if args["url"] != candidate["page_url"]:
                    raise E2EPreparationError("candidate", "url must equal the candidate page")
                urls = [candidate["page_url"], *args.get("resource_urls", [])]
                if any(
                    _origin(url) != origin or urlsplit(url).query or urlsplit(url).fragment
                    or policy.url_scope_error("url", url) is not None
                    for url in urls
                ) or not valid_companion_status_url(
                    args.get("companion_status_url", ""), policy,
                ):
                    raise E2EPreparationError("scope", "URL outside exact origin/scope")
                candidate_fields = {item["selector"] for item in candidate["fields"]}
                if any(field["selector"] not in candidate_fields for field in args["fields"]):
                    raise E2EPreparationError("candidate", "field not in discovered candidate")
            except (E2EPreparationError, TypeError, ValueError) as exc:
                return ToolOutput(f"Browser E2E probe rejected: {type(exc).__name__}",
                                  is_error=True)
        else:
            try:
                origin = _origin(args["login_page_url"])
                parts = urlsplit(args["login_page_url"])
                if parts.scheme != "https" and parts.hostname not in {
                    "127.0.0.1", "localhost", "::1",
                }:
                    raise E2EPreparationError("scope", "HTTPS or loopback required")
                if args["url"] != args["login_url"]:
                    raise E2EPreparationError("scope", "approval URL must be login URL")
                run_id = store.cookie_run_id(context.run_id)
                owner = credential_owner(args["credential_id"])
                candidate = catalog.get(run_id, args["candidate_id"], owner)
                if not candidate or candidate["credential_id"] != args["credential_id"]:
                    raise E2EPreparationError("candidate", "candidate not found for account")
                urls = [args["login_page_url"], args["login_url"], candidate["page_url"]]
                urls.extend(args.get("resource_urls", []))
                # Allowlist entries are query-free paths; a listed resource may still load
                # with a query (cache busting), as in browser_e2e_flow. Each GET is guarded.
                if any(
                    _origin(url) != origin or urlsplit(url).query or urlsplit(url).fragment
                    or policy.url_scope_error("url", url) is not None
                    for url in urls
                ) or not valid_companion_status_url(
                    args.get("companion_status_url", ""), policy,
                ):
                    raise E2EPreparationError("scope", "URL outside exact origin/scope")
                resolved = resolve_login_credentials(
                    {"credential_id": args["credential_id"]}, credential_map,
                    login_url=args["login_url"], page_url=args["login_page_url"],
                )
                candidate_fields = {item["selector"] for item in candidate["fields"]}
                if any(field["selector"] not in candidate_fields for field in args["fields"]):
                    raise E2EPreparationError("candidate", "field not in discovered candidate")
            except (E2EPreparationError, CredentialResolutionError, TypeError, ValueError) as exc:
                return ToolOutput(f"Browser E2E probe rejected: {type(exc).__name__}",
                                  is_error=True)

        if gate is None:
            store.register_run_secrets(context.run_id, resolved.password)
            allowed_gets = {urldefrag(args["login_page_url"]).url,
                            urldefrag(candidate["page_url"]).url,
                            *args.get("resource_urls", [])}
        else:
            allowed_gets = {urldefrag(candidate["page_url"]).url, *args.get("resource_urls", [])}
        observed: dict[str, Any] = {
            "phase": "login" if gate is None else "action_preparing", "login_posts": 0,
            "requests": 0, "action_posts": [], "redirects_blocked": 0,
        }
        field_inputs: list[FieldInput] = []
        ignored: set[str] = set()
        # Finish (and close the browser) before the executor's own timeout fires.
        budget_s = min(context.timeout_s or 90, 90)
        deadline = time.monotonic() + max(1.0, budget_s - 2)
        secrets = [resolved.password] if gate is None else list(gate.seal.values())
        spend: Callable[[str, Callable[[], bool]], bool] = (
            gate.authorize if gate is not None else (lambda _url, check: check())
        )
        forward: Callable[[Any, Callable[[str], bool]], str] = (
            gate.forward if gate is not None else forward_without_redirect
        )

        def remaining_ms() -> int:
            remaining = int((deadline - time.monotonic()) * 1000)
            if remaining < 1000:
                raise E2EPreparationError("deadline", "probe timed out")
            return min(remaining, 10000)

        def in_scope(url: str) -> bool:
            try:
                return _origin(url) == origin and policy.url_scope_error("url", url) is None
            except (E2EPreparationError, TypeError, ValueError):
                return False

        def listed_get(url: str) -> bool:
            try:
                bare = urlsplit(url)._replace(query="", fragment="").geturl()
            except ValueError:
                return False
            return in_scope(url) and bare in allowed_gets

        def read_allowed(url: str) -> bool:
            allowed = spend(url, lambda: guard_check(
                guard, read_request_spec(), {"method": "GET", "url": url}, context.run_id,
            ).allowed)
            if not allowed and (gate is None or not gate.lost_reason):
                observed["blocked_get_count"] = observed.get("blocked_get_count", 0) + 1
            return allowed

        def redirect_hop_allowed(url: str) -> bool:
            observed["requests"] += 1
            return observed["requests"] <= 100 and listed_get(url) and read_allowed(url)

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
            method, url = request.method, request.url
            if observed["requests"] > 100:
                route.abort()
                return
            if _companion(route):
                return
            scoped = in_scope(url)
            if not scoped:
                route.abort()
            elif method == "GET" and listed_get(url):
                if read_allowed(url):
                    if forward(route, redirect_hop_allowed) == "redirect_blocked":
                        observed["redirects_blocked"] += 1
                else:
                    route.abort()
            elif gate is None and method == "POST" and url == args["login_url"]:
                observed["login_posts"] += 1
                if observed["phase"] == "login" and observed["login_posts"] == 1:
                    if forward_without_redirect(route, lambda _url: False) != "delivered":
                        observed["redirects_blocked"] += 1
                else:
                    route.abort()
            elif method == "POST":
                if observed["phase"] == "probe" and len(observed["action_posts"]) < 10:
                    # Every action POST is aborted; all are kept so that a heartbeat or a
                    # preliminary step POST is never mistaken for the action transport.
                    body, decode_ok = read_request_body_bytes(request)
                    observed["action_posts"].append({
                        "url": url, "body": body, "decode_ok": decode_ok,
                        "content_type": request.headers.get("content-type", ""),
                        "content_encoding": request.headers.get("content-encoding", ""),
                    })
                route.abort()
            else:
                if method == "GET":
                    blocked = observed.setdefault("blocked_unlisted_get_paths", set())
                    if len(blocked) < 10:
                        blocked.add(urlsplit(url).path)
                route.abort()

        try:
            with sync_playwright() as playwright:
                observed["step"] = "browser_launch"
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
                    if gate is not None:
                        gate.install(browser_context, page)
                    else:
                        page.on(
                            "response",
                            lambda response: observed.update({
                                "login_response_status": response.status,
                                "login_response_method": response.request.method,
                            }) if response.url == args["login_url"] else None,
                        )
                        page.on(
                            "requestfailed",
                            lambda request: observed.__setitem__(
                                "login_request_failed", True,
                            ) if request.url == args["login_url"] else None,
                        )

                    def visible_unique(selector: str) -> Any:
                        control = page.locator(selector)
                        control.first.wait_for(state="visible", timeout=remaining_ms())
                        if control.count() != 1:
                            raise E2EPreparationError("selector", "selector is not unique")
                        return control

                    if gate is None:
                        observed["step"] = "login_page"
                        page.goto(args["login_page_url"], wait_until="domcontentloaded",
                                  timeout=remaining_ms())
                        for selector in args.get("login_activations", []):
                            visible_unique(selector).click(timeout=remaining_ms())
                        user = visible_unique(args["user_selector"])
                        password = visible_unique(args["password_selector"])
                        submit = visible_unique(args["login_submit_selector"])
                        if not is_password_input_handle(password):
                            raise E2EPreparationError(
                                "login", "password field is not type=password",
                            )
                        user.fill(resolved.user_id, timeout=remaining_ms())
                        password.fill(resolved.password, timeout=remaining_ms())
                        observed["step"] = "login_submit"
                        with page.expect_response(
                            lambda response: response.url == args["login_url"]
                            and response.request.method == "POST", timeout=remaining_ms(),
                        ) as pending_login:
                            submit.click(timeout=remaining_ms())
                        if observed["login_posts"] != 1 or not (
                            200 <= pending_login.value.status < 300
                        ):
                            raise E2EPreparationError("login", "login did not succeed")
                        observed["step"] = "login_success_marker"
                        if args.get("login_success_selector"):
                            visible_unique(args["login_success_selector"])
                        else:
                            page.wait_for_load_state("networkidle", timeout=remaining_ms())
                    observed["phase"] = "action_preparing"
                    observed["step"] = "action_page"
                    page.goto(candidate["page_url"], wait_until="domcontentloaded",
                              timeout=remaining_ms())
                    if page.url != candidate["page_url"]:
                        raise E2EPreparationError("action", "action page was not reached")
                    for selector in candidate["activation_selectors"]:
                        visible_unique(selector).click(timeout=remaining_ms())
                    if page.url != candidate["page_url"]:
                        raise E2EPreparationError("action", "activation left action page")
                    ignored = set(collect_page_ignored_values(page))
                    observed["step"] = "field_input"
                    for field in args["fields"]:
                        value = _field_value(field)
                        sensitive = "value_env" in field or bool(field.get("sensitive"))
                        if sensitive:
                            store.register_run_secrets(context.run_id, value)
                            secrets.append(value)
                            if gate is not None:
                                # Before the renderer holds it: no later URL, header or
                                # companion request may carry it, and no output either.
                                gate.add_sensitive(value)
                        dom_name, dom_id = read_locator_dom_attrs(page, field["selector"])
                        field_inputs.append(FieldInput(
                            selector=field["selector"], value=value, sensitive=sensitive,
                            dom_name=field.get("request_field") or dom_name, dom_id=dom_id,
                        ))
                        fill_browser_control(
                            visible_unique(field["selector"]), value,
                            timeout_ms=remaining_ms(),
                        )
                    observed["phase"] = "probe"
                    observed["step"] = "action_submit"
                    submit_selector = candidate["submit_selectors"][0]
                    with page.expect_request(
                        lambda request: request.method == "POST"
                        and request.url != args.get("login_url"), timeout=remaining_ms(),
                    ):
                        visible_unique(submit_selector).click(timeout=remaining_ms())
                    # Settle window: collect every POST the click produced, not the first.
                    page.wait_for_timeout(min(800, max(0, remaining_ms() - 1000)))
                finally:
                    if gate is not None:
                        # Resolve every route still in flight before teardown; the page is
                        # never closed over a paused request (Chromium would release it).
                        gate.abort_inflight(strict=False)
                    browser.close()
        except E2EPreparationError as exc:
            return ToolOutput(f"Browser E2E probe failed at {exc.stage}", is_error=True)
        except Exception as exc:
            unlisted_reads = sorted(
                sanitize_metadata(path, secrets, limit=80)
                for path in observed.get("blocked_unlisted_get_paths", set())
            )
            return ToolOutput(
                f"Browser E2E probe failed at {observed.get('step', 'unknown')}: "
                f"{type(exc).__name__} "
                f"(requests={observed['requests']}, "
                f"blocked_reads={observed.get('blocked_get_count', 0)}, "
                f"login_posts={observed['login_posts']}, "
                f"login_status={observed.get('login_response_status', 0)}, "
                f"login_response_method={observed.get('login_response_method', '')}, "
                f"unlisted_reads={unlisted_reads}, "
                f"login_failed={observed.get('login_request_failed', False)})",
                              is_error=True)

        if gate is not None and gate.lost_reason:
            return ToolOutput(json.dumps({
                "candidate_id": args["candidate_id"], "transport_verified": False,
                "target_sent": False, "blocker": "session_lost",
                "lost_reason": gate.lost_reason, **gate.counters(),
            }), is_error=True)
        posts = observed["action_posts"]
        distinct_urls = {item["url"] for item in posts}
        target_url = posts[0]["url"] if len(posts) == 1 else ""
        if len(posts) != 1 or not target_url or urlsplit(target_url).query:
            return ToolOutput(json.dumps({
                "candidate_id": args["candidate_id"], "transport_verified": False,
                "target_sent": False,
                "action_post_count": len(posts),
                "distinct_post_url_count": len(distinct_urls),
                "blocker": (
                    "multiple_action_posts" if len(posts) > 1
                    else "no_unique_same_origin_query_free_post"
                ),
            }))
        captured = posts[0]
        body = captured["body"]
        verdict = evaluate_e2e_verdict(
            url=target_url, fields=field_inputs, body_bytes=body,
            decode_ok=captured["decode_ok"],
            content_type=captured["content_type"],
            content_encoding=captured["content_encoding"],
            ignored_values=ignored,
        )
        try:
            parsed_body = json.loads(body) if body else {}
        except (TypeError, ValueError):
            parsed_body = {}

        def body_field_names(value: Any) -> set[str]:
            if isinstance(value, dict):
                return {str(key).lower() for key in value} | set().union(*(
                    body_field_names(item) for item in value.values()
                ))
            if isinstance(value, list):
                return set().union(*(body_field_names(item) for item in value))
            return set()

        body_names = body_field_names(parsed_body)
        def body_field_paths(value: Any, prefix: str = "") -> list[str]:
            if isinstance(value, dict):
                return [path for key, item in value.items()
                        for path in body_field_paths(
                            item, f"{prefix}.{key}" if prefix else str(key),
                        )]
            if isinstance(value, list):
                return [path for item in value[:5]
                        for path in body_field_paths(item, prefix)]
            return [prefix] if prefix else []
        sensitive_values = [field.value for field in field_inputs if field.sensitive]
        sensitive_plaintext_present = any(
            field.value.encode() in body for field in field_inputs if field.sensitive
        ) if body else False
        sensitive_encoded_present = contains_secret_form(body, sensitive_values)
        public_paths = []
        for path in body_field_paths(parsed_body)[:20]:
            # Key names come from the page; drop any that carry a typed secret.
            cleaned = sanitize_metadata(path, [*secrets, *sensitive_values], limit=120)
            public_paths.append(cleaned)
        catalog.record_probe(
            run_id, args["candidate_id"], target_url, secrets=[*secrets, *sensitive_values],
            owner=owner, seal=gate.seal if gate is not None else None,
        )
        result = {
            "candidate_id": args["candidate_id"],
            "observed_target_url": sanitize_url_metadata(target_url, secrets),
            "transport_verified": True,
            "target_sent": False,
            "request_sha256": hashlib.sha256(body).hexdigest() if body else "",
            "body_withheld": verdict.body_withheld or sensitive_encoded_present,
            "ciphertext_field_present": any(
                "ciphertext" in name or "encrypted" in name for name in body_names
            ),
            "body_field_paths": public_paths,
            "sensitive_plaintext_present": sensitive_plaintext_present,
            "sensitive_encoded_present": sensitive_encoded_present,
            "redirects_blocked": observed["redirects_blocked"],
            "field_verdicts": [item.to_dict() for item in verdict.fields],
        }
        if gate is not None:
            result.update({
                "auth_mode": "session", "account_id": gate.binding.account_id,
                "session_ref": gate.binding.session_ref, "session_lost": False,
                **gate.counters(),
            })
        return ToolOutput(json.dumps(result))

    return run, credential_ids


def browser_e2e_probe_tool(
    policy: PolicyConfig,
    guard: PolicyGuard,
    store: TransactionStore,
    credentials: Mapping[str, CredentialReference],
    catalog: BrowserE2ECatalog,
) -> ToolSpec:
    run, credential_ids = _probe_runner(policy, guard, store, credentials, catalog)

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        return run(args, context, gate=None)

    return ToolSpec(
        name="browser_e2e_probe",
        description=(
            "Reopen a discovered browser action after one approved login, fill specified "
            "fields, and intercept its app-generated POST before transport. Returns the "
            "observed target URL and field transformation verdict without sending the "
            "action. Requires approved GETs and an exact login POST approval."
        ),
        parameters={
            "type": "object",
            "properties": {
                "method": {"const": "POST"}, "url": {"type": "string"},
                "login_url": {"type": "string"}, "login_page_url": {"type": "string"},
                "resource_urls": {"type": "array", "items": {"type": "string"},
                                  "maxItems": 30},
                "companion_status_url": {"type": "string"},
                "credential_id": {"type": "string", "enum": list(credential_ids)},
                "candidate_id": {"type": "string"},
                "login_activations": {"type": "array", "items": {"type": "string"},
                                      "maxItems": 3},
                "user_selector": {"type": "string"},
                "password_selector": {"type": "string"},
                "login_submit_selector": {"type": "string"},
                "login_success_selector": {"type": "string"},
                "fields": {"type": "array", "items": {
                    "type": "object", "properties": {
                        "selector": {"type": "string"}, "value": {"type": "string"},
                        "request_field": {"type": "string", "maxLength": 80},
                        "value_env": {"type": "string", "pattern": "HARNESS_E2E_[A-Z0-9_]{1,52}"},
                        "sensitive": {"type": "boolean"},
                    }, "required": ["selector"],
                    "oneOf": [{"required": ["value"]}, {"required": ["value_env"]}],
                    "additionalProperties": False,
                }, "minItems": 0, "maxItems": 20},
            },
            "required": ["method", "url", "login_url", "login_page_url",
                         "credential_id", "candidate_id", "user_selector",
                         "password_selector", "login_submit_selector", "fields"],
            "additionalProperties": False,
        },
        handler=handler,
        mutating=True,
        url_params=("url", "login_url", "login_page_url", "companion_status_url"),
        timeout_s=90,
    )


SESSION_PROBE_TOOL = "browser_e2e_session_probe"


def browser_e2e_session_probe_tool(
    policy: PolicyConfig,
    guard: PolicyGuard,
    store: TransactionStore,
    catalog: BrowserE2ECatalog,
    sessions: BrowserSessions,
) -> ToolSpec:
    """Session-mode sibling of browser_e2e_probe: no login; the action POST is aborted."""
    run, _credential_ids = _probe_runner(policy, guard, store, {}, catalog)

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        return sessions.run_sealed(
            SESSION_PROBE_TOOL, context, args, lambda gate: run(args, context, gate=gate),
        )

    return ToolSpec(
        name=SESSION_PROBE_TOOL,
        description=(
            "Reopen a candidate found by browser_e2e_session_discover as the same verified "
            "account, fill the given fields and intercept the app-generated action POST "
            "before transport (it is never sent). No login and no POST approval; each GET "
            "needs an http_request approval. url must equal the candidate's page URL. "
            "Candidates are usable only in a session of the account that found them. "
            "auth_context_id: " + AUTH_CONTEXT_ID_DESCRIPTION
        ),
        parameters={
            "type": "object",
            "properties": {
                "auth_context_id": {"type": "string"},
                "url": {"type": "string"},
                "candidate_id": {"type": "string"},
                "resource_urls": {"type": "array", "items": {"type": "string"},
                                  "maxItems": 30},
                "fields": {"type": "array", "items": {
                    "type": "object", "properties": {
                        "selector": {"type": "string"}, "value": {"type": "string"},
                        "request_field": {"type": "string", "maxLength": 80},
                        "value_env": {"type": "string", "pattern": "HARNESS_E2E_[A-Z0-9_]{1,52}"},
                        "sensitive": {"type": "boolean"},
                    }, "required": ["selector"],
                    "oneOf": [{"required": ["value"]}, {"required": ["value_env"]}],
                    "additionalProperties": False,
                }, "minItems": 0, "maxItems": 20},
                "companion_status_url": {
                    "type": "string", "description": COMPANION_STATUS_URL_DESCRIPTION,
                },
            },
            "required": ["auth_context_id", "url", "candidate_id", "fields"],
            "additionalProperties": False,
        },
        handler=handler,
        mutating=False,
        url_params=("url", "companion_status_url"),
        timeout_s=90,
        resolve_arguments=sessions.preflight_for(SESSION_PROBE_TOOL),
    )
