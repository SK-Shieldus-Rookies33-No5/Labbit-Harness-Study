"""Use the site's own login UI and retain its bearer token in a run-local auth store."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from base_harness.config import PolicyConfig
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from .browser_permissions import _is_loopback, grant_scoped_loopback_access


class BrowserLoginError(RuntimeError):
    def __init__(self, stage: str, reason: str) -> None:
        self.stage = stage
        super().__init__(reason)


def _at_stage(stage: str, action: Callable[[], Any]) -> Any:
    try:
        return action()
    except BrowserLoginError:
        raise
    except Exception as exc:
        raise BrowserLoginError(stage, type(exc).__name__) from exc


def _describe_element_state(locator: Any) -> str:
    try:
        count = locator.count()
    except Exception:
        return ""
    if not isinstance(count, int):
        return ""
    if count == 0:
        return "element not found"
    if count > 1:
        return f"multiple matches ({count})"
    try:
        return "element visible" if locator.is_visible() else "element present but not visible"
    except Exception:
        return ""


def _form_stage(
    page: Any, stage: str, selector: str, action: Callable[[Any], Any]
) -> Any:
    locator = page.locator(selector)
    try:
        return action(locator)
    except BrowserLoginError:
        raise
    except Exception as exc:
        state = _describe_element_state(locator)
        reason = f"{type(exc).__name__} ({state})" if state else type(exc).__name__
        raise BrowserLoginError(stage, reason) from exc


def _validated_submit(page: Any, args: dict[str, Any]) -> Any:
    """Resolve one control and both fields with Playwright's full selector syntax."""
    submit_handles = _at_stage(
        "login_submit", lambda: page.locator(args["submit_selector"]).element_handles()
    )
    if len(submit_handles) != 1:
        reason = (
            "element not found" if not submit_handles
            else f"multiple matches ({len(submit_handles)})"
        )
        raise BrowserLoginError("login_submit", reason)
    submit = submit_handles[0]
    fields = []
    for selector in (args["user_selector"], args["password_selector"]):
        matches = _at_stage(
            "login_submit", lambda selector=selector: page.locator(selector).element_handles()
        )
        if len(matches) != 1:
            raise BrowserLoginError("login_submit", "login field selector is not unique")
        fields.append(matches[0])
    is_form_submit = _at_stage(
        "login_submit",
        lambda: submit.evaluate(
            "(control, fields) => (control.tagName === 'BUTTON' || "
            "control.tagName === 'INPUT') && control.type === 'submit' && "
            "!!control.form && fields[0].form === control.form && "
            "fields[1].form === control.form",
            fields,
        ),
    )
    if not is_form_submit:
        raise BrowserLoginError(
            "login_submit", "control is not the submit for both login fields"
        )
    if not _at_stage("login_submit", submit.is_visible):
        raise BrowserLoginError("login_submit", "element present but not visible")
    if not _at_stage("login_submit", submit.is_enabled):
        raise BrowserLoginError("login_submit", "element is disabled")
    return submit


def _origin(url: str) -> str:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username:
        raise ValueError("invalid browser URL")
    return f"{parsed.scheme}://{parsed.netloc}"


def _allowed_request(
    method: str, target: str, origin: str, login_url: str, policy: PolicyConfig
) -> bool:
    target_origin = _origin(target)
    if policy.url_scope_error("url", target) is not None:
        return False
    if method in {"GET", "HEAD", "OPTIONS"}:
        return target_origin == origin or _is_loopback(urlsplit(target).hostname or "")
    return method == "POST" and target == login_url


def _browser_login(
    args: dict[str, Any],
    policy: PolicyConfig,
    timeout_s: float,
    on_set_cookie: Callable[[str | None], None] | None = None,
) -> str:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise BrowserLoginError("dependency", "Playwright is not installed") from exc

    login_url = args["url"]
    page_url = args["page_url"]
    try:
        origin = _origin(login_url)
        page_origin = _origin(page_url)
    except ValueError as exc:
        raise BrowserLoginError("input_validation", "invalid browser URL") from exc
    if page_origin != origin or policy.url_scope_error("page_url", page_url):
        raise BrowserLoginError(
            "input_validation", "login page is outside approved origin or scope"
        )
    if urlsplit(login_url).query or urlsplit(login_url).fragment:
        raise BrowserLoginError(
            "input_validation", "login endpoint must not contain query or fragment"
        )
    deadline = time.monotonic() + max(1, timeout_s - 2)

    def remaining_ms() -> int:
        remaining = int((deadline - time.monotonic()) * 1000)
        if remaining < 1000:
            raise BrowserLoginError("deadline", "browser login deadline exceeded")
        return min(remaining, 10000)

    with sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(headless=True, channel="chrome")
        except Exception as chrome_error:
            if not Path(playwright.chromium.executable_path).exists():
                raise BrowserLoginError(
                    "browser_launch", "Chrome or Playwright Chromium unavailable"
                ) from chrome_error
            browser = _at_stage(
                "browser_launch", lambda: playwright.chromium.launch(headless=True)
            )
        try:
            context = _at_stage(
                "browser_context", lambda: browser.new_context(service_workers="block")
            )
            if on_set_cookie is not None:
                def observe_response(response: Any) -> None:
                    try:
                        for value in response.header_values("set-cookie"):
                            on_set_cookie(value)
                    except Exception:
                        on_set_cookie(None)

                try:
                    context.on("response", observe_response)
                except Exception:
                    on_set_cookie(None)
            _at_stage(
                "browser_permissions",
                lambda: grant_scoped_loopback_access(context, policy, origin),
            )
            counts = {"requests": 0, "writes": 0, "submit_started": False}

            def route_request(route: Any) -> None:
                request = route.request
                counts["requests"] += 1
                if request.method == "POST":
                    counts["writes"] += 1
                try:
                    allowed = _allowed_request(
                        request.method, request.url, origin, login_url, policy
                    )
                except ValueError:
                    allowed = False
                if (
                    counts["requests"] > 60 or counts["writes"] > 1 or not allowed
                    or (request.method == "POST" and not counts["submit_started"])
                ):
                    route.abort()
                else:
                    route.continue_()

            _at_stage("request_routing", lambda: context.route("**/*", route_request))
            if not hasattr(context, "route_web_socket"):
                raise BrowserLoginError("websocket_routing", "WebSocket routing is required")
            _at_stage(
                "websocket_routing",
                lambda: context.route_web_socket("**/*", lambda socket: socket.close()),
            )
            page = _at_stage("browser_context", context.new_page)
            _at_stage(
                "page_navigation",
                lambda: page.goto(page_url, wait_until="domcontentloaded", timeout=remaining_ms()),
            )
            try:
                current_origin = _origin(page.url)
            except ValueError as exc:
                raise BrowserLoginError("origin_check", "login page left approved origin") from exc
            if current_origin != origin:
                raise BrowserLoginError("origin_check", "login page left approved origin")
            activation_selector = args.get("form_activation_selector")
            if activation_selector:
                _form_stage(
                    page,
                    "login_form_activation",
                    activation_selector,
                    lambda locator: locator.click(timeout=remaining_ms()),
                )
            _form_stage(
                page,
                "login_user_input",
                args["user_selector"],
                lambda locator: locator.fill(args["user_id"], timeout=remaining_ms()),
            )
            _form_stage(
                page,
                "login_password_input",
                args["password_selector"],
                lambda locator: locator.fill(args["password"], timeout=remaining_ms()),
            )
            submit = _validated_submit(page, args)
            counts["submit_started"] = True
            _at_stage("login_submit", lambda: submit.click(timeout=remaining_ms()))
            storage_key = args["storage_key"]
            token_field = args["token_field"]
            _at_stage("session_token", lambda: page.wait_for_function(
                "([key, field]) => { try { const value = JSON.parse(sessionStorage.getItem(key)); "
                "return typeof value?.[field] === 'string' && value[field].length > 0; "
                "} catch { return false; } }",
                arg=[storage_key, token_field],
                timeout=remaining_ms(),
            ))
            token = _at_stage("session_token", lambda: page.evaluate(
                "([key, field]) => JSON.parse(sessionStorage.getItem(key))[field]",
                [storage_key, token_field],
            ))
            if counts["writes"] != 1:
                raise BrowserLoginError(
                    "session_verification",
                    "login did not perform exactly one approved POST",
                )
            if not isinstance(token, str) or not token:
                raise BrowserLoginError(
                    "session_verification",
                    "login did not produce an approved authenticated session",
                )
            remaining_ms()
            return token
        finally:
            browser.close()


def browser_login_tool(
    auth_store: AuthContextStore,
    policy: PolicyConfig,
    transaction_store: TransactionStore | None = None,
) -> ToolSpec:
    """Register a browser UI login with one approved POST and run-local token handoff."""

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        context_id = f"{context.run_id}-{args['context_id']}"
        if auth_store.exists(context_id):
            return ToolOutput("Authentication context already exists", is_error=True)
        if transaction_store is not None:
            transaction_store.register_run_secrets(context.run_id, args["password"])

        def observe_cookie_header(raw: str | None) -> None:
            if transaction_store is None:
                return
            try:
                parsed = SimpleCookie()
                if raw is None:
                    raise ValueError("cookie header unavailable")
                parsed.load(raw)
                values = tuple(
                    value
                    for morsel in parsed.values()
                    for value in (morsel.value, morsel.coded_value)
                    if value
                )
                if not values:
                    raise ValueError("cookie header could not be parsed")
                transaction_store.register_run_secrets(context.run_id, *values)
            except (TypeError, ValueError, RecursionError, UnicodeError):
                transaction_store.mark_run_secret_coverage_incomplete(context.run_id)
        try:
            if transaction_store is None:
                token = _browser_login(args, policy, context.timeout_s or 30)
            else:
                token = _browser_login(
                    args, policy, context.timeout_s or 30,
                    on_set_cookie=observe_cookie_header,
                )
            if transaction_store is not None:
                transaction_store.register_run_secrets(context.run_id, token)
            _at_stage(
                "auth_registration",
                lambda: auth_store.register(
                    context_id,
                    origin=_origin(args["url"]),
                    headers={"Authorization": f"Bearer {token}"},
                ),
            )
        except BrowserLoginError as exc:
            return ToolOutput(
                f"Browser login failed at {exc.stage}: {exc}; "
                "no authentication context was registered",
                is_error=True,
            )
        except Exception as exc:
            return ToolOutput(
                f"Browser login failed at unexpected_error: {type(exc).__name__}; "
                "no authentication context was registered",
                is_error=True,
            )
        return ToolOutput(json.dumps({"authenticated": True, "auth_context_id": context_id}))

    return ToolSpec(
        name="browser_login",
        description=(
            "Log in through the site's own JavaScript UI using a scoped browser. One POST to the "
            "approved login API URL is allowed; other writes, cross-origin requests, service "
            "workers and WebSockets are blocked. If the observed login form is hidden behind "
            "a tab or button, supply its form_activation_selector to click it before filling. "
            "Use the unique form-associated submit_selector from prepare_e2e_body inspect; "
            "the control must be visible, enabled, and submit the form containing both fields. "
            "Stores the resulting sessionStorage bearer token "
            "in a run-local auth context and returns only its ID for later http_request/http_send "
            "calls. Requires an explicit browser_login POST permission."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Observed login POST endpoint"},
                "page_url": {"type": "string", "description": "Observed login page URL"},
                "form_activation_selector": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 200,
                    "description": (
                        "Observed tab or button selector that reveals the login form, if needed"
                    ),
                },
                "user_id": {"type": "string", "minLength": 1},
                "password": {"type": "string", "minLength": 1},
                "user_selector": {"type": "string", "minLength": 1, "maxLength": 200},
                "password_selector": {"type": "string", "minLength": 1, "maxLength": 200},
                "submit_selector": {"type": "string", "minLength": 1, "maxLength": 200},
                "storage_key": {"type": "string", "minLength": 1, "maxLength": 100},
                "token_field": {"type": "string", "minLength": 1, "maxLength": 100},
                "context_id": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,32}$"},
                "method": {"const": "POST"},
            },
            "required": [
                "url", "page_url", "user_id", "password", "user_selector", "password_selector",
                "submit_selector", "storage_key", "token_field", "context_id", "method",
            ],
            "additionalProperties": False,
        },
        handler=handler,
        mutating=True,
        url_params=("url",),
        timeout_s=60,
    )
