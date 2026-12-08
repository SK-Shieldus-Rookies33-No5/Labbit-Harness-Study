"""Observe the target application's own request-body preparation without sending its POST."""

from __future__ import annotations

import base64
import contextlib
import json
import re
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import unquote_plus, urlsplit

from base_harness.auth_contract import AuthContextError, canonical_http_origin
from base_harness.config import PolicyConfig, read_e2e_secret
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from .browser_permissions import contains_secret_form, grant_scoped_loopback_access
from .e2e_verdict import (
    FieldInput,
    collect_page_ignored_values,
    evaluate_e2e_verdict,
    read_locator_dom_attrs,
    read_request_body_bytes,
    sanitize_observation_url,
    unknown_e2e_verdict,
)
from .login_activation import activation_selectors, unique_exact_password_tab

_ENV_NAME = re.compile(r"HARNESS_E2E_[A-Z0-9_]{1,52}\Z")
_SECRET_SELECTOR = re.compile(r"password|passwd|secret|token|pin", re.IGNORECASE)
_READ_METHODS = {"GET", "HEAD", "OPTIONS"}
_BEARER = re.compile(r"Bearer [A-Za-z0-9._~+/=-]{8,4096}\Z")


class E2EPreparationError(RuntimeError):
    def __init__(self, stage: str, reason: str) -> None:
        self.stage = stage
        super().__init__(reason)


def _origin(url: str) -> str:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username:
        raise E2EPreparationError("input_validation", "invalid URL")
    return f"{parsed.scheme}://{parsed.netloc}"


def _browser(playwright: Any) -> Any:
    try:
        return playwright.chromium.launch(headless=True, channel="chrome")
    except Exception as chrome_error:
        if not Path(playwright.chromium.executable_path).exists():
            raise E2EPreparationError(
                "browser_launch", "Chrome or Chromium unavailable"
            ) from chrome_error
        try:
            return playwright.chromium.launch(headless=True)
        except Exception as exc:
            raise E2EPreparationError("browser_launch", type(exc).__name__) from exc


def _field_value(
    field: dict[str, Any],
    *,
    secret_registrar: Callable[[str], None] | None = None,
) -> str:
    if "value_env" in field:
        name = field["value_env"]
        if not _ENV_NAME.fullmatch(name):
            raise E2EPreparationError("input_validation", "invalid environment variable name")
        value = read_e2e_secret(name)
        if not value:
            raise E2EPreparationError("input_validation", f"environment variable {name} is unset")
        if secret_registrar is not None:
            secret_registrar(value)
        return value
    if field.get("sensitive", False) or _SECRET_SELECTOR.search(field["selector"]):
        raise E2EPreparationError("input_validation", "sensitive fields require value_env")
    return field["value"]


def fill_browser_control(control: Any, value: str, *, timeout_ms: int) -> None:
    """Apply a discovered form value using the control's native browser interaction."""
    tag = control.evaluate("element => element.tagName.toLowerCase()")
    if tag == "select":
        control.select_option(value=value, timeout=timeout_ms)
    elif tag in {"input", "textarea"}:
        control.fill(value, timeout=timeout_ms)
    else:
        raise E2EPreparationError("input_validation", "unsupported browser field")


def _authenticated_bootstrap(
    auth_store: AuthContextStore | None,
    account_id: str,
    run_id: str,
    page_url: str,
) -> tuple[str, str]:
    """Restore only a fresh, same-run browser-login SPA session in its own origin."""
    parts = urlsplit(page_url)
    if parts.scheme != "https" and parts.hostname not in {"127.0.0.1", "localhost", "::1"}:
        raise E2EPreparationError(
            "authentication", "authenticated browser requires HTTPS or loopback"
        )
    if auth_store is None:
        raise E2EPreparationError("authentication", "authentication store unavailable")
    if not run_id:
        raise E2EPreparationError("authentication", "run binding unavailable")
    try:
        origin = canonical_http_origin(page_url)
        context_id, storage_key, token_field, user_id = auth_store.acquire_spa_session(
            run_id, origin, account_id
        )
        # Only a published context bound to this planner run and origin; never a sibling
        # worker's unpublished login or another run's session.
        if not auth_store.usable_for(context_id, run_id=run_id, origin=origin):
            raise AuthContextError("SPA session is not bound to this run")
        headers = auth_store.inject(context_id, page_url, {})
    except (AuthContextError, TypeError, ValueError) as exc:
        raise E2EPreparationError("authentication", "verified SPA session unavailable") from exc
    authorizations = [v for k, v in headers.items() if k.lower() == "authorization"]
    if (
        len(headers) != 1 or len(authorizations) != 1
        or _BEARER.fullmatch(authorizations[0]) is None
    ):
        raise E2EPreparationError("authentication", "Bearer-only SPA session required")
    token = authorizations[0][7:]
    script = (
        "(() => {"
        f"if (window !== window.top || location.origin !== {json.dumps(origin)}) return;"
        "try { const pair = Object.create(null);"
        f"pair[{json.dumps(token_field)}] = {json.dumps(token)};"
        f"pair.user = {{id:{json.dumps(user_id)}}};"
        f"sessionStorage.setItem({json.dumps(storage_key)},"
        "JSON.stringify(pair)); } catch (_) {}"
        "})();"
    )
    return script, token


_BASE64_RUN = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_MAX_DECODE_DEPTH = 4
_MAX_DECODED_VALUES = 512


def _decoded_layers(text: str) -> list[str]:
    """One decoding step: percent/plus, JSON (string leaves and keys), base64 runs."""
    layers: list[str] = []
    unquoted = unquote_plus(text)
    if unquoted != text:
        layers.append(unquoted)
    with contextlib.suppress(TypeError, ValueError, RecursionError):
        stack = [json.loads(text)]
        while stack:
            value = stack.pop()
            if isinstance(value, str):
                layers.append(value)
            elif isinstance(value, dict):
                layers.extend(str(key) for key in value)
                stack.extend(value.values())
            elif isinstance(value, list):
                stack.extend(value)
    for run in _BASE64_RUN.findall(text):
        for altchars in (None, b"-_"):
            with contextlib.suppress(ValueError, UnicodeDecodeError):
                padded = run.rstrip("=") + "=" * (-len(run.rstrip("=")) % 4)
                layers.append(
                    base64.b64decode(padded, altchars=altchars, validate=True).decode("utf-8")
                )
    return layers


def _contains_bearer_form(body: bytes, token: str) -> bool:
    """The Bearer value, raw or encoded, anywhere in the body or inside encoded values.

    Structured values are decoded recursively (percent/plus encoding, JSON strings and
    escapes, standard and URL-safe base64), so a token nested as, e.g., base64 of a JSON
    object inside a form field is still found. Bounded in depth and count.
    """
    secrets = (token, f"Bearer {token}")
    if contains_secret_form(body, secrets):
        return True
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return False
    seen = {text}
    frontier = [text]
    for _depth in range(_MAX_DECODE_DEPTH):
        following: list[str] = []
        for item in frontier:
            for layer in _decoded_layers(item):
                if layer in seen:
                    continue
                if contains_secret_form(layer, secrets):
                    return True
                seen.add(layer)
                following.append(layer)
                if len(seen) > _MAX_DECODED_VALUES:
                    return True  # too deeply nested to attest: fail closed
        frontier = following
    # Depth limit reached: any value that still decodes further is unexplored, so the
    # token may be inside it. Fail closed.
    return any(
        layer not in seen for item in frontier for layer in _decoded_layers(item)
    )


def _observe_app(
    args: dict[str, Any],
    policy: PolicyConfig,
    timeout_s: float,
    *,
    transaction_store: TransactionStore | None = None,
    auth_store: AuthContextStore | None = None,
    run_id: str = "",
    secret_registrar: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise E2EPreparationError("dependency", "Playwright is not installed") from exc

    page_url = args["page_url"]
    request_url = args.get("request_url")
    origin = _origin(page_url)
    if policy.url_scope_error("page_url", page_url) is not None:
        raise E2EPreparationError("input_validation", "page is outside approved scope")
    if request_url and (
        _origin(request_url) != origin
        or policy.url_scope_error("request_url", request_url) is not None
        or urlsplit(request_url).fragment
    ):
        raise E2EPreparationError("input_validation", "request URL is outside approved scope")

    account_id = args.get("account_id")
    resource_urls = args.get("resource_urls", [])
    if not isinstance(resource_urls, list) or any(
        not isinstance(url, str)
        or _origin(url) != origin
        or urlsplit(url).fragment
        or policy.url_scope_error("resource_url", url) is not None
        for url in resource_urls
    ):
        raise E2EPreparationError("input_validation", "invalid browser resource URL")
    allowed_reads = {
        urlsplit(page_url)._replace(fragment="").geturl(), *resource_urls
    }
    bootstrap = ""
    auth_token = ""
    if account_id is not None:
        if not isinstance(account_id, str) or not account_id:
            raise E2EPreparationError("input_validation", "invalid account ID")
        if transaction_store is None or not run_id:
            raise E2EPreparationError("authentication", "run binding unavailable")
        owner_run_id = transaction_store.cookie_run_id(run_id)
        bootstrap, auth_token = _authenticated_bootstrap(
            auth_store, account_id, owner_run_id, page_url
        )

    deadline = time.monotonic() + max(1, timeout_s - 2)

    def remaining_ms() -> int:
        remaining = int((deadline - time.monotonic()) * 1000)
        if remaining < 1000:
            raise E2EPreparationError("deadline", "browser observation deadline exceeded")
        return min(remaining, 10000)

    with sync_playwright() as playwright:
        browser = _browser(playwright)
        try:
            context = browser.new_context(service_workers="block")
            try:
                grant_scoped_loopback_access(context, policy, origin)
            except Exception as exc:
                raise E2EPreparationError("browser_permissions", type(exc).__name__) from exc
            state: dict[str, Any] = {
                "seen": 0, "captured": [], "other_writes": 0, "inputs_started": False
            }

            def route_request(route: Any) -> None:
                request = route.request
                state["seen"] += 1
                try:
                    in_scope = policy.url_scope_error("url", request.url) is None
                    same_origin = _origin(request.url) == origin
                except E2EPreparationError:
                    in_scope = False
                    same_origin = False
                if state["seen"] > 60 or not in_scope:
                    route.abort()
                elif request.method == "POST" and request_url and request.url == request_url:
                    body_bytes, decode_ok = read_request_body_bytes(request)
                    headers = getattr(request, "headers", None) or {}
                    state["captured"].append(
                        {
                            "method": request.method,
                            "url": request.url,
                            "content_type": headers.get("content-type", ""),
                            "content_encoding": headers.get("content-encoding", ""),
                            "body_bytes": body_bytes,
                            "decode_ok": decode_ok,
                        }
                    )
                    route.abort()  # Observe the application-produced body without transmitting it.
                elif request.method in _READ_METHODS and (
                    (same_origin and request.url in allowed_reads)
                    if bootstrap else (not state["inputs_started"] or same_origin)
                ):
                    route.continue_()
                else:
                    state["other_writes"] += 1
                    route.abort()

            context.route("**/*", route_request)
            if not hasattr(context, "route_web_socket"):
                raise E2EPreparationError("websocket_routing", "WebSocket routing is required")
            context.route_web_socket("**/*", lambda socket: socket.close())
            page = context.new_page()
            if bootstrap:
                try:
                    page.add_init_script(script=bootstrap)
                except Exception as exc:
                    raise E2EPreparationError(
                        "authentication", "SPA session bootstrap failed"
                    ) from exc
            try:
                page.goto(page_url, wait_until="domcontentloaded", timeout=remaining_ms())
            except Exception as exc:
                raise E2EPreparationError("page_navigation", type(exc).__name__) from exc
            if _origin(page.url) != origin:
                raise E2EPreparationError("origin_check", "page left approved origin")
            page.wait_for_timeout(300)
            if args["mode"] == "prepare" and page.url != page_url:
                raise E2EPreparationError(
                    "page_gate",
                    "application navigated to "
                    f"{sanitize_observation_url(page.url) or 'another page'} before input",
                )
            try:
                activations = activation_selectors(args)
            except ValueError as exc:
                raise E2EPreparationError("input_validation", str(exc)) from exc
            for activation in activations:
                try:
                    activation_control = page.locator(activation)
                    if args.get("form_activation_selectors") is not None:
                        activation_control.first.wait_for(
                            state="visible", timeout=remaining_ms()
                        )
                    matches = activation_control.count()
                    if matches > 1:
                        narrowed = unique_exact_password_tab(page, activation, matches)
                        if narrowed is not None:
                            activation_control = narrowed
                            matches = 1
                    if matches != 1:
                        raise E2EPreparationError(
                            "form_activation", f"activation selector matched {matches} controls"
                        )
                    if not activation_control.is_visible() or not activation_control.is_enabled():
                        raise E2EPreparationError(
                            "form_activation", "activation control unavailable"
                        )
                    activation_control.click(timeout=remaining_ms())
                    try:
                        current_origin = _origin(page.url)
                    except E2EPreparationError as exc:
                        raise E2EPreparationError(
                            "origin_check", "page left approved origin"
                        ) from exc
                    if current_origin != origin:
                        raise E2EPreparationError("origin_check", "page left approved origin")
                except E2EPreparationError:
                    raise
                except Exception as exc:
                    raise E2EPreparationError("form_activation", type(exc).__name__) from exc

            if args["mode"] == "inspect":
                # Playwright's nth selector keeps the path within the tool's
                # 200-character schema even when the form is deeply nested.
                form_script = """els => {
                    return els.map(e => {
                        const form = e.form || null;
                        const formIndex = form ?
                            Array.prototype.indexOf.call(document.forms, form) : -1;
                        const formSelector = formIndex < 0 ? '' : `css=form >> nth=${formIndex}`;
                        const isSubmit = form && e.type === 'submit' &&
                            (e.tagName === 'BUTTON' || e.tagName === 'INPUT');
                        let submitSelector = '';
                        if (isSubmit && form.contains(e)) {
                            const candidates = form.querySelectorAll('button,input[type=submit]');
                            const index = Array.prototype.indexOf.call(candidates, e);
                            submitSelector = `${formSelector} >> ` +
                                `css=button,input[type=submit] >> nth=${index}`;
                        } else if (isSubmit && form.id && /^[A-Za-z0-9_-]{1,80}$/.test(form.id)) {
                            const candidates = document.querySelectorAll(
                                `:is(button,input[type=submit])[form="${form.id}"]`);
                            const index = Array.prototype.indexOf.call(candidates, e);
                            submitSelector =
                                `css=:is(button,input[type=submit])[form="${form.id}"]` +
                                ` >> nth=${index}`;
                        } else if (isSubmit) {
                            const candidates = document.querySelectorAll(
                                'button,input[type=submit]');
                            const index = Array.prototype.indexOf.call(candidates, e);
                            submitSelector = `css=button,input[type=submit] >> nth=${index}`;
                        }
                        return {
                            tag: e.tagName.toLowerCase(), id: e.id || '',
                            type: e.type || '', role: e.getAttribute('role') || '',
                            text: (e.innerText || '').trim().slice(0, 80),
                            form_selector: formSelector,
                            submit_selector: submitSelector,
                        };
                    }).slice(0, 50);
                }"""
                inputs = page.locator("input,textarea,select").evaluate_all(
                    "els => els.map(e => ({tag: e.tagName.toLowerCase(), type: e.type || '', "
                    "id: e.id || '', name: e.name || '', placeholder: e.placeholder || '', "
                    "required: !!e.required, form_id: e.form?.id || ''})).slice(0, 50)"
                )
                controls = page.locator(
                    "button,input[type=submit],[role=tab]"
                ).evaluate_all(form_script)
                for control in controls:
                    selector = control.get("submit_selector", "")
                    control["submit_match_count"] = (
                        page.locator(selector).count() if selector else 0
                    )
                notices = page.locator("h1,h2,[role=status]").evaluate_all(
                    "els => els.map(e => (e.innerText || '').trim().slice(0, 160))"
                    ".filter(Boolean).slice(0, 20)"
                )
                return {
                    "page_url": sanitize_observation_url(page.url),
                    "inputs": inputs,
                    "controls": controls,
                    "notices": notices,
                    "requests_seen": state["seen"],
                }

            field_inputs: list[FieldInput] = []
            ignored_values = collect_page_ignored_values(page)
            state["inputs_started"] = True
            for field in args["fields"]:
                value = _field_value(field, secret_registrar=secret_registrar)
                is_sensitive = bool(
                    field.get("sensitive", False)
                    or "value_env" in field
                    or _SECRET_SELECTOR.search(field["selector"])
                )
                if is_sensitive and transaction_store is not None and run_id and value:
                    transaction_store.register_run_secrets(run_id, value)
                dom_name, dom_id = read_locator_dom_attrs(page, field["selector"])
                field_inputs.append(
                    FieldInput(
                        selector=field["selector"],
                        value=value,
                        sensitive=is_sensitive,
                        dom_name=dom_name,
                        dom_id=dom_id,
                    )
                )
                try:
                    page.locator(field["selector"]).fill(value, timeout=remaining_ms())
                except Exception as exc:
                    raise E2EPreparationError("field_input", type(exc).__name__) from exc
            try:
                page.locator(args["submit_selector"]).click(timeout=remaining_ms())
            except Exception as exc:
                if not state["captured"]:
                    raise E2EPreparationError("form_submit", type(exc).__name__) from exc

            capture_deadline = min(deadline, time.monotonic() + 10)
            while not state["captured"] and time.monotonic() < capture_deadline:
                page.wait_for_timeout(50)

            if len(state["captured"]) != 1 or state["other_writes"]:
                raise E2EPreparationError(
                    "request_capture", "expected exactly one target POST and no other writes"
                )
            captured = state["captured"][0]
            body_bytes = captured["body_bytes"]
            decode_ok = captured["decode_ok"]
            if decode_ok and (not body_bytes or len(body_bytes) > 65536):
                raise E2EPreparationError("request_capture", "request body is empty or too large")
            if body_bytes is not None and len(body_bytes) > 65536:
                raise E2EPreparationError("request_capture", "request body is empty or too large")

            verdict_error = ""
            try:
                verdict = evaluate_e2e_verdict(
                    url=captured["url"],
                    fields=field_inputs,
                    body_bytes=body_bytes,
                    decode_ok=decode_ok,
                    content_type=captured["content_type"],
                    content_encoding=captured["content_encoding"],
                    ignored_values=ignored_values,
                )
            except Exception as exc:
                verdict_error = type(exc).__name__
                verdict = unknown_e2e_verdict(
                    captured["url"],
                    field_inputs,
                    captured["content_type"],
                    withhold_body=True,
                )
            output_payload: dict[str, Any] = {
                "method": captured["method"],
                "url": verdict.url or sanitize_observation_url(captured["url"]),
                "content_type": captured["content_type"],
                "post_sent": False,
                "field_verdicts": [fv.to_dict() for fv in verdict.fields],
                "body_withheld": verdict.body_withheld or any(
                    field.sensitive and result.verdict == "not_sent"
                    for field, result in zip(field_inputs, verdict.fields, strict=True)
                ),
            }
            if verdict_error:
                output_payload["e2e_verdict_error"] = verdict_error
            if not output_payload["body_withheld"] and body_bytes is not None:
                if auth_token and _contains_bearer_form(body_bytes, auth_token):
                    output_payload["body_withheld"] = True
                    return output_payload
                try:
                    decoded_body = body_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    output_payload["body_withheld"] = True
                else:
                    output_payload["body"] = decoded_body
                    output_payload["sensitive_inputs_absent"] = True
            return output_payload
        finally:
            browser.close()


def prepare_e2e_body_tool(
    policy: PolicyConfig,
    transaction_store: TransactionStore | None = None,
    *,
    auth_store: AuthContextStore | None = None,
    secret_registrar: Callable[[str], None] | None = None,
) -> ToolSpec:
    """Expose app-driven inspection and request preparation to the planner."""

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        if arguments["mode"] == "prepare" and not all(
            key in arguments for key in ("request_url", "fields", "submit_selector")
        ):
            return ToolOutput(
                "prepare requires request_url, fields, and submit_selector", is_error=True
            )
        try:
            result = _observe_app(
                arguments,
                policy,
                context.timeout_s or 60,
                transaction_store=transaction_store,
                auth_store=auth_store,
                run_id=context.run_id,
                secret_registrar=secret_registrar,
            )
        except E2EPreparationError as exc:
            return ToolOutput(f"E2E preparation failed at {exc.stage}: {exc}", is_error=True)
        return ToolOutput(json.dumps(result, ensure_ascii=False))

    field_schema = {
        "type": "object",
        "properties": {
            "selector": {"type": "string", "minLength": 1, "maxLength": 200},
            "value": {"type": "string"},
            "value_env": {"type": "string", "pattern": _ENV_NAME.pattern},
            "sensitive": {"type": "boolean"},
        },
        "required": ["selector"],
        "oneOf": [{"required": ["value"]}, {"required": ["value_env"]}],
        "additionalProperties": False,
    }
    return ToolSpec(
        name="prepare_e2e_body",
        description=(
            "Inspect a scoped app page for input fields, or fill its observed form and capture the "
            "request body produced by the app's own JavaScript. The target POST is aborted before "
            "transmission; all other writes and out-of-scope requests are blocked. "
            "Use mode=inspect after form activation to discover inputs and a form-associated "
            "submit_selector with submit_match_count=1, then mode=prepare with observed "
            "selectors and the exact observed POST URL when the app is ready (it returns an "
            "app-produced body). For a protected page using a JSON sessionStorage Bearer "
            "session with a UUID user ID, pass account_id for a previously verified "
            "browser-login SPA account; the tool restores its run-local session "
            "without returning the Bearer token. Supply exact observed same-origin GET "
            "resource_urls needed by that page; other authenticated GETs are blocked. "
            "Supply secrets through a "
            "HARNESS_E2E_* environment variable named by value_env, not in the objective or "
            "tool arguments. "
            "When inspect shows no inputs, activate only observed controls with selectors "
            "that each match exactly one element (not broad selectors like [role=\"tab\"] or "
            "button; e.g., target exact 로그인 rather than 로그인하고 시작하기). If no unique "
            "activation control is supported by the evidence, report that gap. For multiple "
            "gates, replay observed selectors in order using form_activation_selectors (up to "
            "three) in one browser call, then inspect again. "
            "A cryptographic AAD string such as POST /auth/login/password is not an HTTP "
            "transport URL; trace the observed fetch/HTTP wrapper to its final URL. "
            "The result reports a per-field transport verdict (transformed, plain, not_sent, "
            "unknown) from comparing the typed values with the captured body. transformed means "
            "the typed value was not sent as typed; it does not identify the algorithm or show "
            "that the encryption is sound. If any sensitive field is plain, unknown, or "
            "not_sent, the body is withheld."
        ),
        parameters={
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["inspect", "prepare"]},
                "page_url": {"type": "string"},
                "account_id": {"type": "string", "minLength": 1, "maxLength": 64},
                "resource_urls": {
                    "type": "array", "items": {"type": "string"}, "maxItems": 30,
                },
                "request_url": {"type": "string"},
                "form_activation_selector": {"type": "string", "minLength": 1, "maxLength": 200},
                "form_activation_selectors": {
                    "type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 200},
                    "minItems": 1, "maxItems": 3,
                },
                "fields": {"type": "array", "items": field_schema, "minItems": 1, "maxItems": 20},
                "submit_selector": {"type": "string", "minLength": 1, "maxLength": 200},
            },
            "required": ["mode", "page_url"],
            "additionalProperties": False,
        },
        handler=handler,
        url_params=("page_url", "request_url"),
        timeout_s=60,
    )
