"""Use the site's own login UI and retain its bearer token in a run-local auth store."""

from __future__ import annotations

import contextlib
import json
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import replace
from functools import partial
from http.cookies import CookieError, Morsel, SimpleCookie
from pathlib import Path
from threading import RLock
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

from base_harness.config import CredentialReference, PolicyConfig
from base_harness.tools.auth import (
    LOGIN_RECIPE_ACTIVATION_FIELD,
    LOGIN_RECIPE_STRING_FIELDS,
    AuthContextError,
    AuthContextStore,
)
from base_harness.tools.secret_index import GapProducer
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from .auth_handoff import (
    IDENTITY_INVALIDATED,
    IDENTITY_UNVERIFIED,
    EnsureOutcome,
    login_recipe_text,
)
from .browser_permissions import _is_loopback, grant_scoped_loopback_access
from .credential_refs import (
    PASSWORD_INPUT_ONLY_ERROR,
    CredentialResolutionError,
    build_credential_schema,
    is_password_input_handle,
    request_contains_secret_variant,
    resolve_login_credentials,
    secret_request_variants,
    snapshot_login_credentials,
)
from .e2e_verdict import (
    VALID_VERDICTS,
    FieldInput,
    collect_page_ignored_values,
    evaluate_e2e_verdict,
    read_locator_dom_attrs,
    read_request_body_bytes,
    unknown_e2e_verdict,
)
from .login_activation import activation_selectors, unique_exact_password_tab


class BrowserLoginError(RuntimeError):
    def __init__(
        self, stage: str, reason: str, *, retry_class: str | None = None,
    ) -> None:
        self.stage = stage
        self.retry_class = retry_class
        super().__init__(reason)


_DIAGNOSTIC_STAGES = frozenset({
    "browser_launch", "browser_context", "page_navigation", "login_form_activation",
    "login_user_input", "login_password_input", "login_submit", "session_token_wait",
    "session_token_read",
})

_DIAGNOSTIC_ROUTE_SEGMENTS = frozenset({
    "api", "auth", "login", "password", "security", "e2e-keys", "session",
    "token", "oauth", "signin", "sign-in", "me", "csrf", "key", "keys",
    "v1", "v2", "v3", "v4", "v5",
})
_DIAGNOSTIC_BLOCK_REASONS = frozenset({
    "request_limit", "write_limit", "outside_scope", "unexpected_post_target",
    "write_before_submit", "secret_in_request",
})


def _safe_route_path(target: str, origin: str) -> str:
    """Expose only known static login-route words, never raw dynamic URL segments."""
    try:
        if _origin(target) != origin:
            return "[outside-origin]"
        path = urlsplit(target).path or "/"
    except ValueError:
        return "[invalid-url]"
    parts = path.strip("/").split("/") if path != "/" else []
    if len(parts) > 6 or any(part not in _DIAGNOSTIC_ROUTE_SEGMENTS for part in parts):
        return "[redacted]"
    return path


def _safe_diagnostic_path(path: str) -> str:
    if path in {"[redacted]", "[outside-origin]", "[invalid-url]"}:
        return path
    if not path.startswith("/") or len(path) > 160:
        return "[redacted]"
    parts = path.strip("/").split("/") if path != "/" else []
    return (
        path if len(parts) <= 6 and all(part in _DIAGNOSTIC_ROUTE_SEGMENTS
                                        for part in parts)
        else "[redacted]"
    )


def _query_present(target: str) -> bool:
    try:
        return bool(urlsplit(target).query)
    except ValueError:
        return True


def _bounded_route_diagnostics(diagnostic: dict[str, Any], key: str) -> list[dict[str, Any]]:
    rows = diagnostic.get(key)
    if not isinstance(rows, list):
        return []
    result = []
    for row in rows[:4]:
        if not isinstance(row, dict):
            continue
        path = row.get("path")
        if not isinstance(path, str) or len(path) > 160:
            continue
        path = _safe_diagnostic_path(path)
        if key == "blocked_requests":
            if (row.get("method") not in {"GET", "HEAD", "OPTIONS", "POST"}
                    or row.get("reason") not in _DIAGNOSTIC_BLOCK_REASONS
                    or row.get("phase") not in {"before_submit", "after_submit"}):
                continue
            result.append({"method": row["method"], "path": path,
                           "reason": row["reason"], "phase": row["phase"],
                           "query_present": row.get("query_present") is True})
        elif (row.get("method") == "GET" and type(row.get("status")) is int
              and 100 <= row["status"] <= 599):
            result.append({"method": "GET", "path": path, "status": row["status"]})
    return result


def _safe_login_diagnostic(diagnostic: dict[str, Any], error: BrowserLoginError) -> dict[str, Any]:
    """Project only bounded status, timing and presence signals into public tool output."""
    timings = diagnostic.get("stage_durations_ms", {})
    cause = type(error.__cause__).__name__ if error.__cause__ is not None else ""
    payload = {
        "approved_login_post_count": min(2, max(0, int(diagnostic.get("approved_post_count", 0)))),
        "attempted_post_count": min(2, max(0, int(diagnostic.get("attempted_post_count", 0)))),
        "submit_started": diagnostic.get("submit_started") is True,
        "blocked_requests": _bounded_route_diagnostics(diagnostic, "blocked_requests"),
        "get_responses": _bounded_route_diagnostics(diagnostic, "get_responses"),
        "login_post_response_status": diagnostic.get("login_post_response_status")
        if type(diagnostic.get("login_post_response_status")) is int
        and 100 <= diagnostic["login_post_response_status"] <= 599
        else None,
        "session_storage_key_present": diagnostic.get("session_storage_key_present")
        if type(diagnostic.get("session_storage_key_present")) is bool else None,
        "token_field_present": diagnostic.get("token_field_present")
        if type(diagnostic.get("token_field_present")) is bool else None,
        "storage_candidate_count": diagnostic.get("storage_candidate_count")
        if type(diagnostic.get("storage_candidate_count")) is int else None,
        "storage_key_recovered": diagnostic.get("storage_key_recovered") is True,
        "stage_durations_ms": {
            key: min(600_000, max(0, value))
            for key, value in timings.items()
            if key in _DIAGNOSTIC_STAGES and type(value) is int
        },
        "timeout_type": cause if cause == "TimeoutError" else None,
        "local_signer_status_reads": min(
            16, max(0, int(diagnostic.get("local_signer_status_reads", 0)))
        ),
        "local_signer_status_error": (
            diagnostic.get("local_signer_status_error")
            if diagnostic.get("local_signer_status_error")
            in {"request_limit", "ValueError", "OSError"} else None
        ),
    }
    failed_step, steps = diagnostic.get("activation_failed_step"), diagnostic.get(
        "activation_steps"
    )
    if type(failed_step) is int and type(steps) is int and 1 <= failed_step <= steps <= 3:
        payload["activation_failed_step"] = failed_step
        payload["activation_steps"] = steps
    verdict_error = diagnostic.get("e2e_verdict_error")
    if (
        isinstance(verdict_error, str)
        and verdict_error
        and len(verdict_error) <= 64
        and verdict_error.isidentifier()
    ):
        payload["e2e_verdict_error"] = verdict_error
    obs = diagnostic.get("e2e_observation")
    if (
        payload["approved_login_post_count"] == 1
        and isinstance(obs, dict)
        and isinstance(obs.get("url"), str)
        and obs["url"]
        and isinstance(obs.get("fields"), list)
    ):
        safe_fields = [
            {"selector": row["selector"], "verdict": row["verdict"]}
            for row in obs["fields"][:20]
            if isinstance(row, dict)
            and isinstance(row.get("selector"), str)
            and row.get("verdict") in VALID_VERDICTS
        ]
        if safe_fields:
            payload["e2e_observation"] = {"url": obs["url"], "fields": safe_fields}
    return payload


def _at_stage(stage: str, action: Callable[[], Any]) -> Any:
    try:
        return action()
    except BrowserLoginError:
        raise
    except Exception as exc:
        raise BrowserLoginError(stage, type(exc).__name__) from exc


def _probe_session_storage_presence(
    page: Any, key: str, field: str
) -> tuple[bool | None, bool | None]:
    """Return booleans only; the browser never sends storage contents to Python."""
    try:
        result = page.evaluate(
            "([key, field]) => { const raw = sessionStorage.getItem(key); "
            "if (raw === null) return {key_present: false, field_present: false}; "
            "try { const value = JSON.parse(raw); return {key_present: true, "
            "field_present: value !== null && typeof value === 'object' && "
            "Object.prototype.hasOwnProperty.call(value, field)}; "
            "} catch { return {key_present: true, field_present: false}; } }",
            [key, field],
        )
    except Exception:
        return None, None
    if not isinstance(result, dict):
        return None, None
    key_present = result.get("key_present")
    field_present = result.get("field_present")
    if type(key_present) is not bool or type(field_present) is not bool:
        return None, None
    return key_present, field_present


_STORAGE_SNAPSHOT = """async () => {
  const result = {};
  for (let i = 0; i < sessionStorage.length; i++) {
    const key = sessionStorage.key(i);
    const raw = sessionStorage.getItem(key) ?? '';
    const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(raw));
    result[key] = Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, '0')).join('');
  }
  return result;
}"""


_STORAGE_CANDIDATES = """async ([key, field, before]) => {
  const valid = raw => {
    try {
      const value = JSON.parse(raw);
      return value !== null && typeof value === 'object' &&
        !Array.isArray(value) && typeof value[field] === 'string' && value[field].length > 0;
    } catch { return false; }
  };
  const changed = async (candidate, raw) => {
    const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(raw));
    const digest = Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, '0')).join('');
    return !Object.prototype.hasOwnProperty.call(before, candidate) || before[candidate] !== digest;
  };
  const explicit = sessionStorage.getItem(key);
  if (explicit !== null) return {
    explicit_present: true,
    explicit_valid: valid(explicit) && await changed(key, explicit), candidates: []
  };
  const candidates = [];
  for (let i = 0; i < sessionStorage.length; i++) {
    const candidate = sessionStorage.key(i);
    const raw = sessionStorage.getItem(candidate);
    if (!valid(raw)) continue;
    if (await changed(candidate, raw)) candidates.push(candidate);
  }
  return {explicit_present: false, explicit_valid: false, candidates};
}"""


def _storage_candidates(page: Any, key: str, field: str, before: dict[str, str]) -> dict[str, Any]:
    result = page.evaluate(_STORAGE_CANDIDATES, [key, field, before])
    if (
        not isinstance(result, dict)
        or type(result.get("explicit_present")) is not bool
        or type(result.get("explicit_valid")) is not bool
        or not isinstance(result.get("candidates"), list)
        or any(not isinstance(item, str) for item in result["candidates"])
    ):
        raise BrowserLoginError("session_token", "invalid session storage inspection")
    return result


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


_ACTIVATION_NOT_RENDERED_HINT = (
    "this control was not rendered on page_url when the step ran: an earlier gate (such as "
    "a landing-page login button) may be missing from form_activation_selectors, or the "
    "selector was not observed on the rendered page. Inspect page_url with prepare_e2e_body "
    "mode=inspect and the same form_activation_selectors, or reuse the page_url and "
    "activation selectors of the last successful browser_login for this origin, and list "
    "every observed gate in order"
)


def _wait_for_activation_step(
    locator: Any, step: int, steps: int, remaining_ms: Callable[[], int],
    diagnostic: dict[str, Any],
) -> None:
    """Wait for one control of an ordered activation sequence, naming the failing step.

    fddd2eb6/reauth_test1_r19 waited 10 s for a tab that only a landing-page button reveals
    and got a bare `TimeoutError`. The failure now names the step position and the element
    state (never the model's selector text) and is recorded as bounded diagnostic integers.
    """
    try:
        locator.first.wait_for(state="visible", timeout=remaining_ms())
    except BrowserLoginError:
        raise
    except Exception as exc:
        state = _describe_element_state(locator)
        diagnostic["activation_failed_step"] = step
        diagnostic["activation_steps"] = steps
        reason = f"{type(exc).__name__} at activation step {step} of {steps}"
        if state:
            reason += f" ({state})"
        if state in {"element not found", "element present but not visible"}:
            reason += "; " + _ACTIVATION_NOT_RENDERED_HINT
        raise BrowserLoginError("login_form_activation", reason) from exc


def _validated_submit(
    page: Any, args: dict[str, Any], *, allow_disabled: bool = False,
) -> tuple[Any, Any]:
    """Resolve one control and both fields with Playwright's full selector syntax.

    A disabled submit may be inspected before entering credentials. It must be
    enabled when called again before the actual click.
    """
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
    if not allow_disabled and not _at_stage("login_submit", submit.is_enabled):
        raise BrowserLoginError("login_submit", "element is disabled")
    return submit, fields[1]


def _enabled_submit(
    page: Any, args: dict[str, Any], timeout_ms: int, *,
    prevalidated_submit: Any = None,
) -> Any:
    """Wait briefly for form prerequisites, then recheck the submit and fields."""
    if prevalidated_submit is None:
        submit, _ = _validated_submit(page, args, allow_disabled=True)
    else:
        submit = prevalidated_submit
    if not _at_stage("login_submit", submit.is_enabled):
        try:
            submit.wait_for_element_state("enabled", timeout=min(timeout_ms, 5000))
        except Exception as exc:
            # A reactive page may replace the control while completing its
            # prerequisites. Only a fresh unique, form-bound, enabled control
            # may be clicked; an unresolved disabled control never sends POST.
            current, _ = _validated_submit(page, args, allow_disabled=True)
            if not _at_stage("login_submit", current.is_enabled):
                raise BrowserLoginError("login_submit", "element is disabled") from exc
    submit, _ = _validated_submit(page, args)
    return submit


# Match one complete field. A semicolon inside a quoted value belongs to that value.
_SET_COOKIE_FIELD = re.compile(
    r"[ \t]*+(?P<name>[A-Za-z0-9!#$%&'*+.^_`|~-]+)[ \t]*+"
    r'(?:=[ \t]*+(?P<value>"(?:[^"\\\r\n]|\\.)*"|[^";\r\n]*+))?[ \t]*+(?:;|$)'
)


def _parse_set_cookie(raw: str) -> list[str]:
    """Collect original cookie values, or raise if any nonblank line is unattestable."""
    if not raw.strip():
        return []
    values = []
    for line in re.split(r"\r\n|\n", raw):
        line = line.strip(" \t")
        pos = 0
        while pos < len(line):
            field = _SET_COOKIE_FIELD.match(line, pos)
            if field is None:
                raise CookieError("invalid Set-Cookie field")
            first = pos == 0
            pos = field.end()
            name, coded = field.group("name", "value")
            lower_name = name.lower()
            if coded is None:
                if first or lower_name not in {"secure", "httponly", "partitioned"}:
                    raise CookieError("invalid valueless Set-Cookie field")
                continue

            # A comma-folded second cookie can otherwise disappear into the first
            # cookie's value or Path. Expires dates contain a comma followed by a date.
            if not coded.startswith('"') and re.search(r",\s*[^,;=\s]+\s*=", coded):
                raise CookieError("ambiguous folded Set-Cookie")
            # A neutral key lets SimpleCookie decode reserved attribute values and
            # cookies named Partitioned on versions that reserve that name.
            attribute = not first and lower_name != "partitioned" and Morsel().isReservedKey(name)
            key = "v" if attribute or lower_name == "partitioned" else name
            coded = coded.rstrip(" \t")
            morsel = SimpleCookie(f"{key}={coded}").get(key)
            # SimpleCookie can return a morsel after consuming only a prefix.
            if morsel is None or morsel.coded_value != coded:
                raise CookieError("incomplete Set-Cookie value")
            if not attribute and morsel.value:
                values.extend((morsel.value, coded))
    return values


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


def _local_signer_status_request(method: str, target: str, resource_type: str) -> bool:
    """Recognize only LabbitSign's read-only, nonce-bound status fetch."""
    if method not in {"GET", "OPTIONS"} or resource_type not in {"fetch", "xhr"}:
        return False
    try:
        parts = urlsplit(target)
        return (
            parts.scheme == "http"
            and parts.netloc == "127.0.0.1:18443"
            and parts.path == "/status"
            and parts.fragment == ""
            and parts.username is None and parts.password is None
            and re.fullmatch(r"nonce=[A-Za-z0-9_-]{16,128}", parts.query) is not None
        )
    except ValueError:
        return False


def _browser_login(
    args: dict[str, Any],
    policy: PolicyConfig,
    timeout_s: float,
    on_set_cookie: Callable[[str | None], None] | None = None,
    diagnostic: dict[str, Any] | None = None,
    *,
    user_id: str | None = None,
    password: str | None = None,
    used_reference: bool = False,
    local_signer_status: bool = False,
) -> str:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise BrowserLoginError("dependency", "Playwright is not installed") from exc

    effective_user_id = args["user_id"] if user_id is None else user_id
    effective_password = args["password"] if password is None else password
    secret_variants = secret_request_variants(effective_password) if used_reference else ()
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
    diagnostic = diagnostic if diagnostic is not None else {}
    durations = diagnostic.setdefault("stage_durations_ms", {})
    counts: dict[str, Any] = {
        "requests": 0,
        "writes": 0,
        "approved_posts": 0,
        "submit_started": False,
        "login_redirect_blocked": False,
        "local_signer_status_reads": 0,
    }
    diagnostic["approved_post_count"] = 0
    diagnostic["attempted_post_count"] = 0
    diagnostic["submit_started"] = False
    diagnostic["blocked_requests"] = []
    diagnostic["get_responses"] = []

    def append_bounded(key: str, entry: dict[str, Any]) -> None:
        rows = diagnostic[key]
        rows.append(entry)
        if len(rows) > 4:
            del rows[0]

    def timed(stage: str, action: Callable[[], Any]) -> Any:
        started = time.monotonic()
        try:
            return action()
        finally:
            durations[stage] = max(0, int((time.monotonic() - started) * 1000))

    def remaining_ms() -> int:
        remaining = int((deadline - time.monotonic()) * 1000)
        if remaining < 1000:
            raise BrowserLoginError("deadline", "browser login deadline exceeded")
        return min(remaining, 10000)

    with sync_playwright() as playwright:
        try:
            browser = timed(
                "browser_launch",
                lambda: playwright.chromium.launch(headless=True, channel="chrome"),
            )
        except Exception as chrome_error:
            if not Path(playwright.chromium.executable_path).exists():
                raise BrowserLoginError(
                    "browser_launch", "Chrome or Playwright Chromium unavailable"
                ) from chrome_error
            browser = timed(
                "browser_launch",
                lambda: _at_stage(
                    "browser_launch", lambda: playwright.chromium.launch(headless=True)
                ),
            )
        try:
            context = timed(
                "browser_context",
                lambda: _at_stage(
                    "browser_context", lambda: browser.new_context(service_workers="block")
                ),
            )
            def observe_response(response: Any) -> None:
                try:
                    request = response.request
                    if (
                        request.method == "GET" and type(response.status) is int
                        and _origin(request.url) == origin
                    ):
                        append_bounded("get_responses", {
                            "method": "GET",
                            "path": _safe_route_path(request.url, origin),
                            "status": response.status,
                        })
                    if (
                        counts["approved_posts"] > 0
                        and request.method == "POST" and request.url == login_url
                        and type(response.status) is int
                    ):
                        diagnostic["login_post_response_status"] = response.status
                except Exception:
                    pass
                if on_set_cookie is not None:
                    try:
                        for value in response.header_values("set-cookie"):
                            on_set_cookie(value)
                    except Exception:
                        on_set_cookie(None)

            try:
                context.on("response", observe_response)
            except Exception:
                if on_set_cookie is not None:
                    on_set_cookie(None)
            _at_stage(
                "browser_permissions",
                lambda: grant_scoped_loopback_access(context, policy, origin),
            )
            e2e_context: dict[str, Any] = {
                "fields": [
                    FieldInput(args["user_selector"], effective_user_id, sensitive=False),
                    FieldInput(args["password_selector"], effective_password, sensitive=True),
                ],
                "ignored_values": (),
            }

            def route_request(route: Any) -> None:
                request = route.request
                counts["requests"] += 1
                signer_status = (
                    local_signer_status and origin.startswith("https://")
                    and _local_signer_status_request(
                        request.method, request.url, request.resource_type,
                    )
                )
                if signer_status:
                    if counts["requests"] > 60 or counts["local_signer_status_reads"] >= 16:
                        route.abort()
                        diagnostic["local_signer_status_error"] = "request_limit"
                        return
                    counts["local_signer_status_reads"] += 1
                    diagnostic["local_signer_status_reads"] = counts[
                        "local_signer_status_reads"
                    ]
                    try:
                        headers = request.headers
                        if headers.get("origin") != origin or headers.get(
                            "access-control-request-headers"
                        ):
                            raise ValueError("local status browser Origin or headers invalid")
                        pna = headers.get("access-control-request-private-network")
                        if pna not in {None, "true"} or (
                            request.method != "OPTIONS" and pna is not None
                        ) or (
                            request.method == "OPTIONS"
                            and headers.get("access-control-request-method") != "GET"
                        ):
                            raise ValueError("local status preflight invalid")
                        from base_harness.tools.builtin.xss.local_signer_status import (
                            fetch_local_signer_status,
                        )

                        nonce = urlsplit(request.url).query.split("=", 1)[1]
                        status, safe_headers, body = fetch_local_signer_status(
                            nonce, origin, method=request.method,
                            pna_requested=pna == "true",
                        )
                        route.fulfill(status=status, headers=safe_headers, body=body)
                    except (OSError, ValueError) as exc:
                        diagnostic["local_signer_status_error"] = type(exc).__name__
                        route.abort()
                    return
                if request.method == "POST":
                    counts["writes"] += 1
                    diagnostic["attempted_post_count"] = min(2, counts["writes"])
                try:
                    allowed = _allowed_request(
                        request.method, request.url, origin, login_url, policy
                    )
                except ValueError:
                    allowed = False
                reason = ""
                if counts["requests"] > 60:
                    reason = "request_limit"
                elif counts["writes"] > 1:
                    reason = "write_limit"
                elif not allowed:
                    try:
                        same_origin = _origin(request.url) == origin
                    except ValueError:
                        same_origin = False
                    reason = (
                        "unexpected_post_target"
                        if request.method == "POST" and same_origin
                        else "outside_scope"
                    )
                elif request.method == "POST" and not counts["submit_started"]:
                    reason = "write_before_submit"
                elif used_reference and secret_variants:
                    is_approved_post = (
                        request.method == "POST"
                        and request.url == login_url
                        and counts["submit_started"]
                        and counts["writes"] == 1
                    )
                    if not is_approved_post:
                        body_bytes, _ = read_request_body_bytes(request)
                        headers = getattr(request, "headers", None) or {}
                        if request_contains_secret_variant(
                            request.url, headers, body_bytes, secret_variants
                        ):
                            reason = "secret_in_request"
                if reason:
                    append_bounded("blocked_requests", {
                        "method": request.method,
                        "path": _safe_route_path(request.url, origin),
                        "reason": reason,
                        "phase": (
                            "after_submit" if counts["submit_started"]
                            else "before_submit"
                        ),
                        "query_present": _query_present(request.url),
                    })
                    route.abort()
                else:
                    if request.method == "POST":
                        counts["approved_posts"] += 1
                        diagnostic["approved_post_count"] = counts["approved_posts"]
                        try:
                            body_bytes, decode_ok = read_request_body_bytes(request)
                            headers = getattr(request, "headers", None) or {}
                            verdict = evaluate_e2e_verdict(
                                url=request.url,
                                fields=e2e_context["fields"],
                                body_bytes=body_bytes,
                                decode_ok=decode_ok,
                                content_type=headers.get("content-type", ""),
                                content_encoding=headers.get("content-encoding", ""),
                                ignored_values=e2e_context["ignored_values"],
                            )
                        except Exception as exc:
                            diagnostic["e2e_verdict_error"] = type(exc).__name__
                            verdict = unknown_e2e_verdict(
                                request.url,
                                e2e_context["fields"],
                                withhold_body=True,
                            )
                        if verdict.url:
                            diagnostic["e2e_observation"] = {
                                "url": verdict.url,
                                "fields": [fv.to_dict() for fv in verdict.fields],
                            }
                        if used_reference:
                            try:
                                resp = route.fetch(max_redirects=0)
                            except Exception:
                                route.abort()
                                return
                            if 300 <= resp.status < 400:
                                counts["login_redirect_blocked"] = True
                                diagnostic["login_post_response_status"] = resp.status
                                append_bounded("blocked_requests", {
                                    "method": request.method,
                                    "path": _safe_route_path(request.url, origin),
                                    "reason": "login_post_redirect",
                                    "phase": (
                                        "after_submit" if counts["submit_started"]
                                        else "before_submit"
                                    ),
                                    "query_present": _query_present(request.url),
                                })
                                with contextlib.suppress(Exception):
                                    resp.dispose()
                                route.fulfill(status=502, content_type="text/plain", body=b"")
                                return
                            if on_set_cookie is not None:
                                try:
                                    for header in getattr(resp, "headers_array", ()) or ():
                                        name = (
                                            header.get("name", "")
                                            if isinstance(header, dict) else ""
                                        )
                                        if name.lower() == "set-cookie":
                                            on_set_cookie(header.get("value"))
                                except Exception:
                                    on_set_cookie(None)
                            try:
                                route.fulfill(response=resp)
                            finally:
                                with contextlib.suppress(Exception):
                                    resp.dispose()
                            return
                    route.continue_()

            _at_stage("request_routing", lambda: context.route("**/*", route_request))
            if not hasattr(context, "route_web_socket"):
                raise BrowserLoginError("websocket_routing", "WebSocket routing is required")
            _at_stage(
                "websocket_routing",
                lambda: context.route_web_socket("**/*", lambda socket: socket.close()),
            )
            page = timed("browser_context", lambda: _at_stage("browser_context", context.new_page))
            timed(
                "page_navigation",
                lambda: _at_stage(
                    "page_navigation",
                    lambda: page.goto(
                        page_url, wait_until="domcontentloaded", timeout=remaining_ms()
                    ),
                ),
            )
            try:
                current_origin = _origin(page.url)
            except ValueError as exc:
                raise BrowserLoginError("origin_check", "login page left approved origin") from exc
            if current_origin != origin:
                raise BrowserLoginError("origin_check", "login page left approved origin")
            try:
                activations = activation_selectors(args)
            except ValueError as exc:
                raise BrowserLoginError("input_validation", str(exc)) from exc
            for step, activation_selector in enumerate(activations, start=1):
                def activate(
                    activation_selector: str = activation_selector, step: int = step,
                ) -> None:
                    locator = page.locator(activation_selector)
                    if args.get("form_activation_selectors") is None:
                        _form_stage(
                            page, "login_form_activation", activation_selector,
                            lambda control: control.first.wait_for(
                                state="visible", timeout=remaining_ms()
                            ),
                        )
                    else:
                        _wait_for_activation_step(
                            locator, step, len(activations), remaining_ms, diagnostic,
                        )
                    count = _at_stage("login_form_activation", locator.count)
                    if count > 1:
                        narrowed = _at_stage(
                            "login_form_activation",
                            lambda: unique_exact_password_tab(
                                page, activation_selector, count
                            ),
                        )
                        if narrowed is not None:
                            locator = narrowed
                            count = 1
                    if count != 1:
                        if args.get("form_activation_selectors") is None:
                            reason = (
                                "TimeoutError (element not found)" if count == 0
                                else f"RuntimeError (multiple matches ({count}))"
                            )
                        else:
                            reason = f"activation selector matched {count} controls"
                        raise BrowserLoginError(
                            "login_form_activation", reason,
                            retry_class="ambiguous_activation" if count > 1 else None,
                        )
                    if not _at_stage("login_form_activation", locator.is_visible):
                        reason = (
                            "TimeoutError (element present but not visible)"
                            if args.get("form_activation_selectors") is None
                            else "activation control unavailable"
                        )
                        raise BrowserLoginError("login_form_activation", reason)
                    if not _at_stage("login_form_activation", locator.is_enabled):
                        raise BrowserLoginError(
                            "login_form_activation", "activation control unavailable"
                        )
                    _at_stage(
                        "login_form_activation", lambda: locator.click(timeout=remaining_ms())
                    )
                    try:
                        current_origin = _origin(page.url)
                    except ValueError as exc:
                        raise BrowserLoginError(
                            "origin_check", "page left approved origin"
                        ) from exc
                    if current_origin != origin:
                        raise BrowserLoginError("origin_check", "page left approved origin")

                timed("login_form_activation", activate)
            user_dom = read_locator_dom_attrs(page, args["user_selector"])
            pass_dom = read_locator_dom_attrs(page, args["password_selector"])
            e2e_context["fields"] = [
                FieldInput(
                    args["user_selector"],
                    effective_user_id,
                    sensitive=False,
                    dom_name=user_dom[0],
                    dom_id=user_dom[1],
                ),
                FieldInput(
                    args["password_selector"],
                    effective_password,
                    sensitive=True,
                    dom_name=pass_dom[0],
                    dom_id=pass_dom[1],
                ),
            ]
            e2e_context["ignored_values"] = collect_page_ignored_values(page)
            timed("login_user_input", lambda: _form_stage(
                page,
                "login_user_input",
                args["user_selector"],
                lambda locator: locator.fill(effective_user_id, timeout=remaining_ms()),
            ))
            if used_reference:
                initial_submit, password_handle = _validated_submit(
                    page, args, allow_disabled=True,
                )

                def fill_reference_password() -> None:
                    locator = page.locator(args["password_selector"])
                    if not _at_stage(
                        "login_password_input",
                        lambda: is_password_input_handle(password_handle),
                    ):
                        raise BrowserLoginError("login_password_input", PASSWORD_INPUT_ONLY_ERROR)
                    try:
                        password_handle.fill(effective_password, timeout=remaining_ms())
                    except Exception as exc:
                        state = _describe_element_state(locator)
                        reason = f"{type(exc).__name__} ({state})" if state else type(exc).__name__
                        raise BrowserLoginError("login_password_input", reason) from exc
                    if not _at_stage(
                        "login_password_input",
                        lambda: is_password_input_handle(password_handle),
                    ):
                        raise BrowserLoginError("login_password_input", PASSWORD_INPUT_ONLY_ERROR)

                timed("login_password_input", fill_reference_password)
                submit = _enabled_submit(
                    page, args, remaining_ms(),
                    prevalidated_submit=initial_submit,
                )
            else:
                timed("login_password_input", lambda: _form_stage(
                    page,
                    "login_password_input",
                    args["password_selector"],
                    lambda locator: locator.fill(effective_password, timeout=remaining_ms()),
                ))
                submit = _enabled_submit(page, args, remaining_ms())
            storage_key = args["storage_key"]
            token_field = args["token_field"]
            before_storage = _at_stage(
                "session_token", lambda: page.evaluate(_STORAGE_SNAPSHOT)
            )
            if not isinstance(before_storage, dict) or any(
                not isinstance(key, str) or not isinstance(value, str)
                for key, value in before_storage.items()
            ):
                raise BrowserLoginError("session_token", "invalid session storage snapshot")
            counts["submit_started"] = True
            diagnostic["submit_started"] = True
            def submit_and_capture() -> None:
                try:
                    with page.expect_response(
                        lambda response: response.url == login_url
                        and response.request.method == "POST",
                        timeout=remaining_ms(),
                    ) as pending:
                        _at_stage("login_submit", lambda: submit.click(timeout=remaining_ms()))
                except Exception as exc:
                    if type(exc).__name__ == "TimeoutError" and (
                        counts["writes"] != 1 or counts["approved_posts"] != 1
                    ):
                        raise BrowserLoginError(
                            "session_verification",
                            "login did not perform exactly one approved POST",
                        ) from exc
                    raise
                response = pending.value
                if not counts["login_redirect_blocked"]:
                    diagnostic["login_post_response_status"] = response.status

            timed("login_submit", lambda: _at_stage("login_submit", submit_and_capture))
            if counts["login_redirect_blocked"]:
                raise BrowserLoginError(
                    "session_verification",
                    "approved login POST returned a redirect",
                )
            if counts["writes"] != 1 or counts["approved_posts"] != 1:
                raise BrowserLoginError(
                    "session_verification",
                    "login did not perform exactly one approved POST",
                )
            if not 200 <= diagnostic["login_post_response_status"] < 300:
                raise BrowserLoginError(
                    "session_verification", "approved login POST did not return success"
                )
            try:
                timed("session_token_wait", lambda: _at_stage(
                    "session_token", lambda: page.wait_for_function(
                        "async args => { const inspect = " + _STORAGE_CANDIDATES + "; "
                        "const result = await inspect(args); "
                        "return result.explicit_valid || result.candidates.length > 0; }",
                        arg=[storage_key, token_field, before_storage],
                        timeout=remaining_ms(),
                    ),
                ))
            except BrowserLoginError:
                if time.monotonic() < deadline - 1:
                    key_present, field_present = _probe_session_storage_presence(
                        page, storage_key, token_field
                    )
                    diagnostic["session_storage_key_present"] = key_present
                    diagnostic["token_field_present"] = field_present
                    try:
                        found = _storage_candidates(
                            page, storage_key, token_field, before_storage
                        )
                        diagnostic["storage_candidate_count"] = min(
                            2, len(found["candidates"])
                        )
                    except Exception:
                        pass
                raise
            first = timed("session_token_read", lambda: _at_stage(
                "session_token", lambda: _storage_candidates(
                    page, storage_key, token_field, before_storage
                ),
            ))
            # Give asynchronous UI writes a short interval to settle before accepting
            # a unique fallback. This does not submit the form again.
            if not first["explicit_present"]:
                page.wait_for_timeout(min(200, max(0, remaining_ms() - 1000)))
            found = timed("session_token_read", lambda: _at_stage(
                "session_token", lambda: _storage_candidates(
                    page, storage_key, token_field, before_storage
                ),
            ))
            diagnostic["session_storage_key_present"] = found["explicit_present"]
            diagnostic["token_field_present"] = found["explicit_valid"]
            diagnostic["storage_candidate_count"] = min(2, len(found["candidates"]))
            if found["explicit_present"]:
                if not found["explicit_valid"]:
                    raise BrowserLoginError(
                        "session_token", "configured storage entry lacks a valid token field"
                    )
                selected_key = storage_key
            elif (
                len(first["candidates"]) == 1
                and found["candidates"] == first["candidates"]
            ):
                selected_key = found["candidates"][0]
                diagnostic["storage_key_recovered"] = True
            else:
                raise BrowserLoginError(
                    "session_token", "session storage token candidate is absent or ambiguous"
                )
            # Private (never projected by `_safe_login_diagnostic`): the key the login recipe
            # records, so a recovered key is what a later login is told to use (BUG-28).
            diagnostic["_selected_storage_key"] = selected_key
            token = timed("session_token_read", lambda: _at_stage(
                "session_token", lambda: page.evaluate(
                    "([key, field]) => JSON.parse(sessionStorage.getItem(key))[field]",
                    [selected_key, token_field],
                ),
            ))
            if not isinstance(token, str) or not token:
                raise BrowserLoginError(
                    "session_verification",
                    "login did not produce an approved authenticated session",
                )
            # Keep only the observed storage key and UUID in private run memory.
            # The access token itself is already held by AuthContextStore.
            try:
                spa_user_id = page.evaluate(
                    """([key, field]) => {
                      const value = JSON.parse(sessionStorage.getItem(key));
                      return typeof value?.[field] === 'string' &&
                        typeof value?.user?.id === 'string' ? value.user.id : null;
                    }""",
                    [selected_key, token_field],
                )
                if (
                    isinstance(spa_user_id, str)
                    and str(UUID(spa_user_id)) == spa_user_id
                    and re.fullmatch(r"[A-Za-z0-9._-]{1,100}", selected_key)
                    and re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]{0,63}", token_field)
                ):
                    diagnostic["_spa_browser_metadata"] = (
                        selected_key, token_field, spa_user_id,
                    )
            except Exception:
                # Other applications can have a different session shape. Login
                # remains valid, but authenticated SPA inspection stays closed.
                pass
            remaining_ms()
            return token
        finally:
            browser.close()


# Iter42 A2: the identity GET of a login's own publication needs this much of the call's
# remaining time, and is given at most the cap below, so the login result is never lost to the
# executor's timeout.
_PUBLISH_MIN_S = 2.0
_PUBLISH_MAX_S = 15.0
LOGIN_PUBLISH_NO_TIME = "no time was left in this call to publish; call auth_context_handoff ensure"
# Run 11023254: a retry login after a login that had in fact succeeded got the store's
# acquire-only hint, and the worker then mixed acquire, its own identity GET and publish.
# With ensure wired the one next step is ensure. Keeps the store reason's lead-in. Fixed text.
LOGIN_CONTEXT_EXISTS_ENSURE = (
    "account context already exists; an earlier login of this account in this run is still "
    "usable, so do not log in again: call auth_context_handoff with action='ensure' (origin "
    "and this account_id), which returns its fresh lease, or itself sends the one identity "
    "GET and publishes it"
)
_STORE_CONTEXT_EXISTS = "account context already exists;"
# BUG-28: appended to a failed login when another login of this origin already succeeded in
# this run with other form arguments. Fixed text around the store's sanitized recipe.
LOGIN_RECIPE_FAILURE_HINT = (
    "; a browser_login already succeeded on this origin in this run with these non-secret "
    "form arguments (URLs without query or fragment), so retry with them (only the "
    "credentials and context_id are yours): "
)


def _login_recipe_candidate(args: Mapping[str, Any], storage_key: str = "") -> dict[str, Any]:
    """The structural arguments of one browser_login call, before the store's sanitization.

    Credentials, `credential_id` and `context_id` are never read. The activation controls are
    normalized to `form_activation_selectors` (the one form a later call can always use)."""
    recipe: dict[str, Any] = {
        name: args.get(name) for name in LOGIN_RECIPE_STRING_FIELDS if name in args
    }
    if storage_key:
        recipe["storage_key"] = storage_key
    with contextlib.suppress(ValueError):
        activations = activation_selectors(dict(args))
        if activations:
            recipe[LOGIN_RECIPE_ACTIVATION_FIELD] = list(activations)
    return recipe


def _run_secret_in(store: TransactionStore, run_id: str, text: str) -> bool | None:
    """Whether `text`, as written or case-folded, holds a secret the host indexed for the run.

    None (the recipe sanitizer treats it as a match) for a coverage gap and for a run with no
    secret index at all: nothing was fingerprinted there, so a miss proves nothing."""
    if not store.run_secret_index_present(run_id):
        return None
    found = store.run_text_contains_secret(run_id, text)
    if found is not False:
        return found
    return store.run_text_contains_secret(run_id, text.casefold())


def _recipe_hint(
    auth_store: AuthContextStore, run_id: str, origin: str, args: Mapping[str, Any],
) -> str:
    """LOGIN_RECIPE_FAILURE_HINT and the verified recipe of (run, origin) when this call's own
    structural arguments differ from it; "" otherwise."""
    if not origin:
        return ""
    recipe = auth_store.login_recipe(run_id, origin)
    if not recipe:
        return ""
    attempted = _login_recipe_candidate(args)
    if all(attempted.get(name) == value for name, value in recipe.items()):
        return ""  # this call already used the recipe: its failure lies elsewhere
    return LOGIN_RECIPE_FAILURE_HINT + login_recipe_text(recipe)


LOGIN_PUBLISH_DESCRIPTION = (
    " After a successful login the host also publishes the context for this account itself "
    "(published=true, identity_transaction_id). published=false leaves the login valid: call "
    "auth_context_handoff with action='ensure' before another worker needs it."
)


def _publish_login(
    publish: Callable[[ToolContext, str, str], EnsureOutcome],
    context: ToolContext, started: float, origin: str, account_id: str,
) -> dict[str, Any]:
    """Result keys of the login's own publication; never a token, principal or account ID.

    The identity GET may spend an http_request grant call; its approval reference is reported
    as `identity_approval_ref` (the audit gets its own APPROVAL_USED event through the call
    scope). An identity GET that was answered and invalidated the context (401) or did not
    prove the account adds `identity_check`: the caller then reports no authenticated
    context."""
    remaining = (context.timeout_s or 30) - (time.monotonic() - started) - _PUBLISH_MIN_S
    if remaining < _PUBLISH_MIN_S:
        return {"published": False, "publish_error": LOGIN_PUBLISH_NO_TIME}
    ensured = publish(
        replace(context, timeout_s=min(remaining, _PUBLISH_MAX_S)), origin, account_id,
    )
    outcome = ensured.output
    keys: dict[str, Any] = {"published": not outcome.is_error}
    if outcome.is_error:
        keys["publish_error"] = outcome.content
        if ensured.identity in {IDENTITY_INVALIDATED, IDENTITY_UNVERIFIED}:
            keys["identity_check"] = ensured.identity
    else:
        with contextlib.suppress(ValueError, TypeError, KeyError):
            keys["identity_transaction_id"] = json.loads(outcome.content)[
                "identity_transaction_id"
            ]
    if outcome.approval_ref:
        keys["identity_approval_ref"] = outcome.approval_ref
    return keys


def browser_login_tool(
    auth_store: AuthContextStore,
    policy: PolicyConfig,
    transaction_store: TransactionStore | None = None,
    *,
    login_credentials: Mapping[str, CredentialReference] | None = None,
    local_signer_status: bool = False,
    publish: Callable[[ToolContext, str, str], EnsureOutcome] | None = None,
) -> ToolSpec:
    """Register a browser UI login with one approved POST and run-local token handoff.

    `publish` (Iter42 A2, wired by `default_tools` to `ensure_account_context`) is called
    with (context, origin, account ID) after a successful account login: the result then says
    whether the login was published. A refusal leaves the login valid and unpublished, so the
    worker can still call `auth_context_handoff` `ensure`. None keeps the legacy result."""

    cred_map, cred_ids = snapshot_login_credentials(login_credentials)
    # Never part of a login recipe (BUG-28): every configured credential and its reference ID.
    configured_secrets = tuple(
        value
        for reference in cred_map.values()
        for value in (reference.credential_id, reference.user_id, reference.password)
        if isinstance(value, str) and value
    )
    failed_attempts: set[tuple[Any, ...]] = set()
    failed_lock = RLock()

    def attempt_key(
        args: dict[str, Any], run_id: str, *, user_id: str | None = None
    ) -> tuple[Any, ...]:
        selectors = args.get("form_activation_selectors")
        activations = (
            tuple(selectors) if isinstance(selectors, list)
            else (args.get("form_activation_selector") or args.get("pre_click_selector") or "",)
        )
        effective_user_id = user_id if user_id is not None else args.get("user_id")
        return (
            run_id, effective_user_id, args.get("page_url"), args.get("url"),
            activations, args.get("user_selector"), args.get("password_selector"),
            args.get("submit_selector"),
        )

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        started = time.monotonic()
        try:
            login_arg = args.get("url", "")
            page_arg = args.get("page_url", "")
            resolved = resolve_login_credentials(
                args,
                cred_map,
                login_url=login_arg if isinstance(login_arg, str) else "",
                page_url=page_arg if isinstance(page_arg, str) else "",
            )
        except CredentialResolutionError as exc:
            return ToolOutput(
                f"Browser login failed at input_validation: {exc}; "
                "no authentication context was registered",
                is_error=True,
            )
        run_id = (
            transaction_store.cookie_run_id(context.run_id)
            if transaction_store is not None else context.run_id
        )
        key = attempt_key(args, run_id, user_id=resolved.user_id)
        with failed_lock:
            rejected = key in failed_attempts
        if rejected:
            try:
                rejected_origin = _origin(args["url"])
            except (AuthContextError, ValueError, KeyError, TypeError):
                rejected_origin = ""
            return ToolOutput(
                "Browser login was already rejected with the same endpoint and selectors; "
                "inspect the observed transport request or select one unique form control "
                "before retrying; no authentication context was registered"
                + _recipe_hint(auth_store, run_id, rejected_origin, args),
                is_error=True,
            )
        context_id = f"{context.run_id}-{args['context_id']}"
        if auth_store.exists(context_id):
            return ToolOutput("Authentication context already exists", is_error=True)
        try:
            origin = _origin(args["url"])
        except (AuthContextError, ValueError):
            # Preserve the browser tool's staged input-validation diagnostic.
            origin = ""
        account_id = resolved.user_id
        login_reserved = False
        if account_id and origin:
            try:
                auth_store.begin_account_login(run_id, origin, account_id)
                login_reserved = True
            except AuthContextError as exc:
                reason = str(exc)
                if publish is not None and reason.startswith(_STORE_CONTEXT_EXISTS):
                    reason = LOGIN_CONTEXT_EXISTS_ENSURE
                return ToolOutput(reason, is_error=True)
        diagnostic: dict[str, Any] = {}

        def observe_cookie_header(raw: str | None) -> None:
            if transaction_store is None:
                return
            # Coverage contract: an unreadable header (None / non-str) or a
            # non-blank header SimpleCookie cannot parse may hide a secret, so
            # it fails closed.  A blank header or parsed morsels whose values
            # are all empty (cookie deletion such as ``sid=; Max-Age=0``)
            # carry nothing to redact and must not poison run coverage.
            try:
                if not isinstance(raw, str):
                    raise ValueError("cookie header unavailable")
                values = _parse_set_cookie(raw)
                if values:
                    transaction_store.register_run_secrets(context.run_id, *values)
            except (
                CookieError, TypeError, ValueError, AttributeError,
                RecursionError, UnicodeError,
            ):
                transaction_store.mark_run_secret_coverage_incomplete(
                    context.run_id, producer=GapProducer.BROWSER_LOGIN
                )
        try:
            if transaction_store is not None:
                transaction_store.register_run_secrets(context.run_id, resolved.password)
            token = _browser_login(
                args, policy, context.timeout_s or 30,
                on_set_cookie=observe_cookie_header if transaction_store is not None else None,
                diagnostic=diagnostic,
                user_id=resolved.user_id,
                password=resolved.password,
                used_reference=resolved.used_reference,
                local_signer_status=local_signer_status,
            )
            if transaction_store is not None:
                transaction_store.register_run_secrets(context.run_id, token)
            selected_storage_key = diagnostic.pop("_selected_storage_key", "")
            spa_metadata = diagnostic.pop("_spa_browser_metadata", ())
            if not (
                isinstance(spa_metadata, tuple)
                and len(spa_metadata) == 3
                and all(isinstance(value, str) for value in spa_metadata)
            ):
                spa_metadata = ("", "", "")
            _at_stage(
                "auth_registration",
                lambda: auth_store.register(
                    context_id,
                    origin=origin,
                    headers={"Authorization": f"Bearer {token}"},
                    spa_storage_key=spa_metadata[0],
                    spa_token_field=spa_metadata[1],
                    spa_user_id=spa_metadata[2],
                ),
            )
        except BrowserLoginError as exc:
            blocked_wrong_target = any(
                row.get("method") == "POST"
                and row.get("reason") == "unexpected_post_target"
                and row.get("phase") == "after_submit"
                for row in diagnostic.get("blocked_requests", [])
                if isinstance(row, dict)
            )
            ambiguous_activation = (
                exc.stage == "login_form_activation"
                and exc.retry_class == "ambiguous_activation"
            )
            ref_session_failed = (
                resolved.used_reference and exc.stage == "session_verification"
            )
            if blocked_wrong_target or ambiguous_activation or ref_session_failed:
                with failed_lock:
                    failed_attempts.add(key)
            return ToolOutput(
                f"Browser login failed at {exc.stage}: {exc}; "
                "no authentication context was registered; diagnostic: "
                + json.dumps(_safe_login_diagnostic(diagnostic, exc), sort_keys=True)
                + _recipe_hint(auth_store, run_id, origin, args),
                is_error=True,
            )
        except Exception as exc:
            error = BrowserLoginError("unexpected_error", type(exc).__name__)
            return ToolOutput(
                f"Browser login failed at unexpected_error: {type(exc).__name__}; "
                "no authentication context was registered; diagnostic: "
                + json.dumps(_safe_login_diagnostic(diagnostic, error), sort_keys=True),
                is_error=True,
            )
        finally:
            if login_reserved:
                auth_store.finish_account_login(
                    run_id, origin, account_id,
                    context_id if auth_store.exists(context_id) else None,
                    worker_run_id=context.run_id,
                    credential_reference_login=resolved.used_reference,
                )
        result_payload: dict[str, Any] = {
            "authenticated": True,
            "auth_context_id": context_id,
        }
        obs = diagnostic.get("e2e_observation")
        if isinstance(obs, dict) and obs.get("url") and isinstance(obs.get("fields"), list):
            result_payload["field_verdicts"] = obs["fields"]
            result_payload["e2e_observation"] = obs
        verdict_error = diagnostic.get("e2e_verdict_error")
        if (
            isinstance(verdict_error, str)
            and verdict_error
            and len(verdict_error) <= 64
            and verdict_error.isidentifier()
        ):
            result_payload["e2e_verdict_error"] = verdict_error
        if publish is not None and login_reserved and auth_store.exists(context_id):
            result_payload.update(_publish_login(publish, context, started, origin, account_id))
            if (
                "identity_check" not in result_payload
                and not auth_store.usable_for(context_id, run_id=run_id, origin=origin)
            ):
                # Whatever the publication reported, a context that is unusable by now is never
                # handed out as authenticated: one the login's own identity GET left unusable
                # (a 401, also one whose body could not be read; Astra 6.2 re-review, item 5),
                # and one invalidated right after a successful publication (BLOCK 5).
                result_payload["identity_check"] = IDENTITY_INVALIDATED
            if "identity_check" in result_payload:
                # Fail closed (A2): the identity endpoint answered and the context is either
                # invalidated (401) or not shown to be this account. No authenticated context
                # is claimed and its ID is not handed out; an unverified login stays in the
                # store, so auth_context_handoff ensure can still retry its publication.
                result_payload["authenticated"] = False
                result_payload.pop("auth_context_id", None)
                return ToolOutput(json.dumps(result_payload), is_error=True)
        if origin and auth_store.usable_for(context_id, run_id=run_id, origin=origin):
            # BUG-28: the form arguments that just logged in, for a later re-login of any
            # account on this origin. Sanitized by the store; never a credential or token.
            auth_store.record_login_recipe(
                run_id, origin,
                _login_recipe_candidate(
                    args,
                    selected_storage_key if isinstance(selected_storage_key, str) else "",
                ),
                forbidden=(
                    resolved.user_id, resolved.password, token, context_id, *configured_secrets,
                ),
                # Every secret the host observed in this run (the login's session cookies,
                # tokens of other captures): a recipe field holding one is never kept.
                contains_secret=(
                    partial(_run_secret_in, transaction_store, run_id)
                    if transaction_store is not None else None
                ),
            )
        return ToolOutput(json.dumps(result_payload))

    base_description = (
        "Log in through the site's own JavaScript UI using a scoped browser. One POST to the "
        "approved login API URL is allowed; other writes, cross-origin requests, service "
        "workers and WebSockets are blocked. If the observed login form is hidden behind "
        "tabs or buttons, supply observed form_activation_selectors in order (up to three) "
        "to click them in one browser context before filling. A single "
        "form_activation_selector remains supported. "
        "Use the unique form-associated submit_selector from an available passive form "
        "inspection (prepare_e2e_body or xss_spa_inspect); "
        "the control must be visible, enabled, and submit the form containing both fields. "
        "Derive storage_key and token_field from an observed JavaScript sessionStorage.setItem "
        "write and the shape of the value written there; a token variable name, generic "
        "token guess, HTTP 200, or login page appearance is insufficient evidence. A wrong key "
        "can be recovered only when one new or changed "
        "JSON object has the exact supplied nonempty string token field after a 2xx "
        "approved POST. Missing or multiple candidates fail closed. HTTP 2xx and token "
        "presence do not independently attest the account principal. "
        "Stores the resulting sessionStorage bearer token "
        "in a run-local auth context and returns only its ID for later http_request/http_send "
        "calls. pre_click_selector is supported as an alias for form_activation_selector. "
        "If the failure diagnostics show a redacted path, a blocked prerequisite GET, a "
        "query-bearing or outside-origin POST target, or no attempted POST, report that the "
        "login transport is still unobserved; do not infer a POST URL from them. "
        "A path shown in failure diagnostics is not an approval; do not request approval for "
        "that path or expose request secrets. "
        "The result also reports a per-field transport verdict (transformed, plain, not_sent, "
        "unknown) comparing the typed values with the approved POST body. "
        "Requires an explicit browser_login POST permission."
    )
    if publish is not None:
        base_description += LOGIN_PUBLISH_DESCRIPTION
    base_properties: dict[str, Any] = {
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
        "form_activation_selectors": {
            "type": "array",
            "items": {"type": "string", "minLength": 1, "maxLength": 200},
            "minItems": 1,
            "maxItems": 3,
            "description": "Observed controls to reveal the form, clicked in order",
        },
        "user_id": {"type": "string", "minLength": 1},
        "password": {"type": "string", "minLength": 1},
        "user_selector": {"type": "string", "minLength": 1, "maxLength": 200},
        "pre_click_selector": {
            "type": "string", "minLength": 1, "maxLength": 200,
            "description": (
                "Optional selector to click before filling, such as a password-login tab"
            ),
        },
        "password_selector": {"type": "string", "minLength": 1, "maxLength": 200},
        "submit_selector": {"type": "string", "minLength": 1, "maxLength": 200},
        "storage_key": {"type": "string", "minLength": 1, "maxLength": 100},
        "token_field": {"type": "string", "minLength": 1, "maxLength": 100},
        "context_id": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,32}$"},
        "method": {"const": "POST"},
    }
    base_required = [
        "url", "page_url", "user_id", "password", "user_selector", "password_selector",
        "submit_selector", "storage_key", "token_field", "context_id", "method",
    ]
    properties, required, description = build_credential_schema(
        cred_ids, base_properties, base_required, base_description
    )

    return ToolSpec(
        name="browser_login",
        description=description,
        parameters={
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": False,
        },
        handler=handler,
        mutating=True,
        url_params=("url",),
        timeout_s=60,
    )
