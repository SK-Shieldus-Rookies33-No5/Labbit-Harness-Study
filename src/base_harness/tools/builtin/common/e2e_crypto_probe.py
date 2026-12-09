"""Two complementary bypasses for front-end input filtering on encrypted fields.

`e2e_crypto_field_probe` drives a normal browser but neutralizes the DOM constraint
validation (maxlength/pattern/required, `checkValidity`) and the page's own input
gates for the observed fields, injects each value through the native property
setter, and observes the app's SubtleCrypto `encrypt` calls. Observation state
never lives in a page-writable global that is echoed back: the page reports only
counters and a match flag through a host-side binding, the host compares against
SHA-256 digests it computed itself, and the tool output carries no digest, length,
or page-supplied free text. The target POST is still aborted before transmission,
exactly like `prepare_e2e_body`.

`e2e_encrypt_field_adapter` needs no browser: it calls the target's encryption
spec directly and produces the ciphertext envelope. Its RSA public key is never a
free argument: it must come from an observed same-origin key transaction
(`key_call_id`) or an operator-set `HARNESS_E2E_*` variable (`public_key_env`), so
a prompt-injected caller cannot substitute an attacker key. Nonces are always
generated randomly; a caller-supplied fixed nonce is not accepted.

Plaintext for sensitive-named fields comes exclusively from a `HARNESS_E2E_*`
environment variable; the value is registered as a run secret and is never
returned or logged. Literal values are allowed only for nonsecret probe inputs.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import secrets
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidKey, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from base_harness.config import PolicyConfig, read_e2e_secret
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from .browser_permissions import contains_secret_form, grant_scoped_loopback_access
from .e2e_body import E2EPreparationError, _browser, _field_value, _origin
from .e2e_verdict import (
    FieldInput,
    collect_page_ignored_values,
    evaluate_e2e_verdict,
    read_locator_dom_attrs,
    read_request_body_bytes,
    sanitize_observation_url,
    unknown_e2e_verdict,
)
from .login_activation import activation_selectors

_ENV_NAME = re.compile(r"HARNESS_E2E_[A-Z0-9_]{1,52}\Z")
_READ_METHODS = {"GET", "HEAD", "OPTIONS"}
_SCHEMES = ("rsa-oaep", "aes-gcm", "rsa-oaep-aes-gcm-envelope")
_AAD_MAX = 4096
_ALGORITHM_ALLOWLIST = frozenset({
    "AES-CTR", "AES-CBC", "AES-GCM", "AES-KW", "RSA-OAEP", "RSA-PSS", "ECDSA",
    "ECDH", "HMAC", "Ed25519", "HKDF", "PBKDF2", "SHA-1", "SHA-256", "SHA-384",
    "SHA-512", "RSASSA-PKCS1-v1_5",
})
_GCM_NONCE_LEN = 12
# Names treated as sensitive on any token boundary (segment match, case-insensitive).
_SENSITIVE_EXACT = {
    "pw", "pwd", "pin", "otp", "cvv", "secret", "token", "password", "passwd",
    "passphrase", "credential", "credentials", "apikey", "api_key",
}
_SENSITIVE_SUBSTRINGS = ("password", "passwd", "passphrase", "credential", "apikey")


def _is_sensitive_name(name: str) -> bool:
    """True when a selector/field name looks sensitive on token or glued forms."""
    glued = re.sub(r"[^A-Za-z0-9]+", "", name).lower()
    for segment in re.split(r"[^A-Za-z0-9]+", name.lower()):
        if not segment:
            continue
        if segment in _SENSITIVE_EXACT:
            return True
        if any(marker in segment for marker in _SENSITIVE_SUBSTRINGS):
            return True
    # "api_key"/"apiKey" glue into one token; check the glued form too.
    return any(marker in glued for marker in _SENSITIVE_SUBSTRINGS) or "apikey" in glued


# Template for the page-side hook. `__SELECTORS_JSON__` is replaced with the JSON
# array of the observed field selectors so constraint stripping stays scoped.
# State lives in a closure, not a page-writable global; the only page->host
# channel is the `__harnessCryptoReport` binding, whose payload the host
# re-validates (counters, match flag, algorithm-name allowlist shape).
_HOOK_TEMPLATE = """((SELECTORS) => {
  if (window !== window.top) return;
  const state = { stripped: 0, encrypts: 0, matched: 0, algorithms: [] };
  const report = () => {
    try {
      if (typeof window.__harnessCryptoReport === 'function') {
        window.__harnessCryptoReport({
          stripped: state.stripped,
          encrypts: state.encrypts,
          matched: state.matched,
          algorithms: state.algorithms.slice(0, 8),
        });
      }
    } catch (_) {}
  };
  const CONSTRAINTS = ['maxlength', 'minlength', 'pattern', 'required', 'max', 'min', 'step'];
  const isTarget = (el) => SELECTORS.some((s) => {
    try { return el.matches(s); } catch (_) { return false; }
  });
  const strip = (el) => {
    if (!isTarget(el)) return;
    let removed = false;
    for (const name of CONSTRAINTS) {
      if (el.hasAttribute && el.hasAttribute(name)) {
        el.removeAttribute(name);
        removed = true;
      }
    }
    if (removed) state.stripped += 1;
    try { el.checkValidity = () => true; } catch (_) {}
    try { el.setCustomValidity = () => {}; } catch (_) {}
  };
  const sweep = () => {
    try {
      document.querySelectorAll('input,textarea,select').forEach(strip);
      document.querySelectorAll('form').forEach((form) => {
        let targeted = false;
        try {
          targeted = SELECTORS.length > 0 && !!form.querySelector(SELECTORS.join(','));
        } catch (_) {}
        if (!targeted) return;
        form.noValidate = true;
        try { form.checkValidity = () => true; } catch (_) {}
        try { form.reportValidity = () => true; } catch (_) {}
      });
    } catch (_) {}
  };
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', sweep);
  }
  sweep();
  try {
    new MutationObserver(sweep).observe(document.documentElement,
      { childList: true, subtree: true, attributes: true });
  } catch (_) {}
  const subtle = window.crypto && window.crypto.subtle;
  // Only `encrypt` is observed; `digest`/`sign` stay pristine so a hashing-only
  // page cannot inflate the match, and the wrapper never recurses through a
  // wrapped digest.
  if (subtle && typeof subtle.encrypt === 'function' && typeof subtle.digest === 'function') {
    const originalDigest = subtle.digest.bind(subtle);
    const originalEncrypt = subtle.encrypt.bind(subtle);
    subtle.encrypt = async function (algorithm, key, data) {
      let matched = false;
      let name = '';
      try {
        name = String((algorithm && algorithm.name) || '');
        const bytes = data instanceof ArrayBuffer ? new Uint8Array(data)
          : (ArrayBuffer.isView(data)
              ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength) : null);
        const expected = window.__harnessCryptoExpect;
        if (bytes && Array.isArray(expected)) {
          const hash = await originalDigest('SHA-256', bytes);
          const hex = Array.from(new Uint8Array(hash))
            .map((b) => b.toString(16).padStart(2, '0')).join('');
          matched = expected.includes(hex);
        }
      } catch (_) {}
      state.encrypts += 1;
      if (matched) state.matched += 1;
      if (name && state.algorithms.length < 8 && !state.algorithms.includes(name)) {
        state.algorithms.push(name);
      }
      report();
      return originalEncrypt(algorithm, key, data);
    };
  }
})(__SELECTORS_JSON__);"""

_EXPECT_SCRIPT = "(list) => { window.__harnessCryptoExpect = list; }"

# Injection runs on a unique, visible, enabled, non-hidden control handle. It
# strips that control's constraints, sets the value through the native setter,
# emits input/change so page scripts observe it, then re-asserts the value after
# synchronous page filters and fails closed if the control does not hold it.
_INJECT_SCRIPT = """(el, value) => {
  if (!el || el.nodeType !== 1) return { ok: false, reason: 'missing' };
  const tag = el.tagName;
  if (tag !== 'INPUT' && tag !== 'TEXTAREA' && tag !== 'SELECT') {
    return { ok: false, reason: 'unsupported' };
  }
  if (el.type === 'hidden') return { ok: false, reason: 'hidden' };
  if (el.matches(':disabled') || el.readOnly || el.inert ||
      (el.closest && el.closest('[inert]'))) {
    return { ok: false, reason: 'locked' };
  }
  const visible = typeof el.checkVisibility === 'function'
    ? el.checkVisibility() : el.getClientRects().length > 0;
  if (!visible) return { ok: false, reason: 'invisible' };
  let stripped = 0;
  for (const name of ['maxlength', 'minlength', 'pattern', 'required']) {
    if (el.hasAttribute && el.hasAttribute(name)) { el.removeAttribute(name); stripped += 1; }
  }
  const form = el.form;
  if (form) {
    form.noValidate = true;
    try { form.checkValidity = () => true; } catch (_) {}
    try { form.reportValidity = () => true; } catch (_) {}
  }
  try { el.setCustomValidity = () => {}; } catch (_) {}
  const proto = tag === 'TEXTAREA' ? window.HTMLTextAreaElement.prototype
    : (tag === 'SELECT' ? window.HTMLSelectElement.prototype
      : window.HTMLInputElement.prototype);
  const setter = Object.getOwnPropertyDescriptor(proto, 'value').set;
  setter.call(el, value);
  el.dispatchEvent(new Event('input', { bubbles: true }));
  el.dispatchEvent(new Event('change', { bubbles: true }));
  // Page input handlers may have filtered the value synchronously; re-assert so
  // the crypto boundary sees the injected value, then verify it stuck.
  setter.call(el, value);
  if (el.value !== value) return { ok: false, reason: 'value_mismatch', stripped };
  return { ok: true, stripped };
}"""


def _hook_script(selectors: list[str]) -> str:
    return _HOOK_TEMPLATE.replace(
        "__SELECTORS_JSON__", json.dumps(selectors, ensure_ascii=True)
    )


def _expected_digests(value: str) -> set[str]:
    """SHA-256 forms the page could encrypt: the raw value and its JSON encoding."""
    forms = {value, json.dumps(value, ensure_ascii=False)}
    return {hashlib.sha256(form.encode()).hexdigest() for form in forms}


def _boundary_from_reports(reports: list[Any]) -> dict[str, Any]:
    """Validate the last well-shaped page report.

    Only bounded counters and an allowlisted algorithm vocabulary cross the page
    boundary: a malicious page cannot smuggle secret-derived free text into the
    output through the report channel.
    """
    last = None
    for payload in reversed(reports):
        if (
            isinstance(payload, dict)
            and all(
                isinstance(payload.get(key), int)
                for key in ("stripped", "encrypts", "matched")
            )
            and 0 <= payload["encrypts"] <= 1_000_000
            and 0 <= payload["matched"] <= 1_000_000
            and 0 <= payload["stripped"] <= 100_000
        ):
            last = payload
            break
    if last is None:
        return {
            "constraints_stripped": 0,
            "calls_observed": False,
            "value_encrypted": False,
            "algorithms": [],
        }
    algorithms: list[str] = []
    for name in last.get("algorithms") or []:
        if not isinstance(name, str) or name not in _ALGORITHM_ALLOWLIST:
            continue
        if name not in algorithms:
            algorithms.append(name)
        if len(algorithms) >= 8:
            break
    return {
        "constraints_stripped": last["stripped"],
        "calls_observed": last["encrypts"] > 0,
        "value_encrypted": last["matched"] > 0 and last["encrypts"] > 0,
        "algorithms": algorithms,
    }


_INJECT_REASONS = frozenset({
    "missing", "unsupported", "hidden", "locked", "invisible", "value_mismatch", "unknown",
})


def _sanitize_injected(result: Any) -> dict[str, Any]:
    """Constrain the page-returned injection outcome to bounded, known shapes."""
    if not isinstance(result, dict):
        return {"ok": False, "reason": "unknown"}
    ok = result.get("ok") is True
    reason = result.get("reason")
    if not isinstance(reason, str) or reason not in _INJECT_REASONS:
        reason = "unknown"
    stripped = result.get("stripped")
    if not isinstance(stripped, int) or not 0 <= stripped <= 16:
        stripped = 0
    return {"ok": ok, "reason": reason, "stripped": stripped}


def _observe_crypto_probe(
    args: dict[str, Any],
    policy: PolicyConfig,
    timeout_s: float,
    *,
    transaction_store: TransactionStore | None = None,
    run_id: str = "",
    secret_registrar: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    page_url = args["page_url"]
    request_url = args["request_url"]
    origin = _origin(page_url)
    if policy.url_scope_error("page_url", page_url) is not None:
        raise E2EPreparationError("input_validation", "page is outside approved scope")
    if (
        _origin(request_url) != origin
        or policy.url_scope_error("request_url", request_url) is not None
        or urlsplit(request_url).fragment
    ):
        raise E2EPreparationError("input_validation", "request URL is outside approved scope")
    fields = args["fields"]
    if not isinstance(fields, list) or not 1 <= len(fields) <= 20:
        raise E2EPreparationError("input_validation", "expected 1..20 fields")
    # Validate every field before launching a browser: a sensitive-named field
    # with a literal value, a bad env name, or an unset secret fails closed here.
    for field in fields:
        if not isinstance(field, dict) or not isinstance(field.get("selector"), str):
            raise E2EPreparationError("input_validation", "invalid field")
        if _is_sensitive_name(field["selector"]) and "value_env" not in field:
            raise E2EPreparationError(
                "input_validation", "sensitive fields require value_env"
            )
        try:
            _field_value(field)  # shape/env validation; registration happens below
        except (KeyError, TypeError) as exc:
            raise E2EPreparationError(
                "input_validation", "field requires value or value_env"
            ) from exc

    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise E2EPreparationError("dependency", "Playwright is not installed") from exc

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
                "seen": 0, "captured": [], "other_writes": 0, "inputs_started": False,
                "secret_gets_blocked": 0,
            }
            sensitive_values: list[str] = []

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
                elif request.method == "POST" and request.url == request_url:
                    body_bytes, decode_ok = read_request_body_bytes(request)
                    headers = getattr(request, "headers", None) or {}
                    state["captured"].append({
                        "method": request.method,
                        "url": request.url,
                        "content_type": headers.get("content-type", ""),
                        "content_encoding": headers.get("content-encoding", ""),
                        "body_bytes": body_bytes,
                        "decode_ok": decode_ok,
                    })
                    route.abort()  # Observe the app-produced body without transmitting it.
                elif request.method in _READ_METHODS and (
                    not state["inputs_started"] or same_origin
                ):
                    # Once typing has started, a same-origin GET that carries a
                    # sensitive value (literal or encoded) in its URL is stopped:
                    # page input handlers must not leak it into query strings.
                    if (
                        state["inputs_started"]
                        and sensitive_values
                        and contains_secret_form(request.url, sensitive_values)
                    ):
                        state["secret_gets_blocked"] += 1
                        route.abort()
                    else:
                        route.continue_()
                else:
                    state["other_writes"] += 1
                    route.abort()

            context.route("**/*", route_request)
            if not hasattr(context, "route_web_socket"):
                raise E2EPreparationError(
                    "websocket_routing", "WebSocket routing is required"
                )
            context.route_web_socket("**/*", lambda socket: socket.close())
            page = context.new_page()
            reports: list[Any] = []

            def on_crypto_report(source: Any, payload: Any) -> None:
                if len(reports) < 64:
                    reports.append(payload)

            page.expose_binding("__harnessCryptoReport", on_crypto_report)
            selectors = [field["selector"] for field in fields]
            page.add_init_script(script=_hook_script(selectors))
            try:
                page.goto(page_url, wait_until="domcontentloaded", timeout=remaining_ms())
            except Exception as exc:
                raise E2EPreparationError("page_navigation", type(exc).__name__) from exc
            if _origin(page.url) != origin:
                raise E2EPreparationError("origin_check", "page left approved origin")
            page.wait_for_timeout(300)
            if page.url != page_url:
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
                control = page.locator(activation)
                try:
                    matches = control.count()
                except Exception as exc:
                    raise E2EPreparationError(
                        "form_activation", type(exc).__name__
                    ) from exc
                if matches != 1:
                    raise E2EPreparationError(
                        "form_activation", f"activation selector matched {matches} controls"
                    )
                if not control.is_visible() or not control.is_enabled():
                    raise E2EPreparationError("form_activation", "activation control unavailable")
                control.click(timeout=remaining_ms())
                try:
                    current_origin = _origin(page.url)
                except E2EPreparationError as exc:
                    raise E2EPreparationError(
                        "origin_check", "page left approved origin"
                    ) from exc
                if current_origin != origin:
                    raise E2EPreparationError("origin_check", "page left approved origin")

            ignored_values = collect_page_ignored_values(page)
            field_inputs: list[FieldInput] = []
            for field in fields:
                value = _field_value(field, secret_registrar=secret_registrar)
                is_sensitive = bool(
                    field.get("sensitive", False)
                    or "value_env" in field
                    or _is_sensitive_name(field["selector"])
                )
                if is_sensitive:
                    sensitive_values.append(value)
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
            # The page compares encrypt inputs against these digests and reports
            # only a match flag; digests never leave the host.
            digests = sorted(
                {digest for item in field_inputs for digest in _expected_digests(item.value)}
            )
            page.evaluate(_EXPECT_SCRIPT, digests)

            injected: dict[str, dict[str, Any]] = {}
            state["inputs_started"] = True
            for field, item in zip(fields, field_inputs, strict=True):
                control = page.locator(field["selector"])
                try:
                    matches = control.count()
                except Exception as exc:
                    raise E2EPreparationError("field_input", type(exc).__name__) from exc
                if matches != 1:
                    raise E2EPreparationError(
                        "field_input", f"selector matched {matches} controls"
                    )
                try:
                    evaluate_result = control.evaluate(_INJECT_SCRIPT, item.value)
                except Exception as exc:
                    raise E2EPreparationError("field_input", type(exc).__name__) from exc
                injected[field["selector"]] = _sanitize_injected(evaluate_result)
                if not injected[field["selector"]].get("ok"):
                    raise E2EPreparationError(
                        "field_input",
                        "value injection into the observed control was blocked "
                        f"(reason: {injected[field['selector']].get('reason', 'unknown')})",
                    )
            try:
                page.locator(args["submit_selector"]).click(timeout=remaining_ms())
            except Exception as exc:
                if not state["captured"]:
                    raise E2EPreparationError("form_submit", type(exc).__name__) from exc

            capture_deadline = min(deadline, time.monotonic() + 10)
            while not state["captured"] and time.monotonic() < capture_deadline:
                page.wait_for_timeout(50)
            # Let any encryption-report binding calls dispatched at submit time land.
            page.wait_for_timeout(500)

            if len(state["captured"]) != 1 or state["other_writes"]:
                raise E2EPreparationError(
                    "request_capture",
                    "expected exactly one target POST and no other writes",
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

            boundary = _boundary_from_reports(reports)
            output_payload: dict[str, Any] = {
                "method": captured["method"],
                "url": verdict.url or sanitize_observation_url(captured["url"]),
                "content_type": captured["content_type"],
                "post_sent": False,
                "field_verdicts": [fv.to_dict() for fv in verdict.fields],
                "validation_bypass": {
                    "constraints_stripped": boundary.get("constraints_stripped", 0),
                    "injected": {
                        selector: {"ok": True, "stripped": item.get("stripped", 0)}
                        for selector, item in injected.items()
                    },
                },
                "encryption_boundary": boundary,
                "body_withheld": verdict.body_withheld or any(
                    field_item.sensitive and result.verdict == "not_sent"
                    for field_item, result in zip(field_inputs, verdict.fields, strict=True)
                ),
            }
            if verdict_error:
                output_payload["e2e_verdict_error"] = verdict_error
            if not output_payload["body_withheld"] and body_bytes is not None:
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


def e2e_crypto_field_probe_tool(
    policy: PolicyConfig,
    transaction_store: TransactionStore | None = None,
    *,
    secret_registrar: Callable[[str], None] | None = None,
) -> ToolSpec:
    """Expose the constraint/validation-bypassing field probe to the planner."""

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        if not all(
            key in arguments for key in ("request_url", "fields", "submit_selector")
        ):
            return ToolOutput(
                "probe requires request_url, fields, and submit_selector", is_error=True
            )
        try:
            result = _observe_crypto_probe(
                arguments,
                policy,
                context.timeout_s or 60,
                transaction_store=transaction_store,
                run_id=context.run_id,
                secret_registrar=secret_registrar,
            )
        except E2EPreparationError as exc:
            return ToolOutput(f"E2E crypto probe failed at {exc.stage}: {exc}", is_error=True)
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
        name="e2e_crypto_field_probe",
        description=(
            "Probe how a target encrypts field values that its front end would normally "
            "filter. Unlike prepare_e2e_body's plain .fill(), this tool neutralizes DOM "
            "constraint validation (maxlength/pattern/required, checkValidity) and form "
            "gates for the observed selectors, injects each value through the native "
            "property setter, and observes the app's SubtleCrypto encrypt calls to report "
            "whether the injected value reached an encryption call. It fails closed on "
            "hidden, disabled, readonly, inert, or non-unique controls, and stops "
            "same-origin GETs that would carry a sensitive value in the query string. "
            "The target POST is aborted before transmission; all other writes and "
            "out-of-scope requests are blocked. Use it after prepare_e2e_body inspect has "
            "observed the form, with exact observed selectors and the observed POST URL. "
            "Secrets and sensitive-named fields must use a HARNESS_E2E_* environment "
            "variable named by value_env; literal values are only for nonsecret probe "
            "inputs. The result reports per-field transport verdicts, the count of "
            "stripped constraints, and an encryption_boundary summary (calls_observed / "
            "value_encrypted / algorithm names); value_encrypted=true attests the "
            "injected value reached a SubtleCrypto encrypt call, not that the encryption "
            "is sound, and no digest, length, or secret-derived text is ever returned. "
            "Encryption inside iframes and libraries that do not use SubtleCrypto are "
            "not observed; report that gap instead of guessing."
        ),
        parameters={
            "type": "object",
            "properties": {
                "page_url": {"type": "string"},
                "request_url": {"type": "string"},
                "fields": {"type": "array", "items": field_schema, "minItems": 1, "maxItems": 20},
                "submit_selector": {"type": "string", "minLength": 1, "maxLength": 200},
                "form_activation_selector": {"type": "string", "minLength": 1, "maxLength": 200},
                "form_activation_selectors": {
                    "type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 200},
                    "minItems": 1, "maxItems": 3,
                },
            },
            "required": ["page_url", "request_url", "fields", "submit_selector"],
            "additionalProperties": False,
        },
        handler=handler,
        url_params=("page_url", "request_url"),
        timeout_s=60,
    )


def _decode_strict_b64(text: Any) -> bytes:
    """Canonical standard base64 only: padded, no URL-safe/mixed alphabet, canonical bits."""
    if not isinstance(text, str):
        raise ValueError("invalid base64")
    candidate = text.strip()
    if not candidate or len(candidate) % 4 or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", candidate):
        raise ValueError("invalid base64")
    raw = base64.b64decode(candidate, validate=True)
    if base64.b64encode(raw).decode() != candidate:
        raise ValueError("non-canonical base64")
    return raw


def _load_public_key_strict(value: Any) -> rsa.RSAPublicKey:
    """SPKI only: PEM 'PUBLIC KEY' or canonical base64 DER; RSA >= 2048 bits."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("invalid public key")
    text = value.strip()
    if "-----BEGIN" in text:
        if not text.startswith("-----BEGIN PUBLIC KEY-----"):
            raise ValueError("only SPKI PEM is accepted")
        key = serialization.load_pem_public_key(text.encode())
    else:
        key = serialization.load_der_public_key(_decode_strict_b64(text))
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise ValueError("unsupported public key")
    return key


def _scan_public_key(value: Any, depth: int = 0) -> rsa.RSAPublicKey | None:
    """First parseable RSA SPKI string in a recorded JSON response (bounded depth)."""
    if depth > 4:
        return None
    if isinstance(value, str):
        try:
            return _load_public_key_strict(value)
        except (ValueError, TypeError, binascii.Error, UnsupportedAlgorithm, InvalidKey):
            return None
    if isinstance(value, dict):
        for item in value.values():
            found = _scan_public_key(item, depth + 1)
            if found is not None:
                return found
    elif isinstance(value, list):
        for item in value:
            found = _scan_public_key(item, depth + 1)
            if found is not None:
                return found
    return None


def _resolve_public_key(
    arguments: dict[str, Any],
    context: ToolContext,
    store: TransactionStore | None,
) -> rsa.RSAPublicKey:
    """Public key from an observed same-origin key transaction or operator env only."""
    call_id = arguments.get("key_call_id")
    key_env = arguments.get("public_key_env")
    if (call_id is None) == (key_env is None):
        raise ValueError("exactly one public key source is required")
    if key_env is not None:
        if not _ENV_NAME.fullmatch(key_env):
            raise ValueError("invalid public key environment variable name")
        material = read_e2e_secret(key_env)
        if not material:
            raise ValueError("public key environment variable is unset")
        return _load_public_key_strict(material)
    if call_id not in context.evidence_ids:
        raise ValueError("key transaction was not evidence from this worker")
    if store is None:
        raise ValueError("transaction store unavailable")
    record = store.get(context.run_id, call_id)
    if record is None:
        raise ValueError("key transaction not found")
    request = record.get("request") or {}
    response = record.get("response") or {}
    body = response.get("body") or {}
    key_url = urlsplit(str(request.get("url", "")))
    target = urlsplit(str(arguments.get("url", "")))
    if (
        request.get("method") != "GET"
        or target.scheme not in {"http", "https"}
        or not target.hostname
        or target.fragment
        or key_url.scheme != target.scheme
        or key_url.netloc != target.netloc
        or key_url.query
        or key_url.fragment
        or response.get("status") != 200
        or body.get("state") != "captured"
        or body.get("truncated") is not False
        or not isinstance(body.get("text"), str)
    ):
        raise ValueError("expected a complete same-origin key response")
    document = json.loads(body["text"])
    key = _scan_public_key(document)
    if key is None:
        raise ValueError("no RSA public key in the recorded key response")
    return key


def e2e_encrypt_field_adapter_tool(
    store: TransactionStore | None = None,
    *,
    secret_registrar: Callable[[str], None] | None = None,
) -> ToolSpec:
    """Produce ciphertext by calling the target's encryption spec directly."""

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        scheme = arguments["scheme"]
        if scheme not in _SCHEMES:
            return ToolOutput("Unsupported encryption scheme", is_error=True)
        field_name = arguments.get("field", "")
        if not isinstance(field_name, str) or len(field_name) > 128:
            return ToolOutput("Invalid field name", is_error=True)
        if _is_sensitive_name(field_name) and "value_env" not in arguments:
            return ToolOutput("Sensitive fields require value_env", is_error=True)
        aad = arguments.get("aad", "")
        if not isinstance(aad, str) or len(aad.encode()) > _AAD_MAX:
            return ToolOutput("Invalid AAD", is_error=True)
        try:
            value = _field_value({"selector": field_name or "value", **arguments})
        except E2EPreparationError as exc:
            return ToolOutput(str(exc), is_error=True)
        except (KeyError, TypeError):
            return ToolOutput("field requires value or value_env", is_error=True)
        if value:
            if secret_registrar is not None:
                secret_registrar(value)
            if store is not None and context.run_id:
                store.register_run_secrets(context.run_id, value)
        plain = value.encode()
        try:
            if scheme == "aes-gcm":
                key_name = arguments.get("key_env", "")
                if not _ENV_NAME.fullmatch(key_name):
                    raise ValueError("invalid key environment variable name")
                if arguments.get("value_env") == key_name:
                    raise ValueError("key_env must differ from value_env")
                key_material = read_e2e_secret(key_name)
                if not key_material:
                    raise ValueError("key environment variable is unset")
                if secret_registrar is not None:
                    secret_registrar(key_material)
                if store is not None and context.run_id:
                    store.register_run_secrets(context.run_id, key_material)
                key = _decode_strict_b64(key_material)
                if len(key) not in (16, 24, 32):
                    raise ValueError("invalid AES key length")
                # The nonce is always freshly random: a caller-supplied fixed
                # nonce would let two calls XOR back to a secret plaintext.
                nonce = secrets.token_bytes(_GCM_NONCE_LEN)
                sealed = AESGCM(key).encrypt(nonce, plain, aad.encode() or None)
                envelope = {
                    "scheme": scheme,
                    "nonce": base64.b64encode(nonce).decode(),
                    "ciphertext": base64.b64encode(sealed[:-16]).decode(),
                    "tag": base64.b64encode(sealed[-16:]).decode(),
                }
            else:
                public_key = _resolve_public_key(arguments, context, store)
                if scheme == "rsa-oaep":
                    modulus_bytes = (public_key.key_size + 7) // 8
                    max_plain = modulus_bytes - 2 * 32 - 2
                    if len(plain) > max_plain:
                        raise ValueError("plaintext exceeds RSA-OAEP capacity")
                    ciphertext = public_key.encrypt(
                        plain,
                        padding.OAEP(
                            mgf=padding.MGF1(algorithm=hashes.SHA256()),
                            algorithm=hashes.SHA256(),
                            label=aad.encode() or None,
                        ),
                    )
                    envelope = {
                        "scheme": scheme,
                        "ciphertext": base64.b64encode(ciphertext).decode(),
                    }
                else:  # rsa-oaep-aes-gcm-envelope
                    if len(plain) > 65536:
                        raise ValueError("plaintext too large")
                    key = secrets.token_bytes(32)
                    nonce = secrets.token_bytes(_GCM_NONCE_LEN)
                    sealed = AESGCM(key).encrypt(nonce, plain, aad.encode() or None)
                    wrapped = public_key.encrypt(
                        key,
                        padding.OAEP(
                            mgf=padding.MGF1(algorithm=hashes.SHA256()),
                            algorithm=hashes.SHA256(),
                            label=None,
                        ),
                    )
                    envelope = {
                        "scheme": scheme,
                        "encryptedKey": base64.b64encode(wrapped).decode(),
                        "nonce": base64.b64encode(nonce).decode(),
                        "ciphertext": base64.b64encode(sealed[:-16]).decode(),
                        "tag": base64.b64encode(sealed[-16:]).decode(),
                    }
        except (
            ValueError, TypeError, KeyError, binascii.Error, OverflowError,
            UnsupportedAlgorithm, InvalidKey,
        ):
            return ToolOutput("Encryption spec rejected the input", is_error=True)
        return ToolOutput(json.dumps(envelope, ensure_ascii=False))

    return ToolSpec(
        name="e2e_encrypt_field_adapter",
        description=(
            "Create ciphertext by calling the target's encryption spec directly, with no "
            "browser: schemes are rsa-oaep (the AAD string becomes the OAEP label), "
            "aes-gcm (the base64 key is read from the HARNESS_E2E_* variable named by "
            "key_env, which must differ from value_env), and rsa-oaep-aes-gcm-envelope "
            "(a random AES key wrapped with the RSA public key). Nonces are always "
            "generated randomly; a caller-supplied nonce is not accepted. The RSA public "
            "key is never a free argument: supply either key_call_id (a recorded, "
            "complete, same-origin GET key response from this worker, with a `url` "
            "argument for the target request) or public_key_env (an operator-set "
            "HARNESS_E2E_* variable holding an SPKI PEM/base64 key), so a substituted "
            "attacker key cannot be used. Keys must be standard canonical base64 or "
            "SPKI PEM; RSA must be at least 2048 bits. Use it when the page's front-end "
            "filtering blocks the value but its encryption spec is known from observed "
            "JavaScript or a captured key response; pair the result with an approved "
            "send that places the envelope in the request. Secrets and sensitive-named "
            "fields must come from a HARNESS_E2E_* variable named by value_env; literal "
            "values are only for nonsecret test inputs. The output is the encoded "
            "envelope only; the plaintext is never returned. This produces a "
            "spec-conformant ciphertext, not proof that the target accepts it: verify "
            "with an observed round trip."
        ),
        parameters={
            "type": "object",
            "properties": {
                "scheme": {"enum": list(_SCHEMES)},
                "field": {"type": "string", "maxLength": 128},
                "value_env": {"type": "string", "pattern": _ENV_NAME.pattern},
                "value": {"type": "string"},
                "url": {"type": "string"},
                "key_call_id": {"type": "string", "maxLength": 128},
                "public_key_env": {"type": "string", "pattern": _ENV_NAME.pattern},
                "key_env": {"type": "string", "pattern": _ENV_NAME.pattern},
                "aad": {"type": "string", "maxLength": _AAD_MAX},
            },
            "required": ["scheme"],
            "oneOf": [{"required": ["value"]}, {"required": ["value_env"]}],
            "additionalProperties": False,
        },
        handler=handler,
        url_params=("url",),
        timeout_s=30,
    )
