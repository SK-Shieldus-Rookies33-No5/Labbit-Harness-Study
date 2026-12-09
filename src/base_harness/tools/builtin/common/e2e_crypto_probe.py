"""Two complementary bypasses for front-end input filtering on encrypted fields.

`e2e_crypto_field_probe` drives a normal browser but neutralizes the DOM constraint
validation (maxlength/pattern/required, `checkValidity`) and the page's own input
gates before injecting the value, and it passively observes the app's encryption
calls (algorithm, input length, SHA-256 of the encrypted plaintext) to attest that
the injected value reached the crypto boundary. The target POST is still aborted
before transmission, exactly like `prepare_e2e_body`.

`e2e_encrypt_field_adapter` needs no browser: it calls the target's encryption
spec (public key, AAD, nonce) directly and produces the ciphertext envelope, so a
planner can compose a spec-conformant body without the page's JavaScript ever
seeing the value.

Both tools take plaintext exclusively from a `HARNESS_E2E_*` environment variable;
the value is registered as a run secret and is never returned or logged.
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

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from base_harness.config import PolicyConfig, read_e2e_secret
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from .browser_permissions import grant_scoped_loopback_access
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
_MAX_ENCRYPT_LOG = 64
_SCHEMES = ("rsa-oaep", "aes-gcm", "rsa-oaep-aes-gcm-envelope")
_AAD_MAX = 4096

# Runs before the page's own scripts: neutralizes constraint validation, exposes a
# passive observation log for the app's encryption calls, and never alters outputs.
_HOOK_SCRIPT = """(() => {
  if (window !== window.top) return;
  const state = { stripped: 0, constraints: [], encryptCalls: [] };
  window.__harnessCryptoProbe = state;
  const CONSTRAINTS = ['maxlength', 'minlength', 'pattern', 'required', 'max', 'min', 'step'];
  const strip = (el) => {
    let removed = false;
    for (const name of CONSTRAINTS) {
      if (el.hasAttribute && el.hasAttribute(name)) {
        el.removeAttribute(name);
        removed = true;
      }
    }
    if (removed) {
      state.stripped += 1;
      if (state.constraints.length < 50) {
        state.constraints.push((el.id || el.name || el.type || el.tagName).toString().slice(0, 80));
      }
    }
    try { el.checkValidity = () => true; } catch (_) {}
    try { el.setCustomValidity = () => {}; } catch (_) {}
  };
  const sweep = () => {
    try {
      document.querySelectorAll('input,textarea,select').forEach(strip);
      document.querySelectorAll('form').forEach((form) => {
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
  if (subtle) {
    const wrap = (name) => {
      const original = subtle[name];
      if (typeof original !== 'function') return;
      subtle[name] = async function (algorithm, ...rest) {
        let length = -1;
        let digest = '';
        try {
          const data = rest[rest.length - 1];
          if (data) {
            const bytes = data instanceof ArrayBuffer ? new Uint8Array(data)
              : (ArrayBuffer.isView(data)
                  ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength) : null);
            if (bytes) {
              length = bytes.byteLength;
              const hash = await subtle.digest('SHA-256', bytes);
              digest = Array.from(new Uint8Array(hash))
                .map((b) => b.toString(16).padStart(2, '0')).join('');
            }
          }
        } catch (_) {}
        state.encryptCalls.push({
          op: name,
          algorithm: String((algorithm && algorithm.name) || ''),
          length,
          digest,
        });
        if (state.encryptCalls.length > 64) state.encryptCalls.shift();
        return original.apply(subtle, [algorithm, ...rest]);
      };
    };
    ['encrypt', 'sign', 'digest'].forEach(wrap);
  }
  const hookPrototype = (object, method, op) => {
    if (!object || typeof object[method] !== 'function') return;
    const original = object[method];
    object[method] = function (...args) {
      try {
        state.encryptCalls.push({
          op,
          algorithm: '',
          length: typeof args[0] === 'string' ? args[0].length : -1,
          digest: '',
        });
        if (state.encryptCalls.length > 64) state.encryptCalls.shift();
      } catch (_) {}
      return original.apply(this, args);
    };
  };
  try {
    if (window.JSEncrypt && window.JSEncrypt.prototype) {
      hookPrototype(window.JSEncrypt.prototype, 'encrypt', 'jsencrypt');
    }
  } catch (_) {}
})();"""

# Bypasses the native typing gates: sets the value through the property setter that
# ignores maxlength, then emits input/change so page scripts observe the new value.
_INJECT_SCRIPT = """([selector, value]) => {
  const el = document.querySelector(selector);
  if (!el) return { ok: false, reason: 'missing' };
  if (el.disabled || el.readOnly) return { ok: false, reason: 'locked' };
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
  const proto = el.tagName === 'TEXTAREA' ? window.HTMLTextAreaElement.prototype
    : (el.tagName === 'SELECT' ? window.HTMLSelectElement.prototype
      : window.HTMLInputElement.prototype);
  const setter = Object.getOwnPropertyDescriptor(proto, 'value').set;
  setter.call(el, value);
  el.dispatchEvent(new Event('input', { bubbles: true }));
  el.dispatchEvent(new Event('change', { bubbles: true }));
  return { ok: true, stripped };
}"""

_READ_PROBE_SCRIPT = """() => {
  const state = window.__harnessCryptoProbe;
  if (!state) return null;
  return {
    stripped: state.stripped,
    constraints: state.constraints,
    encryptCalls: state.encryptCalls,
  };
}"""


def _read_probe_state(page: Any) -> dict[str, Any]:
    """Bounded read of the page-side observation log; never carries plaintext."""
    try:
        state = page.evaluate(_READ_PROBE_SCRIPT)
    except Exception:
        return {}
    if not isinstance(state, dict):
        return {}
    calls = []
    for item in state.get("encryptCalls") or []:
        if not isinstance(item, dict):
            continue
        calls.append({
            "op": str(item.get("op", ""))[:16],
            "algorithm": str(item.get("algorithm", ""))[:32],
            "length": item.get("length") if isinstance(item.get("length"), int) else -1,
            "digest": str(item.get("digest", ""))[:64],
        })
    constraints = [
        str(item)[:80] for item in (state.get("constraints") or [])[:50] if item
    ]
    stripped = state.get("stripped")
    return {
        "stripped": stripped if isinstance(stripped, int) else 0,
        "constraints": constraints,
        "encrypt_calls": calls[-_MAX_ENCRYPT_LOG:],
    }


def _expected_digests(value: str) -> set[str]:
    """SHA-256 forms the page could encrypt: the raw value and its JSON encoding."""
    forms = {value, json.dumps(value, ensure_ascii=False)}
    return {hashlib.sha256(form.encode()).hexdigest() for form in forms}


def _observe_crypto_probe(
    args: dict[str, Any],
    policy: PolicyConfig,
    timeout_s: float,
    *,
    transaction_store: TransactionStore | None = None,
    run_id: str = "",
    secret_registrar: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise E2EPreparationError("dependency", "Playwright is not installed") from exc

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
            page.add_init_script(script=_HOOK_SCRIPT)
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

            field_inputs: list[FieldInput] = []
            ignored_values = collect_page_ignored_values(page)
            injected: dict[str, dict[str, Any]] = {}
            state["inputs_started"] = True
            for field in args["fields"]:
                value = _field_value(field, secret_registrar=secret_registrar)
                is_sensitive = bool(
                    field.get("sensitive", False)
                    or "value_env" in field
                    or re.search(r"password|passwd|secret|token|pin", field["selector"],
                                re.IGNORECASE)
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
                    result = page.evaluate(_INJECT_SCRIPT, [field["selector"], value])
                except Exception as exc:
                    raise E2EPreparationError("field_input", type(exc).__name__) from exc
                injected[field["selector"]] = (
                    result if isinstance(result, dict) else {"ok": False, "reason": "unknown"}
                )
                if not injected[field["selector"]].get("ok"):
                    raise E2EPreparationError(
                        "field_input",
                        f"value injection into {field['selector']!r} was blocked by the page",
                    )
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
                    "request_capture",
                    "expected exactly one target POST and no other writes",
                )
            captured = state["captured"][0]
            body_bytes = captured["body_bytes"]
            decode_ok = captured["decode_ok"]
            if body_bytes is not None and len(body_bytes) > 65536:
                raise E2EPreparationError(
                    "request_capture", "request body is empty or too large"
                )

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

            probe_state = _read_probe_state(page)
            digests = {
                digest
                for field in field_inputs
                for digest in _expected_digests(field.value)
            }
            matched = [
                call for call in probe_state.get("encrypt_calls", [])
                if call["digest"] and call["digest"] in digests
            ]
            encryption_observed = bool(probe_state.get("encrypt_calls"))
            output_payload: dict[str, Any] = {
                "method": captured["method"],
                "url": verdict.url or sanitize_observation_url(captured["url"]),
                "content_type": captured["content_type"],
                "post_sent": False,
                "field_verdicts": [fv.to_dict() for fv in verdict.fields],
                "validation_bypass": {
                    "constraints_stripped": probe_state.get("stripped", 0),
                    "stripped_controls": probe_state.get("constraints", []),
                    "injected": {
                        selector: {"ok": True, "stripped": item.get("stripped", 0)}
                        for selector, item in injected.items()
                    },
                },
                "encryption_boundary": {
                    "calls_observed": encryption_observed,
                    "value_encrypted": bool(matched),
                    "calls": probe_state.get("encrypt_calls", []),
                },
                "body_withheld": verdict.body_withheld or any(
                    field.sensitive and result.verdict == "not_sent"
                    for field, result in zip(field_inputs, verdict.fields, strict=True)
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
            "gates, injects each value through the native property setter with input/change "
            "events, and passively observes the app's crypto calls (SubtleCrypto and common "
            "libraries) to report whether the injected value reached the encryption boundary. "
            "The target POST is aborted before transmission; all other writes and "
            "out-of-scope requests are blocked. Use it after prepare_e2e_body inspect has "
            "observed the form, with exact observed selectors and the observed POST URL. "
            "Supply secrets through a HARNESS_E2E_* environment variable named by value_env, "
            "not in the objective or tool arguments. The result reports per-field transport "
            "verdicts, the stripped constraints, and an encryption_boundary summary "
            "(calls_observed / value_encrypted); value_encrypted=true attests the injected "
            "value reached an encryption call, not that the encryption is sound. If the page "
            "blocks injection (disabled/readonly control), the tool fails closed."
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


def _load_public_key(value: Any) -> rsa.RSAPublicKey:
    """Accept a base64 SPKI DER or PEM public key; require RSA >= 2048 bits."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("invalid public key")
    text = value.strip()
    if text.startswith("-----BEGIN"):
        key = serialization.load_pem_public_key(text.encode())
    else:
        encoded = text.replace("-", "+").replace("_", "/")
        encoded += "=" * (-len(encoded) % 4)
        key = serialization.load_der_public_key(base64.b64decode(encoded, validate=True))
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise ValueError("unsupported public key")
    return key


def _decode_key_material(value: Any) -> bytes:
    """Base64 (standard or URL-safe) key bytes for AES-GCM."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("invalid key material")
    text = value.strip().replace("-", "+").replace("_", "/")
    text += "=" * (-len(text) % 4)
    return base64.b64decode(text, validate=True)


def _decode_optional(value: Any) -> bytes | None:
    if value is None:
        return None
    return _decode_key_material(value)


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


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
        aad = arguments.get("aad", "")
        if not isinstance(aad, str) or len(aad.encode()) > _AAD_MAX:
            return ToolOutput("Invalid AAD", is_error=True)
        try:
            value = _field_value({"selector": field_name or "value", **arguments})
        except E2EPreparationError as exc:
            return ToolOutput(str(exc), is_error=True)
        for secret in (value,):
            if secret_registrar is not None:
                secret_registrar(secret)
            if store is not None and context.run_id and secret:
                store.register_run_secrets(context.run_id, secret)
        plain = value.encode()
        try:
            if scheme == "aes-gcm":
                key_name = arguments.get("key_env", "")
                if not _ENV_NAME.fullmatch(key_name):
                    raise ValueError("invalid key environment variable name")
                key_material = read_e2e_secret(key_name)
                if not key_material:
                    raise ValueError("key environment variable is unset")
                if secret_registrar is not None:
                    secret_registrar(key_material)
                if store is not None and context.run_id:
                    store.register_run_secrets(context.run_id, key_material)
                key = _decode_key_material(key_material)
                if len(key) not in (16, 24, 32):
                    raise ValueError("invalid AES key length")
                nonce = _decode_optional(arguments.get("nonce"))
                if nonce is None:
                    nonce = secrets.token_bytes(12)
                if not 7 <= len(nonce) <= 64:
                    raise ValueError("invalid nonce length")
                sealed = AESGCM(key).encrypt(nonce, plain, aad.encode() or None)
                envelope = {
                    "scheme": scheme,
                    "nonce": _b64(nonce),
                    "ciphertext": _b64(sealed[:-16]),
                    "tag": _b64(sealed[-16:]),
                }
            else:
                public_key = _load_public_key(arguments.get("public_key"))
                if scheme == "rsa-oaep":
                    max_plain = public_key.key_size // 8 - 2 * 32 - 2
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
                    envelope = {"scheme": scheme, "ciphertext": _b64(ciphertext)}
                else:  # rsa-oaep-aes-gcm-envelope
                    if len(plain) > 65536:
                        raise ValueError("plaintext too large")
                    key = secrets.token_bytes(32)
                    nonce = _decode_optional(arguments.get("nonce"))
                    if nonce is None:
                        nonce = secrets.token_bytes(12)
                    if not 7 <= len(nonce) <= 64:
                        raise ValueError("invalid nonce length")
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
                        "encryptedKey": _b64(wrapped),
                        "nonce": _b64(nonce),
                        "ciphertext": _b64(sealed[:-16]),
                        "tag": _b64(sealed[-16:]),
                    }
        except (ValueError, TypeError, binascii.Error, OverflowError):
            return ToolOutput("Encryption spec rejected the input", is_error=True)
        return ToolOutput(json.dumps(envelope, ensure_ascii=False))

    return ToolSpec(
        name="e2e_encrypt_field_adapter",
        description=(
            "Create ciphertext by calling the target's encryption spec directly, with no "
            "browser: schemes are rsa-oaep (the AAD string becomes the OAEP label), aes-gcm "
            "(the base64 key is read from the HARNESS_E2E_* variable named by key_env; a "
            "fixed base64 nonce may be supplied), and rsa-oaep-aes-gcm-envelope (a random "
            "AES key wrapped with the RSA public key). Use it when the page's front-end "
            "filtering blocks the value but its encryption spec (public key, AAD, nonce "
            "policy) is known from observed JavaScript or a captured key response; pair the "
            "result with an approved send that places the envelope in the request. Supply "
            "the plaintext through a HARNESS_E2E_* environment variable named by value_env "
            "for secrets; a nonsecret test value may be a literal. The output is the "
            "encoded envelope only; the plaintext is never returned. This produces a "
            "spec-conformant ciphertext, not proof that the target accepts it: verify with "
            "an observed round trip."
        ),
        parameters={
            "type": "object",
            "properties": {
                "scheme": {"enum": list(_SCHEMES)},
                "field": {"type": "string", "maxLength": 128},
                "value_env": {"type": "string", "pattern": _ENV_NAME.pattern},
                "value": {"type": "string"},
                "public_key": {"type": "string", "maxLength": 4096},
                "key_env": {"type": "string", "pattern": _ENV_NAME.pattern},
                "nonce": {"type": "string", "maxLength": 256},
                "aad": {"type": "string", "maxLength": _AAD_MAX},
            },
            "required": ["scheme"],
            "oneOf": [{"required": ["value"]}, {"required": ["value_env"]}],
            "additionalProperties": False,
        },
        handler=handler,
        timeout_s=30,
    )