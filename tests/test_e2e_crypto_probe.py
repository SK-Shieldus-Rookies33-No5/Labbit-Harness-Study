"""The crypto-field probe bypasses DOM filtering; the adapter calls the spec directly."""

from __future__ import annotations

import base64
import hashlib
import json
import sys
import types

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from base_harness.config import PolicyConfig
from base_harness.tools.builtin.common.e2e_crypto_probe import (
    e2e_crypto_field_probe_tool,
    e2e_encrypt_field_adapter_tool,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext

ORIGIN = "https://bank.test"
POST = ORIGIN + "/api/login"
POLICY = PolicyConfig(allowed_hosts=("bank.test",))
CONTEXT = ToolContext("run", "call", timeout_s=20)


# --- adapter: spec-direct ciphertext ------------------------------------------------


@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _spki_b64(key) -> str:
    der = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(der).decode()


def test_adapter_rsa_oaep_round_trip_with_aad_label(rsa_key, monkeypatch):
    monkeypatch.setenv("HARNESS_E2E_ADAPTER_VALUE", "p@ss-w0rd!한글")
    tool = e2e_encrypt_field_adapter_tool(TransactionStore())
    output = tool.handler(
        {
            "scheme": "rsa-oaep",
            "value_env": "HARNESS_E2E_ADAPTER_VALUE",
            "public_key": _spki_b64(rsa_key),
            "aad": "POST /api/login|password",
        },
        CONTEXT,
    )
    assert not output.is_error
    envelope = json.loads(output.content)
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives import hashes

    plain = rsa_key.decrypt(
        base64.b64decode(envelope["ciphertext"]),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=b"POST /api/login|password",
        ),
    )
    assert plain.decode() == "p@ss-w0rd!한글"
    assert "p@ss-w0rd!한글" not in output.content


def test_adapter_aes_gcm_key_comes_from_env_only(rsa_key, monkeypatch):
    monkeypatch.setenv("HARNESS_E2E_ADAPTER_VALUE", "12345")
    key = base64.b64encode(b"k" * 32).decode()
    monkeypatch.setenv("HARNESS_E2E_ADAPTER_KEY", key)
    tool = e2e_encrypt_field_adapter_tool(TransactionStore())
    output = tool.handler(
        {
            "scheme": "aes-gcm",
            "value_env": "HARNESS_E2E_ADAPTER_VALUE",
            "key_env": "HARNESS_E2E_ADAPTER_KEY",
            "nonce": base64.b64encode(b"n" * 12).decode(),
            "aad": "ctx",
        },
        CONTEXT,
    )
    assert not output.is_error
    envelope = json.loads(output.content)
    sealed = (
        base64.b64decode(envelope["ciphertext"]) + base64.b64decode(envelope["tag"])
    )
    plain = AESGCM(b"k" * 32).decrypt(
        base64.b64decode(envelope["nonce"]), sealed, b"ctx"
    )
    assert plain.decode() == "12345"

    # A literal key argument is not accepted; only a HARNESS_E2E_* env name is.
    denied = tool.handler(
        {
            "scheme": "aes-gcm",
            "value_env": "HARNESS_E2E_ADAPTER_VALUE",
            "key_env": "OPENAI_API_KEY",
        },
        CONTEXT,
    )
    assert denied.is_error
    unset = tool.handler(
        {
            "scheme": "aes-gcm",
            "value_env": "HARNESS_E2E_ADAPTER_VALUE",
            "key_env": "HARNESS_E2E_ADAPTER_MISSING",
        },
        CONTEXT,
    )
    assert unset.is_error


def test_adapter_envelope_wraps_random_key(rsa_key, monkeypatch):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    monkeypatch.setenv("HARNESS_E2E_ADAPTER_VALUE", "x" * 5000)
    tool = e2e_encrypt_field_adapter_tool()
    output = tool.handler(
        {
            "scheme": "rsa-oaep-aes-gcm-envelope",
            "value_env": "HARNESS_E2E_ADAPTER_VALUE",
            "public_key": _spki_b64(rsa_key),
        },
        CONTEXT,
    )
    assert not output.is_error
    envelope = json.loads(output.content)
    cek = rsa_key.decrypt(
        base64.b64decode(envelope["encryptedKey"]),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    sealed = (
        base64.b64decode(envelope["ciphertext"]) + base64.b64decode(envelope["tag"])
    )
    plain = AESGCM(cek).decrypt(base64.b64decode(envelope["nonce"]), sealed, None)
    assert plain.decode() == "x" * 5000


def test_adapter_rejects_oversize_and_sensitive_without_env(rsa_key, monkeypatch):
    tool = e2e_encrypt_field_adapter_tool(TransactionStore())
    # RSA-OAEP cannot carry a value larger than the key.
    monkeypatch.setenv("HARNESS_E2E_ADAPTER_LONG", "y" * 5000)
    output = tool.handler(
        {
            "scheme": "rsa-oaep",
            "value_env": "HARNESS_E2E_ADAPTER_LONG",
            "public_key": _spki_b64(rsa_key),
        },
        CONTEXT,
    )
    assert output.is_error
    # A password-named field without value_env is refused by the shared policy.
    denied = tool.handler(
        {"scheme": "rsa-oaep", "field": "password", "value": "literal"}, CONTEXT
    )
    assert denied.is_error
    # Unknown env name shape is refused.
    bad_env = tool.handler(
        {"scheme": "rsa-oaep", "value_env": "OPENAI_API_KEY",
         "public_key": _spki_b64(rsa_key)},
        CONTEXT,
    )
    assert bad_env.is_error


def test_adapter_registers_plaintext_as_run_secret(rsa_key, monkeypatch):
    registered: list[str] = []
    store = TransactionStore()
    monkeypatch.setenv("HARNESS_E2E_ADAPTER_VALUE", "s3cret-value")
    tool = e2e_encrypt_field_adapter_tool(store, secret_registrar=registered.append)
    output = tool.handler(
        {
            "scheme": "rsa-oaep",
            "value_env": "HARNESS_E2E_ADAPTER_VALUE",
            "public_key": _spki_b64(rsa_key),
        },
        CONTEXT,
    )
    assert not output.is_error
    assert registered == ["s3cret-value"]
    assert "s3cret-value" not in output.content


# --- probe: DOM/validation-bypassing browser injection ------------------------------


def _fake_playwright(monkeypatch, *, encrypted_values: tuple[str, ...] = ()):
    """A fake page whose input handler truncates like maxlength and encrypts what it sees."""
    state: dict = {"routes": [], "fields": {}, "clicks": [], "init_scripts": [],
                   "evaluations": [], "grants": []}
    digests = [
        hashlib.sha256(value.encode()).hexdigest() for value in encrypted_values
    ]

    class Request:
        def __init__(self, method: str, url: str, body: bytes | str | None = None):
            self.method, self.url = method, url
            if isinstance(body, bytes):
                self.post_data_buffer = body
                self.post_data = None
            else:
                self.post_data = body
            self.headers = {"content-type": "application/json"}

    class Route:
        def __init__(self, request: Request):
            self.request = request
            self.action = ""
            state["routes"].append(self)

        def abort(self):
            self.action = "aborted"

        def continue_(self):
            self.action = "continued"

    class Locator:
        def __init__(self, selector: str):
            self.selector = selector

        def count(self):
            return 1

        @property
        def first(self):
            return self

        def is_visible(self):
            return True

        def is_enabled(self):
            return True

        def evaluate_all(self, script: str):
            if self.selector == "input[type=hidden],meta[content]":
                return []
            return [("password", "pw")]

        def click(self, *, timeout: int):
            state["clicks"].append(self.selector)
            if self.selector == "#submit":
                password = state["fields"].get("#password", "")
                # The page's own handler would truncate at 8 chars; the probe bypass
                # already stripped maxlength, so the full value is what gets encrypted.
                encrypted = hashlib.sha256(password[:8].encode()).hexdigest()
                body = json.dumps({
                    "username": state["fields"].get("#user", ""),
                    "password": base64.b64encode(encrypted.encode()).decode(),
                })
                state["handler"](Route(Request("POST", POST, body)))

    class Page:
        url = ORIGIN + "/login"

        def add_init_script(self, *, script: str):
            state["init_scripts"].append(script)

        def evaluate(self, script, arg=None):
            state["evaluations"].append((script, arg))
            if script.startswith("([selector, value])"):
                selector, value = arg
                # Simulate the DOM constraint sweep: maxlength is gone before injection.
                state["fields"][selector] = value
                return {"ok": True, "stripped": 1}
            if script.startswith("() =>"):
                return {
                    "stripped": 2,
                    "constraints": ["password", "user"],
                    "encryptCalls": [
                        {"op": "encrypt", "algorithm": "AES-GCM", "length": 8,
                         "digest": digest}
                        for digest in digests
                    ],
                }
            return None

        def goto(self, url: str, *, wait_until: str, timeout: int):
            state["handler"](Route(Request("GET", url)))

        def locator(self, selector: str):
            return Locator(selector)

        def wait_for_timeout(self, milliseconds: int):
            pass

    page = Page()
    state["page"] = page

    class BrowserContext:
        def grant_permissions(self, permissions, *, origin):
            state["grants"].append((permissions, origin))

        def route(self, pattern: str, handler):
            state["handler"] = handler

        def route_web_socket(self, pattern: str, handler):
            pass

        def new_page(self):
            return page

    class Browser:
        def new_context(self, **kwargs):
            assert kwargs == {"service_workers": "block"}
            return BrowserContext()

        def close(self):
            pass

    class Chromium:
        def launch(self, **kwargs):
            return Browser()

    class Playwright:
        chromium = Chromium()

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

    fake_api = types.ModuleType("playwright.sync_api")
    fake_api.sync_playwright = lambda: Playwright()
    fake_pkg = types.ModuleType("playwright")
    fake_pkg.sync_api = fake_api
    monkeypatch.setitem(sys.modules, "playwright", fake_pkg)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_api)

    def dispatch(method: str, url: str) -> str:
        route = Route(Request(method, url))
        state["handler"](route)
        return route.action

    state["dispatch"] = dispatch
    return state


def _probe_args(**overrides):
    args = {
        "page_url": ORIGIN + "/login",
        "request_url": POST,
        "fields": [
            {"selector": "#user", "value": "test1"},
            {"selector": "#password", "value_env": "HARNESS_E2E_PROBE_PASSWORD"},
        ],
        "submit_selector": "#submit",
    }
    args.update(overrides)
    return args


def test_probe_injects_beyond_dom_limits_and_reports_encryption_boundary(monkeypatch):
    long_value = "p@ss" + "!" * 40
    state = _fake_playwright(monkeypatch, encrypted_values=(long_value,))
    monkeypatch.setenv("HARNESS_E2E_PROBE_PASSWORD", long_value)
    tool = e2e_crypto_field_probe_tool(POLICY, TransactionStore())
    output = tool.handler(_probe_args(), CONTEXT)
    assert not output.is_error
    result = json.loads(output.content)
    # The hook script neutralizes constraint validation before the page's scripts run.
    assert len(state["init_scripts"]) == 1
    assert "maxlength" in state["init_scripts"][0]
    # Injection went through the native-setter evaluate, not locator.fill().
    assert any(
        script.startswith("([selector, value])") and arg[1] == long_value
        for script, arg in state["evaluations"]
    )
    assert state["fields"]["#password"] == long_value
    assert result["post_sent"] is False
    assert result["validation_bypass"]["constraints_stripped"] == 2
    assert result["encryption_boundary"]["calls_observed"] is True
    assert result["encryption_boundary"]["value_encrypted"] is True
    verdicts = {item["selector"]: item["verdict"] for item in result["field_verdicts"]}
    # The page encrypted only the first 8 characters: not sent as typed.
    assert verdicts["#password"] == "transformed"
    assert state["dispatch"]("POST", ORIGIN + "/other") == "aborted"


def test_probe_flags_value_that_never_reached_encryption(monkeypatch):
    value = "filtered-out!"
    # The page encrypted some other value, but never this injected one.
    state = _fake_playwright(monkeypatch, encrypted_values=("some-other-value",))
    monkeypatch.setenv("HARNESS_E2E_PROBE_PASSWORD", value)
    tool = e2e_crypto_field_probe_tool(POLICY, TransactionStore())
    output = tool.handler(_probe_args(), CONTEXT)
    assert not output.is_error
    result = json.loads(output.content)
    assert result["encryption_boundary"]["calls_observed"] is True
    assert result["encryption_boundary"]["value_encrypted"] is False


def test_probe_blocks_out_of_scope_request_url(monkeypatch):
    state = _fake_playwright(monkeypatch)
    tool = e2e_crypto_field_probe_tool(POLICY, TransactionStore())
    output = tool.handler(
        _probe_args(request_url="https://evil.test/steal"), CONTEXT
    )
    assert output.is_error
    assert "outside approved scope" in output.content


def test_probe_sensitive_field_requires_dedicated_env(monkeypatch):
    state = _fake_playwright(monkeypatch)
    tool = e2e_crypto_field_probe_tool(POLICY, TransactionStore())
    output = tool.handler(
        _probe_args(fields=[{"selector": "#password", "value": "literal-secret"}]),
        CONTEXT,
    )
    assert output.is_error
    assert "value_env" in output.content