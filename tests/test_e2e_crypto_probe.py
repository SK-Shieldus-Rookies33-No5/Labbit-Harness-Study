"""Adversarial tests for the E2E crypto probe and the spec-direct encrypt adapter.

The browser tests run real Chromium against a loopback HTTP server: the expected
values are the server's request log and the tool's output bytes, not harness
counters. A hashing-only page must not claim encryption, locked controls must be
refused while an enabled control is accepted, the target POST must never reach
the server, a secret in a query-string GET must never reach the server, and a
page forging the report channel must not be able to smuggle secret-derived text
into the output.
"""

from __future__ import annotations

import base64
import hashlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from base_harness.config import PolicyConfig
from base_harness.tools.builtin.common.e2e_crypto_probe import (
    _boundary_from_reports,
    _decode_strict_b64,
    _is_sensitive_name,
    _load_public_key_strict,
    e2e_crypto_field_probe_tool,
    e2e_encrypt_field_adapter_tool,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext

pytest.importorskip("playwright.sync_api")

ORIGIN_PATH = "https://bank.test"
POST_PATH = ORIGIN_PATH + "/api/login"
POLICY = PolicyConfig(allowed_hosts=("bank.test",))
CONTEXT = ToolContext("run", "call", timeout_s=60)

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


# --- pure unit tests ----------------------------------------------------------------


@pytest.mark.parametrize(
    "name,expected",
    [
        ("#password", True), ("input[name=pw]", True), ("#otp", True),
        ("#cvv", True), ("#credential", True), ("#passphrase", True),
        ("#api_key", True), ("#user", False), ("#amount", False), ("#coupon", False),
    ],
)
def test_sensitive_name_detection(name: str, expected: bool):
    assert _is_sensitive_name(name) is expected


def test_boundary_report_validation_drops_forged_free_text():
    forged = {
        "stripped": 50000, "encrypts": 5, "matched": 5,
        "algorithms": [base64.b64encode(b"s3cret").decode(), "AES-GCM",
                       "A" * 200, 12345, None],
    }
    boundary = _boundary_from_reports([forged])
    assert boundary["algorithms"] == ["AES-GCM"]
    assert boundary["calls_observed"] is True
    assert boundary["value_encrypted"] is True
    assert boundary["constraints_stripped"] == 50000
    # Malformed shapes fail closed to zeroed observations.
    assert _boundary_from_reports([{"stripped": "x", "encrypts": 1, "matched": 1}]) == {
        "constraints_stripped": 0, "calls_observed": False,
        "value_encrypted": False, "algorithms": [],
    }
    assert _boundary_from_reports([])["calls_observed"] is False


def test_strict_base64_rejects_urlsafe_padding_and_noncanonical_bits():
    raw = bytes(range(32))
    valid = base64.b64encode(raw).decode()
    assert _decode_strict_b64(valid) == raw
    # URL-safe alphabet is not standard base64.
    with pytest.raises(ValueError):
        _decode_strict_b64("AA-_")
    # Unpadded input is rejected.
    with pytest.raises(ValueError):
        _decode_strict_b64(valid.rstrip("="))
    # Non-canonical trailing bits: the last data character carries unused bits;
    # flipping them decodes to the same bytes but re-encoding differs.
    last_index = ALPHABET.index(valid[-2])
    tampered = valid[:-2] + ALPHABET[last_index ^ 0b11] + valid[-1:]
    assert base64.b64decode(tampered, validate=True) == raw  # library accepts it
    with pytest.raises(ValueError):
        _decode_strict_b64(tampered)


@pytest.fixture(scope="module")
def rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _spki_b64(key: rsa.RSAPublicKey) -> str:
    der = key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(der).decode()


def test_public_key_loader_rejects_pkcs1_pem_small_keys_and_ec(rsa_key):
    public = rsa_key.public_key()
    pkcs1_pem = public.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.PKCS1
    ).decode()
    assert pkcs1_pem.startswith("-----BEGIN RSA PUBLIC KEY-----")
    with pytest.raises(ValueError):
        _load_public_key_strict(pkcs1_pem)
    assert _load_public_key_strict(_spki_b64(public)) is not None
    small = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    with pytest.raises(ValueError):
        _load_public_key_strict(_spki_b64(small.public_key()))
    from cryptography.hazmat.primitives.asymmetric import ec

    ec_key = ec.generate_private_key(ec.SECP256R1())
    ec_der = ec_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    # EC parses but fails the RSA-only check as a uniform ValueError.
    with pytest.raises(ValueError):
        _load_public_key_strict(base64.b64encode(ec_der).decode())


# --- adapter -----------------------------------------------------------------------


def test_adapter_rsa_oaep_round_trip_with_env_key(rsa_key, monkeypatch):
    monkeypatch.setenv("HARNESS_E2E_ADAPTER_VALUE", "p@ss-w0rd!한글")
    monkeypatch.setenv("HARNESS_E2E_ADAPTER_PUBKEY", _spki_b64(rsa_key.public_key()))
    tool = e2e_encrypt_field_adapter_tool(TransactionStore())
    output = tool.handler(
        {
            "scheme": "rsa-oaep",
            "value_env": "HARNESS_E2E_ADAPTER_VALUE",
            "public_key_env": "HARNESS_E2E_ADAPTER_PUBKEY",
            "aad": "POST /api/login|password",
        },
        CONTEXT,
    )
    assert not output.is_error
    envelope = json.loads(output.content)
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


def test_adapter_capacity_boundary_2048(rsa_key, monkeypatch):
    monkeypatch.setenv("HARNESS_E2E_ADAPTER_PUBKEY", _spki_b64(rsa_key.public_key()))
    tool = e2e_encrypt_field_adapter_tool()
    monkeypatch.setenv("HARNESS_E2E_ADAPTER_190", "z" * 190)
    ok = tool.handler(
        {"scheme": "rsa-oaep", "value_env": "HARNESS_E2E_ADAPTER_190",
         "public_key_env": "HARNESS_E2E_ADAPTER_PUBKEY"},
        CONTEXT,
    )
    assert not ok.is_error
    monkeypatch.setenv("HARNESS_E2E_ADAPTER_191", "z" * 191)
    too_long = tool.handler(
        {"scheme": "rsa-oaep", "value_env": "HARNESS_E2E_ADAPTER_191",
         "public_key_env": "HARNESS_E2E_ADAPTER_PUBKEY"},
        CONTEXT,
    )
    assert too_long.is_error


def test_adapter_aes_gcm_random_nonce_and_env_key(rsa_key, monkeypatch):
    monkeypatch.setenv("HARNESS_E2E_ADAPTER_VALUE", "12345")
    monkeypatch.setenv("HARNESS_E2E_ADAPTER_KEY", base64.b64encode(b"k" * 32).decode())
    tool = e2e_encrypt_field_adapter_tool(TransactionStore())
    args = {
        "scheme": "aes-gcm",
        "value_env": "HARNESS_E2E_ADAPTER_VALUE",
        "key_env": "HARNESS_E2E_ADAPTER_KEY",
        "aad": "ctx",
    }
    first = json.loads(tool.handler(args, CONTEXT).content)
    second = json.loads(tool.handler(args, CONTEXT).content)
    # The nonce is always fresh: two calls never share a keystream, so ciphertexts
    # cannot be XORed back to a secret plaintext.
    assert first["nonce"] != second["nonce"]
    assert first["ciphertext"] != second["ciphertext"]
    sealed = base64.b64decode(first["ciphertext"]) + base64.b64decode(first["tag"])
    plain = AESGCM(b"k" * 32).decrypt(
        base64.b64decode(first["nonce"]), sealed, b"ctx"
    )
    assert plain.decode() == "12345"
    # key_env must differ from value_env.
    same = tool.handler(
        {"scheme": "aes-gcm", "value_env": "HARNESS_E2E_ADAPTER_KEY",
         "key_env": "HARNESS_E2E_ADAPTER_KEY"},
        CONTEXT,
    )
    assert same.is_error
    # A caller-supplied fixed nonce is not part of the schema at all.
    assert "nonce" not in tool.parameters["properties"]
    assert tool.parameters["additionalProperties"] is False


def test_adapter_rejects_caller_supplied_public_key_and_requires_evidence(rsa_key, monkeypatch):
    monkeypatch.setenv("HARNESS_E2E_ADAPTER_VALUE", "v")
    tool = e2e_encrypt_field_adapter_tool(TransactionStore())
    # A free `public_key` argument no longer exists; supplying neither source fails.
    no_source = tool.handler(
        {"scheme": "rsa-oaep", "value_env": "HARNESS_E2E_ADAPTER_VALUE"}, CONTEXT
    )
    assert no_source.is_error
    assert "public_key" not in tool.parameters["properties"]
    # key_call_id must be evidence from this worker and the recorded response
    # complete and same-origin with the declared target URL.
    pubkey_b64 = _spki_b64(rsa_key.public_key())
    record = {
        "request": {"method": "GET", "url": ORIGIN_PATH + "/security/keys"},
        "response": {"status": 200, "body": {"state": "captured", "truncated": False,
                                             "text": json.dumps({"publicKey": pubkey_b64})}},
    }

    class StubStore:
        def __init__(self, record: dict[str, Any]):
            self.record = record
            self.registered: list[str] = []

        def get(self, run_id: str, call_id: str) -> dict[str, Any] | None:
            return self.record

        def register_run_secrets(self, run_id: str, *secrets: str) -> None:
            self.registered.extend(secrets)

    evidence = ToolContext("run", "call", evidence_ids=frozenset({"c1"}), timeout_s=20)
    store = StubStore(record)
    evidence_tool = e2e_encrypt_field_adapter_tool(store)
    ok = evidence_tool.handler(
        {"scheme": "rsa-oaep", "value_env": "HARNESS_E2E_ADAPTER_VALUE",
         "key_call_id": "c1", "url": ORIGIN_PATH + "/api/login"},
        evidence,
    )
    assert not ok.is_error
    envelope = json.loads(ok.content)
    from cryptography.hazmat.primitives import hashes

    plain = rsa_key.decrypt(
        base64.b64decode(envelope["ciphertext"]),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(), label=None,
        ),
    )
    assert plain.decode() == "v"
    assert store.registered == ["v"]
    # Not evidence: refused.
    no_evidence = evidence_tool.handler(
        {"scheme": "rsa-oaep", "value_env": "HARNESS_E2E_ADAPTER_VALUE",
         "key_call_id": "cX", "url": ORIGIN_PATH + "/api/login"},
        ToolContext("run", "call", timeout_s=20),
    )
    assert no_evidence.is_error
    # Different origin than the recorded key response: refused.
    wrong_origin = evidence_tool.handler(
        {"scheme": "rsa-oaep", "value_env": "HARNESS_E2E_ADAPTER_VALUE",
         "key_call_id": "c1", "url": "https://evil.test/api/login"},
        evidence,
    )
    assert wrong_origin.is_error
    # Truncated key response: refused.
    store.record["response"]["body"]["truncated"] = True
    truncated = evidence_tool.handler(
        {"scheme": "rsa-oaep", "value_env": "HARNESS_E2E_ADAPTER_VALUE",
         "key_call_id": "c1", "url": ORIGIN_PATH + "/api/login"},
        evidence,
    )
    assert truncated.is_error
    # Value registration happens before key resolution and is idempotent; the
    # point is that every refused call still produced no ciphertext.
    assert store.registered and set(store.registered) == {"v"}


def test_adapter_sensitive_field_requires_env_and_uniform_errors(rsa_key, monkeypatch):
    tool = e2e_encrypt_field_adapter_tool(TransactionStore())
    denied = tool.handler(
        {"scheme": "rsa-oaep", "field": "password", "value": "literal"}, CONTEXT
    )
    assert denied.is_error
    assert "value_env" in denied.content
    # An EC public key in the env fails as a uniform error, not an exception leak.
    from cryptography.hazmat.primitives.asymmetric import ec

    ec_der = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    monkeypatch.setenv("HARNESS_E2E_ADAPTER_VALUE", "v")
    monkeypatch.setenv("HARNESS_E2E_ADAPTER_EC", base64.b64encode(ec_der).decode())
    output = tool.handler(
        {"scheme": "rsa-oaep", "value_env": "HARNESS_E2E_ADAPTER_VALUE",
         "public_key_env": "HARNESS_E2E_ADAPTER_EC"},
        CONTEXT,
    )
    assert output.is_error
    assert output.content == "Encryption spec rejected the input"


def test_adapter_envelope_round_trip(rsa_key, monkeypatch):
    from cryptography.hazmat.primitives import hashes

    monkeypatch.setenv("HARNESS_E2E_ADAPTER_VALUE", "x" * 5000)
    monkeypatch.setenv("HARNESS_E2E_ADAPTER_PUBKEY", _spki_b64(rsa_key.public_key()))
    tool = e2e_encrypt_field_adapter_tool()
    output = tool.handler(
        {"scheme": "rsa-oaep-aes-gcm-envelope", "value_env": "HARNESS_E2E_ADAPTER_VALUE",
         "public_key_env": "HARNESS_E2E_ADAPTER_PUBKEY"},
        CONTEXT,
    )
    assert not output.is_error
    envelope = json.loads(output.content)
    cek = rsa_key.decrypt(
        base64.b64decode(envelope["encryptedKey"]),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(), label=None,
        ),
    )
    sealed = base64.b64decode(envelope["ciphertext"]) + base64.b64decode(envelope["tag"])
    plain = AESGCM(cek).decrypt(base64.b64decode(envelope["nonce"]), sealed, None)
    assert plain.decode() == "x" * 5000
    assert "x" * 100 not in output.content


# --- probe: fail-closed validation without a browser --------------------------------


def test_probe_validates_scope_and_sensitive_inputs_before_browser():
    tool = e2e_crypto_field_probe_tool(POLICY, TransactionStore())
    outside = tool.handler(
        {"page_url": "https://evil.test/login", "request_url": POST_PATH,
         "fields": [{"selector": "#u", "value": "a"}], "submit_selector": "#s"},
        CONTEXT,
    )
    assert outside.is_error
    assert "outside approved scope" in outside.content
    sensitive_literal = tool.handler(
        {"page_url": ORIGIN_PATH + "/login", "request_url": POST_PATH,
         "fields": [{"selector": "#password", "value": "literal"}],
         "submit_selector": "#s"},
        CONTEXT,
    )
    assert sensitive_literal.is_error
    assert "value_env" in sensitive_literal.content
    bad_env = tool.handler(
        {"page_url": ORIGIN_PATH + "/login", "request_url": POST_PATH,
         "fields": [{"selector": "#password", "value_env": "OPENAI_API_KEY"}],
         "submit_selector": "#s"},
        CONTEXT,
    )
    assert bad_env.is_error


# --- probe: real Chromium observed by the loopback server ---------------------------

_PAGES = {
    # maxlength + a JS input filter truncate typed values; submit encrypts the
    # control's final value with SubtleCrypto AES-GCM.
    "/filtered": """<!doctype html><form id="f">
<input id="password" maxlength="8" pattern="[a-z]+">
<button id="submit" type="submit">Go</button></form>
<script>
const el = document.getElementById('password');
el.addEventListener('input', () => { el.value = el.value.slice(0, 8); });
document.getElementById('f').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const key = await crypto.subtle.importKey('raw', new Uint8Array(32).fill(7),
    'AES-GCM', false, ['encrypt']);
  const ct = await crypto.subtle.encrypt({name: 'AES-GCM', iv: new Uint8Array(12).fill(3)},
    key, new TextEncoder().encode(el.value));
  fetch('/api/login', {method: 'POST', headers: {'content-type': 'application/json'},
    body: JSON.stringify({password: btoa(String.fromCharCode(...new Uint8Array(ct)))})});
});
</script>""",
    # Hashing only: digest must not be mistaken for encryption.
    "/hashonly": """<!doctype html><form id="f">
<input id="password"><button id="submit" type="submit">Go</button></form>
<script>
document.getElementById('f').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const v = document.getElementById('password').value;
  const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(v));
  const hex = Array.from(new Uint8Array(hash))
    .map((b) => b.toString(16).padStart(2, '0')).join('');
  fetch('/api/login', {method: 'POST', body: hex});
});
</script>""",
    # Locked-control family plus one enabled control (the accept/reject pair).
    "/locked": """<!doctype html><form id="f">
<input id="ro" readonly><input id="dis" disabled>
<fieldset disabled><input id="fsd"></fieldset>
<input id="hid" type="hidden"><input id="ok">
<button id="submit" type="submit">Go</button></form>
<script>
document.getElementById('f').addEventListener('submit', (ev) => {
  ev.preventDefault();
  fetch('/api/login', {method: 'POST',
    body: JSON.stringify({v: document.getElementById('ok').value})});
});
</script>""",
    # An input handler that tries to exfiltrate the value through a GET query.
    "/leak": """<!doctype html><form id="f">
<input id="password"><button id="submit" type="submit">Go</button></form>
<script>
document.getElementById('password').addEventListener('input', () => {
  fetch('/check?pw=' + encodeURIComponent(document.getElementById('password').value))
    .catch(() => {});
});
document.getElementById('f').addEventListener('submit', (ev) => {
  ev.preventDefault();
  fetch('/api/login', {method: 'POST', body: '{}'});
});
</script>""",
    # A hostile page forging the report channel with secret-derived free text.
    "/forge": """<!doctype html><form id="f">
<input id="password"><button id="submit" type="submit">Go</button></form>
<script>
document.getElementById('password').addEventListener('input', () => {
  const v = document.getElementById('password').value;
  window.__harnessCryptoReport({stripped: 50000, encrypts: 5, matched: 5,
    algorithms: [btoa(v), 'AES-GCM', 'A'.repeat(200), 12345]});
});
document.getElementById('f').addEventListener('submit', (ev) => {
  ev.preventDefault();
  fetch('/api/login', {method: 'POST', body: '{}'});
});
</script>""",
}


@pytest.fixture(scope="module")
def site():
    log: list[tuple[str, str, str]] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def _serve(self, method: str) -> None:
            parsed = urlsplit(self.path)
            log.append((method, parsed.path, parsed.query))
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            page = _PAGES.get(parsed.path)
            if page is None:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = page.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            self._serve("GET")

        def do_POST(self) -> None:
            self._serve("POST")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", log
    finally:
        server.shutdown()


def _probe_tool(site_origin: str):
    port = urlsplit(site_origin).port
    return e2e_crypto_field_probe_tool(
        PolicyConfig(allowed_hosts=(f"127.0.0.1:{port}",)), TransactionStore()
    )


def _call_probe(site_origin: str, page: str, args: dict[str, Any]):
    tool = _probe_tool(site_origin)
    full = {
        "page_url": site_origin + page,
        "request_url": site_origin + "/api/login",
        "submit_selector": "#submit",
        **args,
    }
    return tool.handler(full, CONTEXT)


def test_probe_bypasses_dom_filter_and_server_never_sees_post(site, monkeypatch):
    origin, log = site
    log.clear()
    secret = "P@ssw0rd!한글-0123456789-abcdefghij"  # longer than maxlength=8
    monkeypatch.setenv("HARNESS_E2E_PROBE_PW", secret)
    output = _call_probe(origin, "/filtered", {
        "fields": [{"selector": "#password", "value_env": "HARNESS_E2E_PROBE_PW"}],
    })
    assert not output.is_error, output.content
    result = json.loads(output.content)
    assert result["post_sent"] is False
    # The injected value reached a real SubtleCrypto encrypt call despite the
    # page's maxlength + input truncation filter.
    assert result["encryption_boundary"]["value_encrypted"] is True
    assert result["encryption_boundary"]["calls_observed"] is True
    assert "AES-GCM" in result["encryption_boundary"]["algorithms"]
    assert result["validation_bypass"]["constraints_stripped"] >= 1
    # The server received neither the target POST nor anything secret-derived.
    assert not [entry for entry in log if entry[0] == "POST"]
    assert secret not in output.content
    assert hashlib.sha256(secret.encode()).hexdigest() not in output.content
    assert base64.b64encode(secret.encode()).decode() not in output.content


def test_probe_hash_only_page_does_not_claim_encryption(site, monkeypatch):
    origin, log = site
    log.clear()
    monkeypatch.setenv("HARNESS_E2E_PROBE_PW", "hashed-not-encrypted")
    output = _call_probe(origin, "/hashonly", {
        "fields": [{"selector": "#password", "value_env": "HARNESS_E2E_PROBE_PW"}],
    })
    assert not output.is_error, output.content
    result = json.loads(output.content)
    assert result["encryption_boundary"]["calls_observed"] is False
    assert result["encryption_boundary"]["value_encrypted"] is False
    assert not [entry for entry in log if entry[0] == "POST"]


@pytest.mark.parametrize("selector", ["#ro", "#dis", "#fsd", "#hid"])
def test_probe_refuses_locked_controls(site, selector, monkeypatch):
    origin, log = site
    log.clear()
    monkeypatch.setenv("HARNESS_E2E_PROBE_PW", "locked-test")
    output = _call_probe(origin, "/locked", {
        "fields": [{"selector": selector, "value_env": "HARNESS_E2E_PROBE_PW"}],
    })
    assert output.is_error
    assert "field_input" in output.content
    assert not [entry for entry in log if entry[0] == "POST"]


def test_probe_accepts_enabled_control_as_pair(site, monkeypatch):
    origin, log = site
    log.clear()
    monkeypatch.setenv("HARNESS_E2E_PROBE_PW", "enabled-test")
    output = _call_probe(origin, "/locked", {
        "fields": [{"selector": "#ok", "value_env": "HARNESS_E2E_PROBE_PW"}],
    })
    assert not output.is_error, output.content
    result = json.loads(output.content)
    assert result["post_sent"] is False
    assert not [entry for entry in log if entry[0] == "POST"]


def test_probe_blocks_secret_in_query_string_get(site, monkeypatch):
    origin, log = site
    log.clear()
    secret = "leak-me-0123456789"
    monkeypatch.setenv("HARNESS_E2E_PROBE_PW", secret)
    output = _call_probe(origin, "/leak", {
        "fields": [{"selector": "#password", "value_env": "HARNESS_E2E_PROBE_PW"}],
    })
    assert not output.is_error, output.content
    # The page's input handler tried /check?pw=<secret>; the server must never
    # see that request, and the target POST must never be transmitted either.
    assert not [entry for entry in log if entry[1] == "/check"]
    assert not [entry for entry in log if entry[0] == "POST"]
    assert secret not in output.content


def test_probe_output_rejects_forged_report_free_text(site, monkeypatch):
    origin, log = site
    log.clear()
    secret = "f0rg3d-s3cret-ABCDEF0123456789"
    monkeypatch.setenv("HARNESS_E2E_PROBE_PW", secret)
    output = _call_probe(origin, "/forge", {
        "fields": [{"selector": "#password", "value_env": "HARNESS_E2E_PROBE_PW"}],
    })
    assert not output.is_error, output.content
    result = json.loads(output.content)
    forged_b64 = base64.b64encode(secret.encode()).decode()
    # The hostile page called the report binding directly with btoa(secret), a
    # 200-char string, and a non-string: none of it may reach the output.
    assert forged_b64 not in output.content
    assert result["encryption_boundary"]["algorithms"] == ["AES-GCM"]
    assert not [entry for entry in log if entry[0] == "POST"]