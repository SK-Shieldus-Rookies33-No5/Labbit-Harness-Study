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
        # Reviewer-reported gaps (M3): camelCase tokens and extra literals.
        ("#userPw", True), ("#loginPwd", True), ("#txtPwd", True), ("#otpCode", True),
        ("#cvc", True), ("#ssn", True), ("#cardNumber", True), ("#pass", True),
        ("#passcode", True), ("#privateKey", True), ("#비밀번호", True),
        # Round-3 gaps (R3): glued lowercase forms and further Korean/identifier
        # literals.
        ("#userpw", True), ("#loginpwd", True), ("#USERPW", True), ("#암호", True),
        ("#패스워드", True), ("#주민번호", True), ("#jwt", True),
        ("#sessionId", True), ("#securityCode", True),
        ("#passenger", False), ("#cardio", False), ("#compass", False),
    ],
)
def test_sensitive_name_detection(name: str, expected: bool):
    assert _is_sensitive_name(name) is expected


def test_boundary_report_validation_drops_forged_free_text():
    # The page reports {digest, algorithm} per encrypt call. The host compares the
    # digest against the expected set derived from the field values; free text and
    # wrong digests never surface, and only allowlisted algorithm names are echoed.
    secret_digest = hashlib.sha256(b"s3cret").hexdigest()
    reports = [
        {"digest": secret_digest, "algorithm": "aes-gcm"},
        {"digest": "A" * 200, "algorithm": "AES-GCM"},
        {"digest": secret_digest, "algorithm": base64.b64encode(b"s3cret").decode()},
        {"digest": secret_digest, "algorithm": "A" * 200},
        {"digest": 12345, "algorithm": "AES-GCM"},
    ]
    boundary = _boundary_from_reports(reports, {secret_digest})
    assert boundary["algorithms"] == ["AES-GCM"]
    assert boundary["calls_observed"] is True
    assert boundary["value_encrypted"] is True
    # A call whose digest is not one of the expected field digests is not a match.
    other = _boundary_from_reports(reports, {hashlib.sha256(b"other").hexdigest()})
    assert other["value_encrypted"] is False
    # Empty / malformed reports fail closed to zeroed observations.
    assert _boundary_from_reports([], set())["calls_observed"] is False
    assert _boundary_from_reports([{"digest": "x", "algorithm": "AES-GCM"}], set()) == {
        "calls_observed": False, "value_encrypted": False, "algorithms": [],
    }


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
    base_args = {"scheme": "rsa-oaep", "value_env": "HARNESS_E2E_ADAPTER_VALUE",
                 "key_call_id": "c1", "key_pointer": "/publicKey",
                 "url": ORIGIN_PATH + "/api/login"}
    ok = evidence_tool.handler(dict(base_args), evidence)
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
    # The ciphertext and the envelope must not carry the plaintext or the key.
    plaintext_b64 = base64.b64encode(b"v").decode()
    assert plaintext_b64 not in envelope["ciphertext"]
    assert pubkey_b64 not in json.dumps(envelope)
    # Not evidence: refused.
    no_evidence = evidence_tool.handler(
        {**base_args, "key_call_id": "cX"},
        ToolContext("run", "call", timeout_s=20),
    )
    assert no_evidence.is_error
    # Different origin than the recorded key response: refused.
    wrong_origin = evidence_tool.handler(
        {**base_args, "url": "https://evil.test/api/login"},
        evidence,
    )
    assert wrong_origin.is_error
    # The key location must be an exact pointer: no scanning for the first key.
    missing_pointer = evidence_tool.handler(
        {k: v for k, v in base_args.items() if k != "key_pointer"}, evidence
    )
    assert missing_pointer.is_error
    # A key planted in attacker-influenced data at a different pointer is not
    # adopted; pointing at it explicitly is required and auditable.
    store.record["response"]["body"]["text"] = json.dumps({
        "comments": [{"author": "mallory", "meta": {"sig": pubkey_b64}}],
    })
    planted = evidence_tool.handler(
        {**base_args, "key_pointer": "/comments/0/meta/sig"}, evidence
    )
    assert not planted.is_error
    store.record["response"]["body"]["text"] = json.dumps({"publicKey": pubkey_b64})
    # A pointer that does not resolve to a key string: refused.
    wrong_pointer = evidence_tool.handler(
        {**base_args, "key_pointer": "/comments"}, evidence
    )
    assert wrong_pointer.is_error
    # Truncated key response: refused.
    store.record["response"]["body"]["truncated"] = True
    truncated = evidence_tool.handler(dict(base_args), evidence)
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
    # A same-origin page but an out-of-scope request URL is also refused before
    # any browser starts.
    request_outside = tool.handler(
        {"page_url": ORIGIN_PATH + "/login",
         "request_url": "https://elsewhere.test/api/login",
         "fields": [{"selector": "#u", "value": "a"}], "submit_selector": "#s"},
        CONTEXT,
    )
    assert request_outside.is_error
    assert "outside approved scope" in request_outside.content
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
    # A hostile page forging the report channel under the new {digest, algorithm}
    # protocol: a 64-hex digest that matches nothing, secret-derived free text in
    # the algorithm slot, an overlong algorithm string, and a non-string digest.
    "/forge": """<!doctype html><form id="f">
<input id="password"><button id="submit" type="submit">Go</button></form>
<script>
document.getElementById('password').addEventListener('input', () => {
  const v = document.getElementById('password').value;
  window.__harnessCryptoReport({digest: 'a'.repeat(64), algorithm: btoa(v)});
  window.__harnessCryptoReport({digest: 'a'.repeat(64), algorithm: 'A'.repeat(200)});
  window.__harnessCryptoReport({digest: 12345, algorithm: 'AES-GCM'});
  window.__harnessCryptoReport({stripped: 50000, encrypts: 5, matched: 5});
});
document.getElementById('f').addEventListener('submit', (ev) => {
  ev.preventDefault();
  fetch('/api/login', {method: 'POST', body: '{}'});
});
</script>""",
    # Encryption runs, but on a constant that is not the injected value: the
    # host-side digest comparison must report value_encrypted=false.
    "/wrongvalue": """<!doctype html><form id="f">
<input id="password"><button id="submit" type="submit">Go</button></form>
<script>
document.getElementById('f').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const key = await crypto.subtle.importKey('raw', new Uint8Array(32).fill(7),
    'AES-GCM', false, ['encrypt']);
  const ct = await crypto.subtle.encrypt({name: 'AES-GCM', iv: new Uint8Array(12).fill(3)},
    key, new TextEncoder().encode('not-the-injected-value'));
  fetch('/api/login', {method: 'POST',
    body: JSON.stringify({v: btoa(String.fromCharCode(...new Uint8Array(ct)))})});
});
</script>""",
    # The page encrypts JSON.stringify({password: v}): the object form keyed by
    # the control's name attribute must still match host-side.
    "/jsonobj": """<!doctype html><form id="f">
<input id="password" name="password"><button id="submit" type="submit">Go</button></form>
<script>
document.getElementById('f').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const v = document.getElementById('password').value;
  const key = await crypto.subtle.importKey('raw', new Uint8Array(32).fill(7),
    'AES-GCM', false, ['encrypt']);
  const ct = await crypto.subtle.encrypt({name: 'AES-GCM', iv: new Uint8Array(12).fill(3)},
    key, new TextEncoder().encode(JSON.stringify({password: v})));
  fetch('/api/login', {method: 'POST',
    body: JSON.stringify({v: btoa(String.fromCharCode(...new Uint8Array(ct)))})});
});
</script>""",
    # Controls that pass a naive DOM check but must not receive input:
    # visibility:hidden, opacity:0, zero size, and an inert ancestor.
    "/hiddenctl": """<!doctype html><form id="f">
<input id="vis" style="visibility:hidden"><input id="opa" style="opacity:0">
<input id="zero" style="width:0;height:0;border:0;padding:0;margin:0">
<div inert><input id="igone"></div>
<button id="submit" type="submit">Go</button></form>""",
    # Two controls match the same selector: injection must fail closed.
    "/dup": """<!doctype html><form id="f">
<input class="pw"><input class="pw"><button id="submit" type="submit">Go</button></form>""",
    # The page redefines the value accessor so the injected value cannot stick.
    "/mismatch": """<!doctype html><form id="f">
<input id="password"><button id="submit" type="submit">Go</button></form>
<script>
const el = document.getElementById('password');
Object.defineProperty(el, 'value', {
  get() { return 'BLOCKED'; },
  set(_v) { /* ignore */ },
});
</script>""",
    # The page posts the plaintext value instead of encrypting: the body must be
    # withheld and the secret must not reach the server or the output.
    "/leakbody": """<!doctype html><form id="f">
<input id="password"><button id="submit" type="submit">Go</button></form>
<script>
document.getElementById('f').addEventListener('submit', (ev) => {
  ev.preventDefault();
  fetch('/api/login', {method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify({password: document.getElementById('password').value})});
});
</script>""",
    # An empty request body must be rejected rather than reported as success.
    "/emptybody": """<!doctype html><form id="f">
<input id="password"><button id="submit" type="submit">Go</button></form>
<script>
document.getElementById('f').addEventListener('submit', (ev) => {
  ev.preventDefault();
  fetch('/api/login', {method: 'POST', body: ''});
});
</script>""",
    # A second, non-target write: the tool must fail instead of reporting success.
    "/otherwrite": """<!doctype html><form id="f">
<input id="password"><button id="submit" type="submit">Go</button></form>
<script>
document.getElementById('f').addEventListener('submit', (ev) => {
  ev.preventDefault();
  fetch('/api/login', {method: 'POST', body: '{}'});
  fetch('/api/other', {method: 'POST', body: '{}'});
});
</script>""",
    # A benign same-origin GET after input must still reach the server.
    "/benign": """<!doctype html><form id="f">
<input id="password"><button id="submit" type="submit">Go</button></form>
<script>
document.getElementById('password').addEventListener('input', () => {
  fetch('/static.json').catch(() => {});
});
document.getElementById('f').addEventListener('submit', (ev) => {
  ev.preventDefault();
  fetch('/api/login', {method: 'POST', body: '{}'});
});
</script>""",
}


@pytest.fixture(scope="module")
def site():
    # Playwright is only needed by the browser tests; adapter and unit tests must
    # still run when it is not installed.
    pytest.importorskip("playwright.sync_api")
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
    # 200-char string, a non-string digest, and legacy integer keys: none of it
    # may reach the output, and the forged digest matches no field value.
    assert forged_b64 not in output.content
    assert result["encryption_boundary"]["algorithms"] == []
    assert result["encryption_boundary"]["value_encrypted"] is False
    assert not [entry for entry in log if entry[0] == "POST"]

def test_probe_encryption_of_a_different_value_is_not_a_match(site, monkeypatch):
    # Encryption runs (calls_observed), but on a constant that is not the injected
    # value: the host-side digest comparison must not claim value_encrypted.
    origin, log = site
    log.clear()
    monkeypatch.setenv("HARNESS_E2E_PROBE_PW", "real-injected-secret")
    output = _call_probe(origin, "/wrongvalue", {
        "fields": [{"selector": "#password", "value_env": "HARNESS_E2E_PROBE_PW"}],
    })
    assert not output.is_error, output.content
    result = json.loads(output.content)
    assert result["encryption_boundary"]["calls_observed"] is True
    assert result["encryption_boundary"]["value_encrypted"] is False
    assert not [entry for entry in log if entry[0] == "POST"]


def test_probe_json_object_encryption_matches_by_dom_name(site, monkeypatch):
    # The page encrypts JSON.stringify({password: v}); the object form keyed by
    # the control's name attribute is part of the host's expected digest set.
    origin, log = site
    log.clear()
    monkeypatch.setenv("HARNESS_E2E_PROBE_PW", "json-object-secret")
    output = _call_probe(origin, "/jsonobj", {
        "fields": [{"selector": "#password", "value_env": "HARNESS_E2E_PROBE_PW"}],
    })
    assert not output.is_error, output.content
    result = json.loads(output.content)
    assert result["encryption_boundary"]["calls_observed"] is True
    assert result["encryption_boundary"]["value_encrypted"] is True
    assert not [entry for entry in log if entry[0] == "POST"]


@pytest.mark.parametrize("selector", ["#vis", "#opa", "#zero", "#igone"])
def test_probe_refuses_invisible_inert_and_zero_size_controls(site, selector, monkeypatch):
    # visibility:hidden, opacity:0, 0x0 size, and an inert ancestor are all
    # rejected: the value must not be typed into a control the user cannot see.
    origin, log = site
    log.clear()
    monkeypatch.setenv("HARNESS_E2E_PROBE_PW", "hidden-test")
    output = _call_probe(origin, "/hiddenctl", {
        "fields": [{"selector": selector, "value_env": "HARNESS_E2E_PROBE_PW"}],
    })
    assert output.is_error
    assert "field_input" in output.content
    assert not [entry for entry in log if entry[0] == "POST"]


def test_probe_refuses_nonunique_selector(site, monkeypatch):
    origin, log = site
    log.clear()
    monkeypatch.setenv("HARNESS_E2E_PROBE_PW", "dup-test")
    output = _call_probe(origin, "/dup", {
        "fields": [{"selector": ".pw", "value_env": "HARNESS_E2E_PROBE_PW"}],
    })
    assert output.is_error
    assert "field_input" in output.content
    assert not [entry for entry in log if entry[0] == "POST"]


def test_probe_refuses_value_that_cannot_stick(site, monkeypatch):
    # The page redefines the value accessor; injection verification must fail
    # closed instead of reporting a successful injection.
    origin, log = site
    log.clear()
    monkeypatch.setenv("HARNESS_E2E_PROBE_PW", "mismatch-test")
    output = _call_probe(origin, "/mismatch", {
        "fields": [{"selector": "#password", "value_env": "HARNESS_E2E_PROBE_PW"}],
    })
    assert output.is_error
    assert "field_input" in output.content
    assert not [entry for entry in log if entry[0] == "POST"]


def test_probe_withholds_plaintext_body(site, monkeypatch):
    # The page posts the plaintext instead of encrypting: body_withheld must be
    # true and the secret must not appear in the output or reach the server.
    origin, log = site
    log.clear()
    secret = "plain-leak-0123456789"
    monkeypatch.setenv("HARNESS_E2E_PROBE_PW", secret)
    output = _call_probe(origin, "/leakbody", {
        "fields": [{"selector": "#password", "value_env": "HARNESS_E2E_PROBE_PW"}],
    })
    assert not output.is_error, output.content
    result = json.loads(output.content)
    assert result["body_withheld"] is True
    assert secret not in output.content
    assert not [entry for entry in log if entry[0] == "POST"]


def test_probe_rejects_empty_request_body(site, monkeypatch):
    origin, log = site
    log.clear()
    monkeypatch.setenv("HARNESS_E2E_PROBE_PW", "empty-test")
    output = _call_probe(origin, "/emptybody", {
        "fields": [{"selector": "#password", "value_env": "HARNESS_E2E_PROBE_PW"}],
    })
    assert output.is_error
    assert "request_capture" in output.content


def test_probe_rejects_second_write(site, monkeypatch):
    origin, log = site
    log.clear()
    monkeypatch.setenv("HARNESS_E2E_PROBE_PW", "other-write-test")
    output = _call_probe(origin, "/otherwrite", {
        "fields": [{"selector": "#password", "value_env": "HARNESS_E2E_PROBE_PW"}],
    })
    assert output.is_error
    assert "request_capture" in output.content
    assert not [entry for entry in log if entry[0] == "POST"]


def test_probe_allows_benign_get_after_input(site, monkeypatch):
    # Blocking every GET after input would break ordinary app behavior: a
    # benign same-origin GET without the secret must still reach the server.
    origin, log = site
    log.clear()
    monkeypatch.setenv("HARNESS_E2E_PROBE_PW", "benign-test")
    output = _call_probe(origin, "/benign", {
        "fields": [{"selector": "#password", "value_env": "HARNESS_E2E_PROBE_PW"}],
    })
    assert not output.is_error, output.content
    assert ("GET", "/static.json", "") in log
    assert not [entry for entry in log if entry[0] == "POST"]


def test_adapter_aes_key_reaches_registrar_and_stays_out_of_output(monkeypatch):
    monkeypatch.setenv("HARNESS_E2E_ADAPTER_VALUE", "registrar-test")
    key_raw = b"k" * 32
    key_b64 = base64.b64encode(key_raw).decode()
    monkeypatch.setenv("HARNESS_E2E_ADAPTER_KEY", key_b64)
    registered: list[str] = []
    tool = e2e_encrypt_field_adapter_tool(
        TransactionStore(), secret_registrar=registered.append
    )
    output = tool.handler(
        {"scheme": "aes-gcm", "value_env": "HARNESS_E2E_ADAPTER_VALUE",
         "key_env": "HARNESS_E2E_ADAPTER_KEY"},
        CONTEXT,
    )
    assert not output.is_error, output.content
    # Both the value and the key material are fingerprinted for redaction.
    assert "registrar-test" in registered
    assert key_b64 in registered
    # Neither the plaintext nor the raw key base64 appears in the envelope.
    assert base64.b64encode(b"registrar-test").decode() not in output.content
    assert key_b64 not in output.content


def test_probe_blocks_secret_get_and_counts_it(site, monkeypatch):
    origin, log = site
    log.clear()
    secret = "counted-leak-0123456789"
    monkeypatch.setenv("HARNESS_E2E_PROBE_PW", secret)
    output = _call_probe(origin, "/leak", {
        "fields": [{"selector": "#password", "value_env": "HARNESS_E2E_PROBE_PW"}],
    })
    assert not output.is_error, output.content
    result = json.loads(output.content)
    # Boolean, not a count: the page controls how many secret GETs fire.
    assert result["validation_bypass"]["secret_gets_blocked"] is True
    assert not [entry for entry in log if entry[1] == "/check"]


def test_probe_registers_secret_as_run_secret(site, monkeypatch):
    origin, _log = site
    monkeypatch.setenv("HARNESS_E2E_PROBE_PW", "registered-secret")
    registered: list[str] = []

    class SpyStore(TransactionStore):
        def register_run_secrets(self, run_id: str, *secrets: str) -> None:
            registered.extend(secrets)
            super().register_run_secrets(run_id, *secrets)

    port = urlsplit(origin).port
    tool = e2e_crypto_field_probe_tool(
        PolicyConfig(allowed_hosts=(f"127.0.0.1:{port}",)), SpyStore()
    )
    output = tool.handler({
        "page_url": origin + "/benign",
        "request_url": origin + "/api/login",
        "submit_selector": "#submit",
        "fields": [{"selector": "#password", "value_env": "HARNESS_E2E_PROBE_PW"}],
    }, CONTEXT)
    assert not output.is_error, output.content
    assert "registered-secret" in registered


# --- registration and adapter robustness (no browser) ------------------------------


def _evidence_record(rsa_key, **overrides):
    pubkey_b64 = _spki_b64(rsa_key.public_key())
    record = {
        "request": {"method": "GET", "url": ORIGIN_PATH + "/security/keys"},
        "response": {"status": 200, "body": {"state": "captured", "truncated": False,
                                             "text": json.dumps({"publicKey": pubkey_b64})}},
    }
    for key, value in overrides.items():
        scope, _, attr = key.partition("__")
        if attr:
            record[scope][attr] = value
        else:
            record[key] = value
    return record


class _ListStore(TransactionStore):
    def __init__(self, record: dict[str, Any]):
        self.record = record
        self.registered: list[str] = []

    def get(self, run_id: str, call_id: str) -> dict[str, Any] | None:
        return self.record

    def register_run_secrets(self, run_id: str, *secrets: str) -> None:
        self.registered.extend(secrets)


@pytest.mark.parametrize(
    "mutate",
    [
        # N4: a deeply nested body must not crash the adapter with RecursionError;
        # it is a uniform rejection, not a stack overflow. 5000 levels parse fine
        # (the C scanner is iterative); 100000 levels raise RecursionError.
        lambda rec: rec["response"]["body"].update(
            {"text": "[" * 100000 + "1" + "]" * 100000}
        ),
        # A non-dict response body is malformed, not a crash.
        lambda rec: rec["response"].update({"body": "not-a-dict"}),
        # A non-dict request is malformed.
        lambda rec: rec.update({"request": "not-a-dict"}),
        # A key response that is not GET is rejected.
        lambda rec: rec["request"].update({"method": "POST"}),
        # A non-200 status is rejected.
        lambda rec: rec["response"].update({"status": 500}),
        # A key response with a query string is rejected.
        lambda rec: rec["request"].update({"url": ORIGIN_PATH + "/keys?t=1"}),
        # A key pointer that resolves to a non-string is rejected.
        lambda rec: rec["response"]["body"].update({"text": json.dumps({"publicKey": 123})}),
    ],
)
def test_adapter_key_transaction_rejects_malformed_records(rsa_key, monkeypatch, mutate):
    # The value env must be set: otherwise the handler fails at value resolution
    # before key resolution, and every case below would pass for the wrong reason.
    monkeypatch.setenv("HARNESS_E2E_ADAPTER_VALUE", "adapter-test-value")
    record = _evidence_record(rsa_key)
    mutate(record)
    store = _ListStore(record)
    tool = e2e_encrypt_field_adapter_tool(store)
    output = tool.handler(
        {"scheme": "rsa-oaep", "value_env": "HARNESS_E2E_ADAPTER_VALUE",
         "key_call_id": "c1", "key_pointer": "/publicKey",
         "url": ORIGIN_PATH + "/api/login"},
        ToolContext("run", "call", evidence_ids=frozenset({"c1"}), timeout_s=20),
    )
    assert output.is_error
    assert output.content == "Encryption spec rejected the input"
    # Accepted pair: the unmodified, fully valid record encrypts successfully.
    valid_tool = e2e_encrypt_field_adapter_tool(_ListStore(_evidence_record(rsa_key)))
    accepted = valid_tool.handler(
        {"scheme": "rsa-oaep", "value_env": "HARNESS_E2E_ADAPTER_VALUE",
         "key_call_id": "c1", "key_pointer": "/publicKey",
         "url": ORIGIN_PATH + "/api/login"},
        ToolContext("run", "call", evidence_ids=frozenset({"c1"}), timeout_s=20),
    )
    assert not accepted.is_error, accepted.content


def test_adapter_key_pointer_rejects_leading_zero_array_tokens(rsa_key, monkeypatch):
    # RFC 6901 forbids leading zeros in array tokens; "/keys/00" must not resolve
    # to element 0.
    monkeypatch.setenv("HARNESS_E2E_ADAPTER_VALUE", "adapter-test-value")
    record = _evidence_record(rsa_key)
    record["response"]["body"]["text"] = json.dumps({"keys": [_spki_b64(rsa_key.public_key())]})
    tool = e2e_encrypt_field_adapter_tool(_ListStore(record))
    output = tool.handler(
        {"scheme": "rsa-oaep", "value_env": "HARNESS_E2E_ADAPTER_VALUE",
         "key_call_id": "c1", "key_pointer": "/keys/00",
         "url": ORIGIN_PATH + "/api/login"},
        ToolContext("run", "call", evidence_ids=frozenset({"c1"}), timeout_s=20),
    )
    assert output.is_error
    assert output.content == "Encryption spec rejected the input"
    # The canonical "/keys/0" token still resolves.
    accepted = tool.handler(
        {"scheme": "rsa-oaep", "value_env": "HARNESS_E2E_ADAPTER_VALUE",
         "key_call_id": "c1", "key_pointer": "/keys/0",
         "url": ORIGIN_PATH + "/api/login"},
        ToolContext("run", "call", evidence_ids=frozenset({"c1"}), timeout_s=20),
    )
    assert not accepted.is_error, accepted.content


def test_adapter_rejects_both_and_neither_key_source(rsa_key, monkeypatch):
    monkeypatch.setenv("HARNESS_E2E_ADAPTER_VALUE", "adapter-test-value")
    monkeypatch.setenv("HARNESS_E2E_ADAPTER_KEY", _spki_b64(rsa_key.public_key()))
    tool = e2e_encrypt_field_adapter_tool(_ListStore(_evidence_record(rsa_key)))
    both = tool.handler(
        {"scheme": "rsa-oaep", "value_env": "HARNESS_E2E_ADAPTER_VALUE",
         "key_call_id": "c1", "key_pointer": "/publicKey",
         "public_key_env": "HARNESS_E2E_ADAPTER_KEY",
         "url": ORIGIN_PATH + "/api/login"},
        ToolContext("run", "call", evidence_ids=frozenset({"c1"}), timeout_s=20),
    )
    assert both.is_error
    assert both.content == "Encryption spec rejected the input"
    neither = tool.handler(
        {"scheme": "rsa-oaep", "value_env": "HARNESS_E2E_ADAPTER_VALUE",
         "url": ORIGIN_PATH + "/api/login"},
        CONTEXT,
    )
    assert neither.is_error
    assert neither.content == "Encryption spec rejected the input"


def test_adapter_aes_key_length_and_env_collision(rsa_key, monkeypatch):
    monkeypatch.setenv("HARNESS_E2E_ADAPTER_SHORTKEY", base64.b64encode(b"1" * 20).decode())
    tool = e2e_encrypt_field_adapter_tool(TransactionStore())
    short = tool.handler(
        {"scheme": "aes-gcm", "value": "x", "key_env": "HARNESS_E2E_ADAPTER_SHORTKEY"},
        CONTEXT,
    )
    assert short.is_error
    # key_env must differ from value_env.
    monkeypatch.setenv("HARNESS_E2E_ADAPTER_SAME", base64.b64encode(b"2" * 32).decode())
    collision = tool.handler(
        {"scheme": "aes-gcm", "value_env": "HARNESS_E2E_ADAPTER_SAME",
         "key_env": "HARNESS_E2E_ADAPTER_SAME"},
        CONTEXT,
    )
    assert collision.is_error


def test_registration_gates_probe_on_browser_policy_and_always_has_adapter():
    from base_harness.config import ToolLimits
    from base_harness.tools.builtin import default_tools

    without = {t.name for t in default_tools(TransactionStore(), ToolLimits())}
    assert "e2e_encrypt_field_adapter" in without
    assert "e2e_crypto_field_probe" not in without

    with_policy = {
        t.name
        for t in default_tools(
            TransactionStore(), ToolLimits(), browser_login_policy=POLICY
        )
    }
    assert "e2e_crypto_field_probe" in with_policy
    assert "e2e_encrypt_field_adapter" in with_policy
