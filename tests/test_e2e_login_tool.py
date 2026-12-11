"""The login envelope matches the browser contract without exposing raw credentials."""

import base64
import json
from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from base_harness.app import Harness
from base_harness.config import HarnessConfig, PolicyConfig, ToolLimits
from base_harness.tools import builtin
from base_harness.tools.builtin import default_tools, e2e_encrypt_login_password_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext


class KeyStore:
    def __init__(self, record):
        self.record = record

    def get(self, run_id, call_id):
        return self.record if (run_id, call_id) == ("run", "key-call") else None


def _record(public_key):
    spki = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return {
        "request": {"method": "GET", "url": "https://bank.example/security/e2e-keys"},
        "response": {
            "status": 200,
            "body": {
                "state": "captured",
                "truncated": False,
                "text": json.dumps({"keys": [{
                    "keyId": "auth-key-1",
                    "status": "ACTIVE",
                    "expiresAt": (datetime.now(UTC) + timedelta(minutes=5)).isoformat(),
                    "publicKey": base64.b64encode(spki).decode(),
                }]}),
            },
        },
    }


def test_e2e_login_envelope_matches_frontend_contract():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    spec = e2e_encrypt_login_password_tool(
        KeyStore(_record(private_key.public_key())), {"test1": "private-test-password"}
    )
    args = {
        "credential_id": "test1",
        "key_call_id": "key-call",
        "login_url": "https://bank.example/auth/login/password",
    }
    context = ToolContext("run", "encrypt", frozenset({"key-call"}))
    result = spec.handler(args, context)
    assert not result.is_error
    assert "private-test-password" not in result.content
    envelope = json.loads(result.content)
    cek = private_key.decrypt(
        base64.b64decode(envelope["encryptedKey"]),
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    plain = AESGCM(cek).decrypt(
        base64.b64decode(envelope["iv"]),
        base64.b64decode(envelope["ciphertext"]) + base64.b64decode(envelope["tag"]),
        b"auth-key-1|POST /auth/login/password|password",
    )
    decoded = json.loads(plain)
    assert decoded["v"] == "private-test-password"
    assert decoded["nonce"]
    assert abs(datetime.fromisoformat(decoded["ts"]) - datetime.now(UTC)) < timedelta(minutes=1)
    assert spec.handler(args, context).content != result.content


def test_e2e_login_rejects_untrusted_key_and_unknown_credential():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    record = _record(private_key.public_key())
    spec = e2e_encrypt_login_password_tool(KeyStore(record), {"test1": "secret"})
    args = {
        "credential_id": "test1",
        "key_call_id": "key-call",
        "login_url": "https://bank.example/auth/login/password",
    }
    assert spec.handler(args, ToolContext("run", "c")).is_error
    assert spec.handler({**args, "credential_id": "missing"},
                        ToolContext("run", "c", frozenset({"key-call"}))).is_error
    record["request"]["url"] = "https://other.example/security/e2e-keys"
    assert spec.handler(args, ToolContext("run", "c", frozenset({"key-call"}))).is_error


class OriginKeyStore:
    """One trusted key response per origin, keyed by the worker's call ID."""

    def __init__(self, records):
        self.records = records

    def get(self, run_id, call_id):
        return self.records.get(call_id) if run_id == "run" else None


def _record_for(public_key, origin):
    record = _record(public_key)
    record["request"]["url"] = origin + "/security/e2e-keys"
    return record


def _origin_pinned_spec(build):
    """`build(store)` returns the e2e tool for a PIN pinned to bank.example only."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    store = OriginKeyStore({
        "bank-key": _record_for(private_key.public_key(), "https://bank.example"),
        "other-key": _record_for(private_key.public_key(), "https://other.example"),
    })
    return build(store), private_key


def _pin_args(origin, key_call_id, credential_id="pin1"):
    return {
        "credential_id": credential_id,
        "key_call_id": key_call_id,
        "login_url": origin + "/auth/login/password",
    }


def _assert_pin_origin_enforced(spec, private_key):
    context = ToolContext("run", "encrypt", frozenset({"bank-key", "other-key"}))
    allowed = spec.handler(_pin_args("https://bank.example", "bank-key"), context)
    assert not allowed.is_error, allowed.content
    envelope = json.loads(allowed.content)
    cek = private_key.decrypt(
        base64.b64decode(envelope["encryptedKey"]),
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    plain = AESGCM(cek).decrypt(
        base64.b64decode(envelope["iv"]),
        base64.b64decode(envelope["ciphertext"]) + base64.b64decode(envelope["tag"]),
        b"auth-key-1|POST /auth/login/password|password",
    )
    assert json.loads(plain)["v"] == "4821"
    # Another in-scope host of the same job, with its own valid same-origin key response:
    # the origin-pinned PIN is refused at use, and nothing is encrypted for that host.
    refused = spec.handler(_pin_args("https://other.example", "other-key"), context)
    assert refused.is_error
    assert refused.content == "Credential is not bound to this login origin"
    assert "4821" not in refused.content
    # A default port and letter case normalize to the pinned origin; another port does not.
    same = spec.handler(_pin_args("https://BANK.example:443", "bank-key"), context)
    assert same.is_error and "same-origin E2E key" in same.content  # passed the origin check
    port = spec.handler(_pin_args("https://bank.example:8443", "bank-key"), context)
    assert port.content == "Credential is not bound to this login origin"
    # An unbound PIN (origin None) keeps working on either host.
    unbound = spec.handler(_pin_args("https://other.example", "other-key", "free"), context)
    assert not unbound.is_error, unbound.content


_PIN_CREDENTIALS = {"pin1": "4821", "free": "9999"}
_PIN_ORIGINS = {"pin1": "https://bank.example", "free": None}


def test_e2e_login_enforces_origin_pinned_pin_at_use():
    spec, private_key = _origin_pinned_spec(
        lambda store: e2e_encrypt_login_password_tool(store, _PIN_CREDENTIALS, _PIN_ORIGINS)
    )
    _assert_pin_origin_enforced(spec, private_key)


def test_harness_passes_credential_origins_to_e2e_login_tool(monkeypatch):
    # The multi-host job configuration ui_jobs builds: both hosts allowed, the PIN pinned.
    # Only the key store is substituted; the origins reach the tool through Harness and
    # default_tools as in a run.
    holder = {}
    real = builtin.e2e_encrypt_login_password_tool

    def with_test_store(_store, credentials, credential_origins=None):
        return real(holder["store"], credentials, credential_origins)

    monkeypatch.setattr(builtin, "e2e_encrypt_login_password_tool", with_test_store)
    config = HarnessConfig(
        policy=PolicyConfig(allowed_hosts=("bank.example", "other.example")),
        credentials=_PIN_CREDENTIALS,
        credential_origins=_PIN_ORIGINS,
        enable_labbit_e2e_login=True,
    )

    def build(store):
        holder["store"] = store
        spec = Harness(config)._registry.get("e2e_encrypt_login_password")
        assert spec is not None
        return spec

    spec, private_key = _origin_pinned_spec(build)
    _assert_pin_origin_enforced(spec, private_key)


def test_invalid_credential_origin_drops_the_pin_fail_closed(caplog):
    env = {
        "OPENAI_API_KEY": "dummy",
        "HARNESS_ENABLE_LABBIT_E2E_LOGIN": "1",
        # A short PIN whose operator scope is malformed (a path is not an origin).
        "HARNESS_CREDENTIAL_PINBAD": "4821",
        "HARNESS_CREDENTIAL_PINBAD_ORIGIN": "https://bank.example/login",
        # Paired allowed cases: a valid origin and no origin at all.
        "HARNESS_CREDENTIAL_PINOK": "9137",
        "HARNESS_CREDENTIAL_PINOK_ORIGIN": "https://bank.example",
        "HARNESS_CREDENTIAL_PINFREE": "5555",
    }
    config = HarnessConfig.from_env(env, provider_file="providers/openai-gpt-6-luna.json")
    assert dict(config.credentials) == {"pinok": "9137", "pinfree": "5555"}
    assert dict(config.credential_origins) == {
        "pinok": "https://bank.example", "pinfree": None,
    }
    assert "pinbad" in caplog.text and "4821" not in caplog.text
    # A non-UI Harness caller cannot use the dropped PIN on any host.
    spec = Harness(config)._registry.get("e2e_encrypt_login_password")
    assert spec is not None
    refused = spec.handler(
        _pin_args("https://bank.example", "key-call", "pinbad"),
        ToolContext("run", "encrypt", frozenset({"key-call"})),
    )
    assert refused.is_error and refused.content == "Unknown credential ID"


def test_default_tools_register_e2e_only_with_flag_and_credentials():
    store = TransactionStore()
    assert "e2e_encrypt_login_password" not in [
        tool.name for tool in default_tools(store, ToolLimits())
    ]
    assert "e2e_encrypt_login_password" not in [
        tool.name for tool in default_tools(store, ToolLimits(), credentials={"test1": "secret"})
    ]
    assert "e2e_encrypt_login_password" not in [
        tool.name
        for tool in default_tools(store, ToolLimits(), enable_labbit_e2e_login=True)
    ]
    assert "e2e_encrypt_login_password" in [
        tool.name
        for tool in default_tools(
            store,
            ToolLimits(),
            credentials={"test1": "secret"},
            enable_labbit_e2e_login=True,
        )
    ]


def test_config_loads_credential_references_without_showing_password(caplog):
    config = HarnessConfig.from_env(
        {
            "OPENAI_API_KEY": "dummy",
            "HARNESS_CREDENTIAL_TEST1": "private-test-password",
            "HARNESS_CREDENTIAL_TEST1_USER": "test1",
            "HARNESS_CREDENTIAL_TEST1_ORIGIN": "https://bank.example",
            "HARNESS_CREDENTIAL_PATHORIG": "long-enough-secret",
            "HARNESS_CREDENTIAL_PATHORIG_USER": "path_user",
            "HARNESS_CREDENTIAL_PATHORIG_ORIGIN": "https://bank.example/login",
            "HARNESS_CREDENTIAL_SHORT": "1234567",
            "HARNESS_CREDENTIAL_SHORT_USER": "short_user",
            "HARNESS_CREDENTIAL_NOUSER": "long-enough-secret",
            "HARNESS_CREDENTIAL_BADORIG": "long-enough-secret",
            "HARNESS_CREDENTIAL_BADORIG_USER": "bad_user",
            "HARNESS_CREDENTIAL_BADORIG_ORIGIN": "ftp://bank.example",
        },
        provider_file="providers/openai-gpt-6-luna.json",
    )
    assert dict(config.credentials) == {
        "test1": "private-test-password",
        "short": "1234567",
        "nouser": "long-enough-secret",
    }
    # An invalid _ORIGIN (a path, a non-HTTP scheme) drops the credential fail-closed.
    assert "pathorig" not in config.credentials and "badorig" not in config.credentials
    assert "test1_user" not in config.credentials
    assert "test1_origin" not in config.credentials
    assert list(config.login_credentials) == ["test1"]
    assert config.login_credentials["test1"].user_id == "test1"
    assert config.login_credentials["test1"].origin == "https://bank.example"
    assert config.enable_labbit_e2e_login is False
    assert "private-test-password" not in repr(config)
    assert "e2e_encrypt_login_password" not in Harness(config)._registry.names()
    assert "1234567" not in caplog.text
    assert "long-enough-secret" not in caplog.text
    assert "short" in caplog.text
    assert "nouser" in caplog.text
    assert "pathorig" in caplog.text

    enabled = HarnessConfig.from_env(
        {
            "OPENAI_API_KEY": "dummy",
            "HARNESS_CREDENTIAL_TEST1": "private-test-password",
            "HARNESS_ENABLE_LABBIT_E2E_LOGIN": "1",
        },
        provider_file="providers/openai-gpt-6-luna.json",
    )
    assert enabled.enable_labbit_e2e_login is True
    assert "e2e_encrypt_login_password" in Harness(enabled)._registry.names()
