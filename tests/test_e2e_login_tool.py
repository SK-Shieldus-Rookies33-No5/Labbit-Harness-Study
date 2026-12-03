"""The login envelope matches the browser contract without exposing raw credentials."""

import base64
import json
from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from base_harness.app import Harness
from base_harness.config import HarnessConfig, ToolLimits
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
        "pathorig": "long-enough-secret",
        "short": "1234567",
        "nouser": "long-enough-secret",
        "badorig": "long-enough-secret",
    }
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
