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


def test_default_tools_register_e2e_only_with_configured_credentials():
    store = TransactionStore()
    assert "e2e_encrypt_login_password" not in [
        tool.name for tool in default_tools(store, ToolLimits())
    ]
    assert "e2e_encrypt_login_password" in [
        tool.name for tool in default_tools(store, ToolLimits(), credentials={"test1": "secret"})
    ]


def test_config_loads_credential_references_without_showing_password():
    config = HarnessConfig.from_env(
        {"OPENAI_API_KEY": "dummy", "HARNESS_CREDENTIAL_TEST1": "private-test-password"},
        provider_file="providers/openai-gpt-6-luna.json",
    )
    assert config.credentials == {"test1": "private-test-password"}
    assert "private-test-password" not in repr(config)
    assert "e2e_encrypt_login_password" in Harness(config)._registry.names()
