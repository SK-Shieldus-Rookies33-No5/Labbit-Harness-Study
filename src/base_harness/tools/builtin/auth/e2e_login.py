"""Labbit password-login E2E envelope, using a private credential reference."""

from __future__ import annotations

import base64
import json
import secrets
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit
from uuid import uuid4

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from base_harness.config import normalize_origin_from_url
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec


def _decode_public_key(value: str) -> rsa.RSAPublicKey:
    encoded = value.replace("-", "+").replace("_", "/")
    encoded += "=" * (-len(encoded) % 4)
    key = serialization.load_der_public_key(base64.b64decode(encoded, validate=True))
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise ValueError("unsupported public key")
    return key


def e2e_encrypt_login_password_tool(
    store: TransactionStore,
    credentials: Mapping[str, str],
    credential_origins: Mapping[str, str | None] | None = None,
) -> ToolSpec:
    """Encrypt a configured password; the model supplies only its nonsecret credential ID.

    `credential_origins` maps a credential ID to its normalized operator origin
    (`HARNESS_CREDENTIAL_<ID>_ORIGIN`). A credential with an origin is used only for a login
    URL of exactly that origin, even when another host of the run is in scope; an ID without
    an origin (None or absent) stays unbound, as before.
    """
    origins = dict(credential_origins or {})

    def handler(args: dict, context: ToolContext) -> ToolOutput:
        password = credentials.get(args["credential_id"])
        if not password:
            return ToolOutput("Unknown credential ID", is_error=True)
        bound_origin = origins.get(args["credential_id"])
        if bound_origin is not None and (
            normalize_origin_from_url(str(args["login_url"])) != bound_origin
        ):
            # Checked at use: the job-start scope filter admits every allowed host.
            return ToolOutput("Credential is not bound to this login origin", is_error=True)
        login = urlsplit(args["login_url"])
        if (
            login.path != "/auth/login/password"
            or login.query
            or login.fragment
            or login.username
            or login.password
        ):
            return ToolOutput("Expected the password-login URL", is_error=True)
        call_id = args["key_call_id"]
        if call_id not in context.evidence_ids:
            return ToolOutput("Use a successful key response from this worker", is_error=True)
        record = store.get(context.run_id, call_id)
        if record is None:
            return ToolOutput("Key response not found", is_error=True)
        request = record.get("request") or {}
        key_url = urlsplit(str(request.get("url", "")))
        response = record.get("response") or {}
        body = response.get("body") or {}
        if (
            request.get("method") != "GET"
            or key_url.scheme != login.scheme
            or key_url.netloc != login.netloc
            or key_url.path != "/security/e2e-keys"
            or key_url.query
            or key_url.fragment
            or response.get("status") != 200
            or body.get("state") != "captured"
            or body.get("truncated") is not False
            or not isinstance(body.get("text"), str)
        ):
            return ToolOutput("Expected a complete same-origin E2E key response", is_error=True)
        try:
            document = json.loads(body["text"])
            keys = document["keys"]
            now = datetime.now(UTC)
            selected = next(
                key
                for key in keys
                if key["status"] == "ACTIVE"
                and datetime.fromisoformat(key["expiresAt"].replace("Z", "+00:00"))
                > now + timedelta(seconds=30)
            )
            key_id = selected["keyId"]
            if not isinstance(key_id, str) or not 0 < len(key_id) <= 128:
                raise ValueError("invalid key ID")
            public_key = _decode_public_key(selected["publicKey"])
            cek = secrets.token_bytes(32)
            iv = secrets.token_bytes(12)
            plain = json.dumps(
                {"v": password, "nonce": str(uuid4()), "ts": now.isoformat()},
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode()
            aad = f"{key_id}|POST /auth/login/password|password".encode()
            sealed = AESGCM(cek).encrypt(iv, plain, aad)
            wrapped = public_key.encrypt(
                cek,
                padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                             algorithm=hashes.SHA256(), label=None),
            )
            envelope = {
                "keyId": key_id,
                "encryptedKey": base64.b64encode(wrapped).decode(),
                "iv": base64.b64encode(iv).decode(),
                "ciphertext": base64.b64encode(sealed[:-16]).decode(),
                "tag": base64.b64encode(sealed[-16:]).decode(),
            }
        except (KeyError, TypeError, ValueError, StopIteration, OverflowError):
            return ToolOutput("Invalid or expired E2E key response", is_error=True)
        return ToolOutput(json.dumps(envelope, ensure_ascii=False))

    return ToolSpec(
        name="e2e_encrypt_login_password",
        description=(
            "Create a Labbit E2E password envelope for POST /auth/login/password. "
            "Use a configured credential ID and a successful GET /security/e2e-keys call "
            "from this worker. Never pass a raw password. The result is an encrypted "
            "password object for the password field of a separately approved http_send call. "
            "Use a fresh envelope for each login attempt."
        ),
        parameters={
            "type": "object",
            "properties": {
                "credential_id": {"type": "string", "minLength": 1},
                "key_call_id": {"type": "string", "minLength": 1},
                "login_url": {"type": "string", "format": "uri"},
            },
            "required": ["credential_id", "key_call_id", "login_url"],
            "additionalProperties": False,
        },
        handler=handler,
        url_params=("login_url",),
    )
