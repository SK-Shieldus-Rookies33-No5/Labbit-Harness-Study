"""공개 Frontend 계약에서 RSA-OAEP/AES-GCM 비밀번호 로그인 규격을 발견한다."""

from __future__ import annotations

import base64
import json
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlsplit
from uuid import uuid4

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_PATH = re.compile(r"[\"'`](/[^\"'`]{0,160}e2e-keys[^\"'`]*)[\"'`]", re.I)
LOGIN_PATH = re.compile(
    r"[\"'`](/[^\"'`]{0,120}(?:login|signin)[^\"'`]{0,80}password[^\"'`]*)[\"'`]",
    re.I,
)
MAX_BUNDLE_BYTES = 3_000_000


class E2ELoginError(RuntimeError):
    """발견한 암호화 로그인 계약이 잘못됐거나 인증이 실패함."""


@dataclass(frozen=True, slots=True)
class _Contract:
    key_url: str
    login_url: str
    login_path: str
    user_field: str


class _Scripts(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.items: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if tag == "script" and values.get("src"):
            self.items.append(str(values["src"]))


def encrypted_json_login(
    client: httpx.Client,
    *,
    origin: str,
    login_id: str,
    password: str,
) -> dict[str, str] | None:
    """지원 계약이 없으면 None, 발견 후 실패하면 명시적인 오류를 반환한다."""
    contract = _discover_contract(client, origin)
    if contract is None:
        return None
    key = _active_key(client, contract.key_url)
    envelope = _encrypt_password(password, key, f"POST {contract.login_path}")
    body = {
        contract.user_field: login_id,
        "password": envelope,
        "deviceId": str(uuid4()),
    }
    try:
        response = client.post(contract.login_url, json=body)
    except httpx.HTTPError as exc:
        raise E2ELoginError(f"암호화 JSON 로그인 연결 실패: {type(exc).__name__}") from exc
    try:
        document = response.json()
    except ValueError as exc:
        raise E2ELoginError(
            f"암호화 JSON 로그인 실패: HTTP {response.status_code}, JSON 응답 아님"
        ) from exc
    if not response.is_success:
        code = document.get("code", "") if isinstance(document, dict) else ""
        suffix = f" ({code})" if isinstance(code, str) and code else ""
        raise E2ELoginError(f"암호화 JSON 로그인 실패: HTTP {response.status_code}{suffix}")
    token = _token(document)
    if token:
        return {"Authorization": f"Bearer {token}"}
    cookies = [f"{cookie.name}={cookie.value}" for cookie in client.cookies.jar]
    if cookies:
        return {"Cookie": "; ".join(cookies)}
    raise E2ELoginError("암호화 JSON 로그인 응답에 Token 또는 세션 Cookie가 없습니다.")


def _discover_contract(client: httpx.Client, origin: str) -> _Contract | None:
    bundle = _frontend_bundle(client, origin)
    key_paths = list(dict.fromkeys(KEY_PATH.findall(bundle)))
    login_paths = list(dict.fromkeys(LOGIN_PATH.findall(bundle)))
    if not key_paths:
        key_paths = ["/security/e2e-keys"]
    if not login_paths:
        login_paths = ["/auth/login/password"]
    for key_path in key_paths[:5]:
        key_url = urljoin(origin + "/", key_path)
        if not _same_origin(key_url, origin):
            continue
        try:
            response = client.get(key_url)
            document = response.json()
        except (httpx.HTTPError, ValueError):
            continue
        if not response.is_success or not _has_encryption_key(document):
            continue
        login_path = next(
            (path for path in login_paths if "password" in path.lower()),
            "/auth/login/password",
        )
        login_url = urljoin(origin + "/", login_path)
        if not _same_origin(login_url, origin):
            continue
        return _Contract(
            key_url=key_url,
            login_url=login_url,
            login_path=urlsplit(login_url).path,
            user_field=_user_field(bundle),
        )
    return None


def _frontend_bundle(client: httpx.Client, origin: str) -> str:
    try:
        response = client.get(origin + "/")
    except httpx.HTTPError:
        return ""
    parser = _Scripts()
    parser.feed(response.text)
    chunks: list[str] = []
    remaining = MAX_BUNDLE_BYTES
    for raw in parser.items[:10]:
        url = urljoin(str(response.url), raw)
        if not _same_origin(url, origin) or remaining <= 0:
            continue
        try:
            script = client.get(url)
        except httpx.HTTPError:
            continue
        data = script.content[:remaining]
        remaining -= len(data)
        chunks.append(data.decode(script.encoding or "utf-8", errors="replace"))
    return "\n".join(chunks)


def _user_field(bundle: str) -> str:
    patterns = (
        (r"loginPassword.{0,500}?userId", "userId"),
        (r"loginPassword.{0,500}?loginId", "loginId"),
        (r"loginPassword.{0,500}?username", "username"),
    )
    return next(
        (field for pattern, field in patterns if re.search(pattern, bundle, re.I)),
        "userId",
    )


def _has_encryption_key(document: Any) -> bool:
    keys = document.get("keys") if isinstance(document, dict) else None
    return isinstance(keys, list) and any(
        isinstance(item, dict)
        and isinstance(item.get("keyId"), str)
        and isinstance(item.get("publicKey"), str)
        for item in keys
    )


def _active_key(client: httpx.Client, url: str) -> dict[str, str]:
    try:
        response = client.get(url)
        document = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise E2ELoginError("암호화 공개키를 다시 가져오지 못했습니다.") from exc
    keys = document.get("keys") if response.is_success and isinstance(document, dict) else None
    if not isinstance(keys, list):
        raise E2ELoginError("암호화 공개키 응답 형식이 올바르지 않습니다.")
    threshold = datetime.now(UTC) + timedelta(seconds=30)
    for item in keys:
        if not isinstance(item, dict) or item.get("status") != "ACTIVE":
            continue
        try:
            expires = datetime.fromisoformat(str(item["expiresAt"]).replace("Z", "+00:00"))
        except (KeyError, TypeError, ValueError):
            continue
        if expires > threshold and all(
            isinstance(item.get(name), str) and item[name]
            for name in ("keyId", "publicKey")
        ):
            return {"keyId": item["keyId"], "publicKey": item["publicKey"]}
    raise E2ELoginError("사용 가능한 ACTIVE 암호화 공개키가 없습니다.")


def _encrypt_password(password: str, key: dict[str, str], operation: str) -> dict[str, str]:
    aes_key = bytearray(os.urandom(32))
    plaintext = bytearray(
        json.dumps(
            {
                "v": password,
                "nonce": str(uuid4()),
                "ts": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            },
            separators=(",", ":"),
        ).encode()
    )
    iv = os.urandom(12)
    try:
        aad = f"{key['keyId']}|{operation}|password".encode()
        combined = AESGCM(bytes(aes_key)).encrypt(iv, bytes(plaintext), aad)
        public_key = serialization.load_der_public_key(_decode_base64(key["publicKey"]))
        if not isinstance(public_key, rsa.RSAPublicKey):
            raise ValueError("public key is not RSA")
        encrypted_key = public_key.encrypt(
            bytes(aes_key),
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        return {
            "keyId": key["keyId"],
            "encryptedKey": base64.b64encode(encrypted_key).decode(),
            "iv": base64.b64encode(iv).decode(),
            "ciphertext": base64.b64encode(combined[:-16]).decode(),
            "tag": base64.b64encode(combined[-16:]).decode(),
        }
    except (TypeError, ValueError) as exc:
        raise E2ELoginError("암호화 공개키 또는 비밀번호 Envelope 생성에 실패했습니다.") from exc
    finally:
        aes_key[:] = b"\0" * len(aes_key)
        plaintext[:] = b"\0" * len(plaintext)


def _decode_base64(value: str) -> bytes:
    normalized = value.replace("-", "+").replace("_", "/")
    normalized += "=" * (-len(normalized) % 4)
    return base64.b64decode(normalized, validate=True)


def _token(document: Any) -> str:
    if not isinstance(document, dict):
        return ""
    for name in ("accessToken", "access_token", "token"):
        value = document.get(name)
        if isinstance(value, str) and value:
            return value
    return ""


def _same_origin(url: str, origin: str) -> bool:
    left, right = urlsplit(url), urlsplit(origin)
    return (left.scheme, left.netloc) == (right.scheme, right.netloc)
