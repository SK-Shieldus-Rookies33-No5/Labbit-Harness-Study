"""HTTP Basic 및 OpenAPI Schema 기반 JSON 로그인을 안전하게 자동 구성한다."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit
from uuid import uuid4

import httpx

OPENAPI_PATHS = ("/openapi.json", "/swagger.json", "/v3/api-docs", "/api-docs")
LOGIN_WORD = re.compile(
    r"(?:^|/)(?:auth/)?(?:login|signin|sign-in|session|authenticate)(?:/|$)",
    re.I,
)
EXCLUDED_WORD = re.compile(r"logout|signout|refresh|revoke|register|signup", re.I)
USER_FIELDS = ("userId", "loginId", "username", "email", "account", "memberId")
PASSWORD_FIELDS = ("password", "passcode")
AUTO_FIELDS = {"deviceId": lambda: str(uuid4())}


class APILoginError(RuntimeError):
    """발견한 Basic/JSON 로그인 계약으로 인증을 완료하지 못함."""


@dataclass(frozen=True, slots=True)
class _JSONContract:
    url: str
    user_field: str
    password_field: str
    automatic_fields: tuple[str, ...]


def basic_auth_login(
    client: httpx.Client, *, origin: str, login_id: str, password: str
) -> dict[str, str] | None:
    """서버가 명시적으로 Basic Challenge를 보낸 경우에만 자격증명을 전송한다."""
    try:
        probe = client.get(origin + "/")
    except httpx.HTTPError:
        return None
    challenge = probe.headers.get("www-authenticate", "")
    if probe.status_code != 401 or not challenge.lower().startswith("basic"):
        return None
    encoded = base64.b64encode(f"{login_id}:{password}".encode()).decode()
    headers = {"Authorization": f"Basic {encoded}"}
    try:
        verified = client.get(origin + "/", headers=headers)
    except httpx.HTTPError as exc:
        raise APILoginError(f"HTTP Basic 로그인 연결 실패: {type(exc).__name__}") from exc
    if verified.status_code in {401, 403}:
        raise APILoginError(f"HTTP Basic 로그인 거부: HTTP {verified.status_code}")
    if verified.status_code >= 400:
        raise APILoginError(f"HTTP Basic 로그인 확인 실패: HTTP {verified.status_code}")
    return headers


def openapi_json_login(
    client: httpx.Client, *, origin: str, login_id: str, password: str
) -> dict[str, str] | None:
    """OpenAPI가 정확히 선언한 문자열 ID/비밀번호 Schema에 한해 한 번 로그인한다."""
    contract = _discover_openapi_contract(client, origin)
    if contract is None:
        return None
    body: dict[str, str] = {
        contract.user_field: login_id,
        contract.password_field: password,
    }
    for field in contract.automatic_fields:
        body[field] = AUTO_FIELDS[field]()
    try:
        response = client.post(contract.url, json=body)
    except httpx.HTTPError as exc:
        raise APILoginError(f"OpenAPI JSON 로그인 연결 실패: {type(exc).__name__}") from exc
    if response.status_code in {401, 403}:
        raise APILoginError(f"OpenAPI JSON 로그인 거부: HTTP {response.status_code}")
    if not response.is_success:
        raise APILoginError(f"OpenAPI JSON 로그인 실패: HTTP {response.status_code}")
    try:
        document = response.json()
    except ValueError:
        document = None
    token = _find_access_token(document)
    if token:
        return {"Authorization": f"Bearer {token}"}
    cookies = [f"{cookie.name}={cookie.value}" for cookie in client.cookies.jar]
    if cookies:
        return {"Cookie": "; ".join(cookies)}
    raise APILoginError("OpenAPI JSON 로그인 성공 응답에 Token 또는 세션 Cookie가 없습니다.")


def diagnose_login(client: httpx.Client, origin: str) -> str:
    """자격증명을 재전송하지 않고 Frontend 표식으로 미지원 이유를 설명한다."""
    texts: list[str] = []
    for path in ("/", "/login", "/signin"):
        try:
            response = client.get(origin + path)
        except httpx.HTTPError:
            continue
        texts.append(response.text[:500_000].lower())
    text = "\n".join(texts)
    markers = (
        ("captcha", "CAPTCHA"),
        ("webauthn", "WebAuthn/Passkey"),
        ("openid", "OpenID Connect"),
        ("oauth", "OAuth"),
        ("saml", "SAML SSO"),
        ("mfa", "MFA"),
        ("otp", "OTP"),
        ("certificate", "인증서 로그인"),
    )
    found = [label for marker, label in markers if marker in text]
    if found:
        return "페이지에서 감지된 추가 인증 요소: " + ", ".join(found)
    return "로그인 요청 Schema 또는 세션 발급 규격을 공개 HTML/OpenAPI에서 확정하지 못함"


def _discover_openapi_contract(client: httpx.Client, origin: str) -> _JSONContract | None:
    found: list[tuple[int, _JSONContract]] = []
    for spec_path in OPENAPI_PATHS:
        try:
            response = client.get(origin + spec_path)
            document = response.json()
        except (httpx.HTTPError, ValueError):
            continue
        if not response.is_success or not isinstance(document, dict):
            continue
        paths = document.get("paths")
        if not isinstance(paths, dict):
            continue
        for path, path_item in paths.items():
            if (
                not isinstance(path, str)
                or not isinstance(path_item, dict)
                or not LOGIN_WORD.search(path)
                or EXCLUDED_WORD.search(path)
            ):
                continue
            operation = path_item.get("post")
            if not isinstance(operation, dict):
                continue
            schema = _request_schema(document, operation)
            contract = _schema_contract(origin, path, schema)
            if contract:
                score = 2 if path.rstrip("/").endswith(("/login", "/signin")) else 1
                found.append((score, contract))
    if not found:
        return None
    return max(found, key=lambda item: item[0])[1]


def _request_schema(document: dict[str, Any], operation: dict[str, Any]) -> dict[str, Any]:
    request_body = operation.get("requestBody")
    if not isinstance(request_body, dict):
        return {}
    content = request_body.get("content")
    if not isinstance(content, dict):
        return {}
    media = content.get("application/json")
    if not isinstance(media, dict):
        return {}
    schema = media.get("schema")
    return _resolve_schema(document, schema)


def _resolve_schema(document: dict[str, Any], schema: Any) -> dict[str, Any]:
    if not isinstance(schema, dict):
        return {}
    reference = schema.get("$ref")
    if not isinstance(reference, str) or not reference.startswith("#/"):
        return schema
    current: Any = document
    for raw in reference[2:].split("/"):
        token = raw.replace("~1", "/").replace("~0", "~")
        if not isinstance(current, dict) or token not in current:
            return {}
        current = current[token]
    return current if isinstance(current, dict) else {}


def _schema_contract(origin: str, path: str, schema: dict[str, Any]) -> _JSONContract | None:
    properties = schema.get("properties")
    if not isinstance(properties, dict):
        return None
    user_field = next((name for name in USER_FIELDS if _string_property(properties, name)), "")
    password_field = next(
        (name for name in PASSWORD_FIELDS if _string_property(properties, name)), ""
    )
    if not user_field or not password_field:
        return None
    required = schema.get("required", [])
    if not isinstance(required, list) or not all(isinstance(item, str) for item in required):
        return None
    extras = set(required) - {user_field, password_field}
    if not extras <= AUTO_FIELDS.keys():
        return None
    url = urljoin(origin + "/", path)
    if not _same_origin(url, origin):
        return None
    return _JSONContract(url, user_field, password_field, tuple(sorted(extras)))


def _string_property(properties: dict[str, Any], name: str) -> bool:
    value = properties.get(name)
    return isinstance(value, dict) and value.get("type", "string") == "string"


def _find_access_token(document: Any, depth: int = 0) -> str:
    if depth > 4:
        return ""
    if isinstance(document, dict):
        for name in ("accessToken", "access_token", "token"):
            value = document.get(name)
            if isinstance(value, str) and value:
                return value
        for value in document.values():
            found = _find_access_token(value, depth + 1)
            if found:
                return found
    return ""


def _same_origin(url: str, origin: str) -> bool:
    left, right = urlsplit(url), urlsplit(origin)
    return (left.scheme, left.netloc) == (right.scheme, right.netloc)
