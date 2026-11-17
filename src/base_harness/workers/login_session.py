"""아이디·비밀번호로 세션을 만들되 비밀값을 로그·보고서로 내보내지 않는다."""

from __future__ import annotations

import re
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from .api_login import (
    APILoginError,
    basic_auth_login,
    diagnose_login,
    openapi_json_login,
)
from .e2e_login import E2ELoginError, encrypted_json_login


class PasswordLoginError(RuntimeError):
    """지원 가능한 로그인 규격을 발견하지 못했거나 인증이 실패함."""


@dataclass(frozen=True, slots=True)
class PasswordSession:
    headers: dict[str, str]
    adapter: str = "html_form"


class _Forms(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.forms: list[dict[str, Any]] = []
        self._current: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if tag == "form":
            self._current = {
                "action": values.get("action") or "",
                "method": (values.get("method") or "POST").upper(),
                "inputs": [],
            }
        elif tag == "input" and self._current is not None and values.get("name"):
            self._current["inputs"].append(
                {
                    "name": values["name"],
                    "type": (values.get("type") or "text").lower(),
                    "value": values.get("value") or "",
                }
            )

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._current is not None:
            self.forms.append(self._current)
            self._current = None


def password_login(
    *,
    origin: str,
    login_id: str,
    password: str,
    start_url: str = "",
    timeout_s: float = 20.0,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, str]:
    """HTML Form 또는 공개 계약 기반 암호화 JSON 로그인을 자동 처리한다."""
    return password_login_session(
        origin=origin,
        login_id=login_id,
        password=password,
        start_url=start_url,
        timeout_s=timeout_s,
        transport=transport,
    ).headers


def password_login_session(
    *,
    origin: str,
    login_id: str,
    password: str,
    start_url: str = "",
    timeout_s: float = 20.0,
    transport: httpx.BaseTransport | None = None,
) -> PasswordSession:
    """인증 Header와 사용한 로그인 어댑터를 함께 반환한다."""
    if not login_id or not password:
        raise PasswordLoginError("아이디와 비밀번호가 모두 필요합니다.")
    origin = origin.rstrip("/")
    with httpx.Client(
        timeout=timeout_s,
        follow_redirects=False,
        transport=transport,
        headers={"Accept": "text/html,application/json"},
    ) as client:
        try:
            basic_headers = basic_auth_login(
                client,
                origin=origin,
                login_id=login_id,
                password=password,
            )
        except APILoginError as exc:
            raise PasswordLoginError(str(exc)) from exc
        if basic_headers:
            return PasswordSession(basic_headers, "http_basic")

        candidates = tuple(
            dict.fromkeys(
                item
                for item in (
                    start_url,
                    origin + "/",
                    origin + "/login",
                    origin + "/signin",
                )
                if item and _same_origin(item, origin)
            )
        )
        for page in candidates:
            try:
                response = client.get(page)
            except httpx.HTTPError:
                continue
            parser = _Forms()
            parser.feed(response.text)
            for form in parser.forms:
                password_input = next(
                    (item for item in form["inputs"] if item["type"] == "password"),
                    None,
                )
                if password_input is None:
                    continue
                user_input = next(
                    (
                        item
                        for item in form["inputs"]
                        if item["type"] in {"text", "email"}
                        and re.search(r"user|login|email|account|member|id", item["name"], re.I)
                    ),
                    None,
                )
                if user_input is None:
                    continue
                data = {
                    item["name"]: item["value"]
                    for item in form["inputs"]
                    if item["type"] in {"hidden", "submit"} and item["value"]
                }
                data[user_input["name"]] = login_id
                data[password_input["name"]] = password
                action = urljoin(str(response.url), form["action"] or str(response.url))
                if not _same_origin(action, origin):
                    continue
                try:
                    login = client.request(form["method"], action, data=data)
                except httpx.HTTPError:
                    continue
                headers = _session_headers(client, login)
                if login.status_code < 400 and headers:
                    return PasswordSession(headers)
        try:
            json_headers = openapi_json_login(
                client,
                origin=origin,
                login_id=login_id,
                password=password,
            )
        except APILoginError as exc:
            raise PasswordLoginError(str(exc)) from exc
        if json_headers:
            return PasswordSession(json_headers, "openapi_json")
        try:
            encrypted_headers = encrypted_json_login(
                client,
                origin=origin,
                login_id=login_id,
                password=password,
            )
        except E2ELoginError as exc:
            raise PasswordLoginError(str(exc)) from exc
        if encrypted_headers:
            return PasswordSession(encrypted_headers, "e2e_envelope_json")
        diagnostic = diagnose_login(client, origin)
        raise PasswordLoginError(
            "지원되는 HTML Form 또는 공개키 기반 암호화 JSON 로그인을 찾지 못했습니다. "
            f"{diagnostic}. MFA·CAPTCHA·SSO는 사용자 상호작용 또는 준비된 세션이 필요합니다."
        )


def _session_headers(client: httpx.Client, response: httpx.Response) -> dict[str, str]:
    try:
        document = response.json()
    except ValueError:
        document = None
    if isinstance(document, dict):
        token = next(
            (
                document.get(name)
                for name in ("accessToken", "access_token", "token")
                if isinstance(document.get(name), str) and document[name]
            ),
            "",
        )
        if token:
            return {"Authorization": f"Bearer {token}"}
    cookies = [f"{cookie.name}={cookie.value}" for cookie in client.cookies.jar]
    return {"Cookie": "; ".join(cookies)} if cookies else {}


def _same_origin(url: str, origin: str) -> bool:
    left, right = urlsplit(url), urlsplit(origin)
    return (left.scheme, left.netloc) == (right.scheme, right.netloc)
