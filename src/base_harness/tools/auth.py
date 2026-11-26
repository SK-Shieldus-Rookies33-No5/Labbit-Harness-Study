"""실행용 인증정보를 모델·도구 인자와 분리해 보관한다.

공용 HTTP 도구의 session_id와 독립된 저장소다.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from http.cookiejar import Cookie
from http.cookies import SimpleCookie
from threading import RLock
from urllib.parse import urlsplit

import httpx

from base_harness.auth_contract import (
    OPERATOR_PHP_AUTH_CONTEXT_ID,
    AuthContextError,
    CapturedCookie,
    canonical_http_origin,
    validate_captured_cookies,
    validate_php_session_value,
)
from base_harness.redaction import is_sensitive_name

_FORBIDDEN = {"host", "content-length", "transfer-encoding", "connection"}
_SECRET = {"authorization", "proxy-authorization", "cookie", "x-api-key"}


@dataclass(slots=True)
class _AuthContext:
    origin: str
    headers: dict[str, str] = field(default_factory=dict, repr=False)
    cookies: httpx.Cookies = field(default_factory=httpx.Cookies, repr=False)
    principal_id: str = ""
    owned_object_ids: frozenset[str] | None = None
    delegated_object_ids: frozenset[str] | None = None
    browser_cookies_registered: bool = False


def _origin(url: str) -> str:
    return canonical_http_origin(url)


class AuthContextStore:
    """Harness 인스턴스가 소유하는 메모리 전용 인증 컨텍스트 저장소."""

    def __init__(self) -> None:
        self._lock = RLock()
        self._contexts: dict[str, _AuthContext] = {}

    def register(
        self,
        context_id: str,
        *,
        origin: str,
        headers: dict[str, str] | None = None,
        browser_cookies: tuple[CapturedCookie, ...] | None = None,
        principal_id: str = "",
        owned_object_ids: frozenset[str] | None = None,
        delegated_object_ids: frozenset[str] | None = None,
    ) -> None:
        if not context_id or context_id in self._contexts:
            raise AuthContextError("auth context id must be nonempty and unique")
        canonical = _origin(origin)
        if browser_cookies is not None:
            validate_captured_cookies(browser_cookies, canonical)
            if any(name.lower() == "cookie" for name in (headers or {})):
                raise AuthContextError("Cannot combine captured cookies with a Cookie header")
        normalized: dict[str, str] = {}
        cookies = httpx.Cookies()
        for name, value in (headers or {}).items():
            lowered = name.lower()
            if lowered in _FORBIDDEN:
                raise AuthContextError(f"forbidden auth context header: {name}")
            if lowered == "cookie":
                parsed = SimpleCookie()
                parsed.load(value)
                if not parsed:
                    raise AuthContextError("Invalid configured Cookie header")
                cookies.extract_cookies(
                    httpx.Response(
                        200,
                        request=httpx.Request("GET", canonical + "/"),
                        headers=[
                            ("Set-Cookie", f"{m.key}={m.coded_value}; Path=/")
                            for m in parsed.values()
                        ],
                    )
                )
            else:
                normalized[name] = value
        for captured in browser_cookies or ():
            rest: dict[str, str | None] = {}
            if captured.http_only:
                rest["HttpOnly"] = None
            if captured.same_site is not None:
                rest["SameSite"] = captured.same_site
            cookies.jar.set_cookie(
                Cookie(
                    version=0,
                    name=captured.name,
                    value=captured.value,
                    port=None,
                    port_specified=False,
                    domain=captured.domain,
                    domain_specified=False,
                    domain_initial_dot=False,
                    path=captured.path,
                    path_specified=True,
                    secure=captured.secure,
                    expires=captured.expires,
                    discard=captured.expires is None,
                    comment=None,
                    comment_url=None,
                    rest=rest,
                    rfc2109=False,
                )
            )
        if (owned_object_ids is None) != (delegated_object_ids is None):
            raise AuthContextError(
                "owned and delegated object inventories must both be provided or both omitted"
            )
        if urlsplit(origin).path not in {"", "/"} or "?" in origin or "#" in origin:
            raise AuthContextError("Expected a bare HTTP origin")
        with self._lock:
            if context_id in self._contexts:
                raise AuthContextError("Duplicate auth context")
            self._contexts[context_id] = _AuthContext(
                canonical,
                normalized,
                cookies,
                principal_id,
                frozenset(owned_object_ids) if owned_object_ids is not None else None,
                frozenset(delegated_object_ids) if delegated_object_ids is not None else None,
                browser_cookies is not None,
            )

    def exists(self, context_id: str) -> bool:
        return context_id in self._contexts

    def distinct(self, left: str, right: str) -> bool:
        a, b = self._get(left), self._get(right)

        def credentials(context):
            return (
                {k.lower(): v for k, v in context.headers.items() if is_sensitive_name(k)},
                {(c.name, c.domain, c.path, c.value) for c in context.cookies.jar},
            )

        return bool(
            a.principal_id
            and b.principal_id
            and a.principal_id != b.principal_id
            and credentials(a) != credentials(b)
        )

    def object_access(self, context_id: str, object_id: object) -> str:
        """신뢰된 객체 인벤토리 기준 ``owner``/``delegated``/``none``/``unknown``."""
        context = self._get(context_id)
        value = str(object_id)
        if value in (context.owned_object_ids or ()):
            return "owner"
        if value in (context.delegated_object_ids or ()):
            return "delegated"
        return "unknown" if context.delegated_object_ids is None else "none"

    def declare_owned_objects(self, context_id: str, object_ids: set[str]) -> None:
        """신뢰된 정상 응답에서 확인한 소유 객체를 실행 중 단조 증가 방식으로 등록한다."""
        with self._lock:
            context = self._get(context_id)
            context.owned_object_ids = (context.owned_object_ids or frozenset()) | frozenset(
                object_ids
            )

    def inventory_writer(self, context_id: str, url: str):
        """Bind operator confirmation to this particular registration and origin."""
        with self._lock:
            registration = self._get(context_id)
            if _origin(url) != registration.origin:
                raise AuthContextError("Inventory origin mismatch")

        def commit(ids: set[str]) -> None:
            with self._lock:
                if self._get(context_id) is not registration:
                    raise AuthContextError("Auth context registration changed")
                self.declare_owned_objects(context_id, ids)

        return commit

    def inject(self, context_id: str, url: str, headers: dict[str, str]) -> dict[str, str]:
        context = self._get(context_id)
        if _origin(url) != context.origin:
            raise AuthContextError("auth context origin does not match request origin")
        supplied = {name.lower() for name in headers}
        protected = {name.lower() for name in context.headers} | (
            {"cookie"} if context.cookies else set()
        )
        conflict = supplied & (protected | _SECRET | _FORBIDDEN)
        conflict.update(k for k in supplied if is_sensitive_name(k))
        if conflict:
            raise AuthContextError(
                "request must not override auth context headers: " + ", ".join(sorted(conflict))
            )
        merged = dict(context.headers)
        merged.update(headers)
        with self._lock:
            request = httpx.Request("GET", url)
            context.cookies.set_cookie_header(request)
            if "Cookie" in request.headers:
                merged["Cookie"] = request.headers["Cookie"]
        return merged

    def browser_cookies(self, context_id: str, url: str) -> tuple[CapturedCookie, ...]:
        """Return target-origin browser cookies; the browser enforces each path."""
        context = self._get(context_id)
        if _origin(url) != context.origin:
            raise AuthContextError("auth context origin does not match request origin")
        if not context.browser_cookies_registered:
            return ()
        host = urlsplit(context.origin).hostname
        if host is None:
            raise AuthContextError("Invalid auth context origin")
        result: list[CapturedCookie] = []
        with self._lock:
            for stored in context.cookies.jar:
                if stored.is_expired() or (
                    stored.secure and urlsplit(context.origin).scheme != "https"
                ):
                    continue
                same_site: str | None = None
                http_only = False
                for name, value in stored._rest.items():
                    if name.lower() == "httponly":
                        http_only = True
                    elif name.lower() == "samesite" and isinstance(value, str):
                        same_site = value.capitalize()
                result.append(
                    CapturedCookie(
                        name=stored.name,
                        value=stored.value,
                        domain=host,
                        path=stored.path,
                        secure=stored.secure,
                        expires=stored.expires,
                        http_only=http_only,
                        same_site=same_site,
                    )
                )
        if result:
            validate_captured_cookies(tuple(result), context.origin)
        return tuple(result)

    def update_cookies(self, context_id: str, url: str, response: httpx.Response) -> None:
        with self._lock:
            context = self._get(context_id)
            if _origin(url) != context.origin or response.request.url != httpx.URL(url):
                raise AuthContextError("Response origin or request URL mismatch")
            context.cookies.extract_cookies(response)

    def metadata(self, context_id: str) -> dict[str, object]:
        context = self._get(context_id)
        return {
            "id": context_id,
            "origin": context.origin,
            "header_names": sorted(name.lower() for name in context.headers),
            "cookie_names": sorted(context.cookies),
            "principal_declared": bool(context.principal_id),
            "authorization_inventory_declared": context.delegated_object_ids is not None,
        }

    def clear(self) -> None:
        with self._lock:
            self._contexts.clear()

    def _get(self, context_id: str) -> _AuthContext:
        try:
            return self._contexts[context_id]
        except KeyError as exc:
            raise AuthContextError(f"unknown auth context: {context_id}") from exc


__all__ = (
    "OPERATOR_PHP_AUTH_CONTEXT_ID",
    "AuthContextError",
    "CapturedCookie",
    "AuthContextStore",
    "canonical_http_origin",
    "validate_captured_cookies",
    "validate_php_session_value",
)
