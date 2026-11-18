"""실행용 인증정보를 모델·도구 인자와 분리해 보관한다.

모델은 ``auth_context_id``만 사용한다. 실제 Authorization/Cookie 값은 HTTP 도구가
요청 직전에 주입하고, 트랜잭션 내보내기에서는 기존 마스킹 규칙으로 제거한다.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from urllib.parse import urlsplit

import httpx

_FORBIDDEN = {"host", "content-length", "transfer-encoding", "connection"}
_SECRET = {"authorization", "proxy-authorization", "cookie", "x-api-key"}


class AuthContextError(ValueError):
    """존재하지 않거나 범위를 벗어난 인증 컨텍스트."""


@dataclass(slots=True)
class _AuthContext:
    origin: str
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    principal_id: str = ""
    owned_object_ids: frozenset[str] | None = None
    delegated_object_ids: frozenset[str] | None = None


def _origin(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise AuthContextError("auth context origin must be an absolute HTTP(S) URL")
    port = parts.port
    default = (parts.scheme == "http" and port in {None, 80}) or (
        parts.scheme == "https" and port in {None, 443}
    )
    authority = parts.hostname if default else f"{parts.hostname}:{port}"
    return f"{parts.scheme}://{authority}"


class AuthContextStore:
    """Harness 인스턴스가 소유하는 메모리 전용 인증 컨텍스트 저장소."""

    def __init__(self) -> None:
        self._contexts: dict[str, _AuthContext] = {}

    def register(
        self,
        context_id: str,
        *,
        origin: str,
        headers: dict[str, str] | None = None,
        principal_id: str = "",
        owned_object_ids: frozenset[str] | None = None,
        delegated_object_ids: frozenset[str] | None = None,
    ) -> None:
        if not context_id or context_id in self._contexts:
            raise AuthContextError("auth context id must be nonempty and unique")
        normalized: dict[str, str] = {}
        cookies: dict[str, str] = {}
        for name, value in (headers or {}).items():
            lowered = name.lower()
            if lowered in _FORBIDDEN:
                raise AuthContextError(f"forbidden auth context header: {name}")
            if lowered == "cookie":
                parsed = SimpleCookie()
                parsed.load(value)
                cookies.update({key: morsel.value for key, morsel in parsed.items()})
            else:
                normalized[name] = value
        if (owned_object_ids is None) != (delegated_object_ids is None):
            raise AuthContextError(
                "owned and delegated object inventories must both be provided or both omitted"
            )
        self._contexts[context_id] = _AuthContext(
            _origin(origin),
            normalized,
            cookies,
            principal_id,
            frozenset(owned_object_ids) if owned_object_ids is not None else None,
            frozenset(delegated_object_ids) if delegated_object_ids is not None else None,
        )

    def exists(self, context_id: str) -> bool:
        return context_id in self._contexts

    def distinct(self, left: str, right: str) -> bool:
        a, b = self._get(left), self._get(right)
        credentials_differ = (a.headers, a.cookies) != (b.headers, b.cookies)
        principals_differ = (
            not a.principal_id
            or not b.principal_id
            or a.principal_id != b.principal_id
        )
        return credentials_differ and principals_differ

    def object_access(self, context_id: str, object_id: object) -> str:
        """신뢰된 객체 인벤토리 기준 ``owner``/``delegated``/``none``/``unknown``."""
        context = self._get(context_id)
        if context.owned_object_ids is None or context.delegated_object_ids is None:
            return "unknown"
        value = str(object_id)
        if value in context.owned_object_ids:
            return "owner"
        if value in context.delegated_object_ids:
            return "delegated"
        return "none"

    def declare_owned_objects(self, context_id: str, object_ids: set[str]) -> None:
        """신뢰된 정상 응답에서 확인한 소유 객체를 실행 중 단조 증가 방식으로 등록한다."""
        context = self._get(context_id)
        normalized = frozenset(str(item) for item in object_ids if str(item))
        current_owned = context.owned_object_ids or frozenset()
        current_delegated = context.delegated_object_ids or frozenset()
        context.owned_object_ids = current_owned | normalized
        context.delegated_object_ids = current_delegated

    def inject(self, context_id: str, url: str, headers: dict[str, str]) -> dict[str, str]:
        context = self._get(context_id)
        if _origin(url) != context.origin:
            raise AuthContextError("auth context origin does not match request origin")
        supplied = {name.lower() for name in headers}
        protected = {name.lower() for name in context.headers} | (
            {"cookie"} if context.cookies else set()
        )
        conflict = supplied & (protected | _SECRET)
        if conflict:
            raise AuthContextError(
                "request must not override auth context headers: " + ", ".join(sorted(conflict))
            )
        merged = dict(context.headers)
        merged.update(headers)
        if context.cookies:
            cookie = SimpleCookie()
            for name, value in context.cookies.items():
                cookie[name] = value
            merged["Cookie"] = "; ".join(morsel.OutputString() for morsel in cookie.values())
        return merged

    def update_cookies(self, context_id: str, url: str, response: httpx.Response) -> None:
        context = self._get(context_id)
        if _origin(url) != context.origin:
            raise AuthContextError("auth context origin does not match response origin")
        for value in response.headers.get_list("set-cookie"):
            parsed = SimpleCookie()
            parsed.load(value)
            for name, morsel in parsed.items():
                if morsel["max-age"] == "0" or not morsel.value:
                    context.cookies.pop(name, None)
                else:
                    context.cookies[name] = morsel.value

    def metadata(self, context_id: str) -> dict[str, object]:
        context = self._get(context_id)
        return {
            "id": context_id,
            "origin": context.origin,
            "header_names": sorted(name.lower() for name in context.headers),
            "cookie_names": sorted(context.cookies),
            "principal_declared": bool(context.principal_id),
            "authorization_inventory_declared": context.owned_object_ids is not None,
        }

    def clear(self) -> None:
        self._contexts.clear()

    def _get(self, context_id: str) -> _AuthContext:
        try:
            return self._contexts[context_id]
        except KeyError as exc:
            raise AuthContextError(f"unknown auth context: {context_id}") from exc
