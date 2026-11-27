"""실행용 인증정보를 모델·도구 인자와 분리해 보관한다.

공용 HTTP 도구의 session_id와 독립된 저장소다.
"""

from __future__ import annotations

import hmac
import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from secrets import token_bytes
from threading import RLock
from urllib.parse import urlsplit

import httpx

from base_harness.auth_contract import (
    OPERATOR_PHP_AUTH_CONTEXT_ID,
    AuthContextError,
    canonical_http_origin,
    validate_php_session_value,
)
from base_harness.redaction import is_sensitive_name

_FORBIDDEN = {"host", "content-length", "transfer-encoding", "connection"}
_SECRET = {"authorization", "proxy-authorization", "cookie", "x-api-key"}
# These routes are identity endpoints, never object or user-supplied echo routes.
_IDENTITY_FIELDS = {"/api/users/me": "id"}


def _credential_values(headers: dict[str, str], cookies: httpx.Cookies) -> tuple[str, ...]:
    values: list[str] = []
    for name, value in headers.items():
        if name.lower() not in _SECRET and not is_sensitive_name(name):
            continue
        values.append(value)
        if value.lower().startswith(("bearer ", "basic ")):
            values.append(value.partition(" ")[2].strip())
    values.extend(cookie.value for cookie in cookies.jar)
    return tuple(dict.fromkeys(value for value in values if value))


@dataclass(slots=True)
class _AuthContext:
    origin: str
    headers: dict[str, str] = field(default_factory=dict, repr=False)
    cookies: httpx.Cookies = field(default_factory=httpx.Cookies, repr=False)
    principal_id: str = ""
    owned_object_ids: frozenset[str] | None = None
    delegated_object_ids: frozenset[str] | None = None
    observed_principal_id: str = ""
    run_id: str = ""
    account_id: str = ""
    verified_until: float = 0.0
    invalidated: bool = False
    revalidation_pending: bool = False
    identity_attempts: int = 0
    identity_proof_id: str = ""
    identity_reserved_at: float = 0.0
    identity_ready: bool = False


def _origin(url: str) -> str:
    return canonical_http_origin(url)


class AuthContextStore:
    """Harness 인스턴스가 소유하는 메모리 전용 인증 컨텍스트 저장소."""

    def __init__(
        self, *, secret_observer: Callable[[tuple[str, ...]], None] | None = None
    ) -> None:
        self._lock = RLock()
        self._contexts: dict[str, _AuthContext] = {}
        self._secret_observer = secret_observer
        self._snapshot_key = token_bytes(32)
        self._account_contexts: dict[tuple[str, str, str], str] = {}
        self._login_counts: dict[tuple[str, str, str], int] = {}
        self._logins_in_progress: set[tuple[str, str, str]] = set()
        self._identity_proofs: set[tuple[str, str, str]] = set()
        self._principal_accounts: dict[tuple[str, str, str], str] = {}

    def begin_account_login(self, run_id: str, origin: str, account_id: str) -> None:
        """Reserve one account login; one initial login and one expired-session refresh."""
        if not run_id or not account_id:
            raise AuthContextError("run and account are required")
        key = (run_id, _origin(origin), account_id)
        with self._lock:
            current_id = self._account_contexts.get(key)
            current = self._contexts.get(current_id) if current_id else None
            if key in self._logins_in_progress:
                raise AuthContextError("account login is already in progress")
            if current is not None and not current.invalidated:
                raise AuthContextError("account context already exists; use auth_context_handoff")
            if self._login_counts.get(key, 0) >= 2:
                raise AuthContextError("account login refresh limit reached")
            self._logins_in_progress.add(key)

    def finish_account_login(
        self, run_id: str, origin: str, account_id: str, context_id: str | None
    ) -> None:
        key = (run_id, _origin(origin), account_id)
        with self._lock:
            self._logins_in_progress.discard(key)
            if context_id is not None:
                context = self._get(context_id)
                context.run_id, context.account_id = run_id, account_id
                self._account_contexts[key] = context_id
                self._login_counts[key] = self._login_counts.get(key, 0) + 1

    def verify_account(
        self, run_id: str, origin: str, account_id: str, context_id: str,
        *, principal_id: str, proof_id: str, lease_seconds: float = 300.0,
    ) -> None:
        key = (run_id, _origin(origin), account_id)
        with self._lock:
            context = self._get(context_id)
            if (self._account_contexts.get(key) != context_id or context.invalidated
                or context.run_id != run_id or context.account_id != account_id):
                raise AuthContextError("account context binding mismatch")
            if (context.observed_principal_id and context.verified_until <= time.monotonic()
                and not context.revalidation_pending):
                raise AuthContextError("fresh identity check is required")
            proof_key = (run_id, context_id, proof_id)
            if not proof_id or proof_key in self._identity_proofs:
                raise AuthContextError("identity transaction already used")
            if context.identity_proof_id != proof_id or not context.identity_ready:
                raise AuthContextError("identity transaction was not the scoped check")
            if (not principal_id or (context.observed_principal_id
                and context.observed_principal_id != principal_id)):
                raise AuthContextError("identity principal changed")
            principal_key = (run_id, key[1], principal_id)
            previous_account = self._principal_accounts.get(principal_key)
            if previous_account is not None and previous_account != account_id:
                raise AuthContextError("principal is bound to another account")
            self._identity_proofs.add(proof_key)
            self._principal_accounts[principal_key] = account_id
            # The site's /me response is an observed token identity. It is not an
            # operator-trusted account roster or ownership attestation for BOLA.
            context.observed_principal_id = principal_id
            context.verified_until = time.monotonic() + lease_seconds
            context.revalidation_pending = False
            context.identity_attempts = 0
            context.identity_proof_id = ""
            context.identity_ready = False

    def finish_identity_attempt(
        self, context_id: str, proof_id: str, *, complete: bool
    ) -> None:
        """A completed 200 waits for publication; failures free a bounded retry slot."""
        with self._lock:
            context = self._get(context_id)
            if context.identity_proof_id != proof_id:
                return
            if complete and not context.invalidated:
                context.identity_ready = True
            else:
                context.identity_proof_id = ""
                context.identity_ready = False

    def acquire_account(self, run_id: str, origin: str, account_id: str) -> str:
        key = (run_id, _origin(origin), account_id)
        with self._lock:
            context_id = self._account_contexts.get(key)
            context = self._contexts.get(context_id) if context_id else None
            if (context is None or context.invalidated or not context.observed_principal_id
                or context.verified_until <= time.monotonic()):
                raise AuthContextError("no current verified account context")
            return context_id

    def revalidation_candidate(self, run_id: str, origin: str, account_id: str) -> str:
        """Return only a previously verified account context for an identity GET."""
        key = (run_id, _origin(origin), account_id)
        with self._lock:
            context_id = self._account_contexts.get(key)
            context = self._contexts.get(context_id) if context_id else None
            if (context is None or context.invalidated
                or not context.observed_principal_id
                or context.verified_until > time.monotonic()):
                raise AuthContextError("account context does not need revalidation")
            if context.revalidation_pending:
                raise AuthContextError("account revalidation already in progress")
            context.revalidation_pending = True
            return context_id

    def is_identity_url(self, context_id: str, url: str) -> bool:
        context = self._get(context_id)
        parts = urlsplit(url)
        return (
            _origin(url) == context.origin
            and parts.path in _IDENTITY_FIELDS
            and not parts.query and not parts.fragment
        )

    def identity_field(self, context_id: str, url: str) -> str:
        if not self.is_identity_url(context_id, url):
            raise AuthContextError("untrusted identity endpoint")
        return _IDENTITY_FIELDS[urlsplit(url).path]

    def invalidate(self, context_id: str) -> None:
        with self._lock:
            self._get(context_id).invalidated = True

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
        canonical = _origin(origin)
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
        if (owned_object_ids is None) != (delegated_object_ids is None):
            raise AuthContextError(
                "owned and delegated object inventories must both be provided or both omitted"
            )
        if urlsplit(origin).path not in {"", "/"} or "?" in origin or "#" in origin:
            raise AuthContextError("Expected a bare HTTP origin")
        with self._lock:
            if context_id in self._contexts:
                raise AuthContextError("Duplicate auth context")
            if self._secret_observer is not None:
                self._secret_observer(_credential_values(normalized, cookies))
            self._contexts[context_id] = _AuthContext(
                canonical,
                normalized,
                cookies,
                principal_id,
                frozenset(owned_object_ids) if owned_object_ids is not None else None,
                frozenset(delegated_object_ids) if delegated_object_ids is not None else None,
            )

    def exists(self, context_id: str) -> bool:
        return context_id in self._contexts

    def principal_id(self, context_id: str) -> str:
        """Return the trusted principal registered for an auth context."""
        return self._get(context_id).principal_id

    def observed_principal_id(self, context_id: str) -> str:
        """Return the UUID observed under this context, without a trust assertion."""
        with self._lock:
            return self._get(context_id).observed_principal_id

    def distinct(self, left: str, right: str) -> bool:
        return self.credential_relation(left, right) == "distinct"

    def credential_relation(self, left: str, right: str) -> str:
        """Return ``same``, ``distinct``, or ``unverified`` without exposing credentials.

        Different login tokens alone cannot establish different people. Browser login
        contexts currently lack a trusted principal identifier, so that case is
        unverified rather than proof that the two credentials are identical.
        """
        a, b = self._get(left), self._get(right)

        def credentials(context):
            return (
                {k.lower(): v for k, v in context.headers.items() if is_sensitive_name(k)},
                {(c.name, c.domain, c.path, c.value) for c in context.cookies.jar},
            )

        if left == right or credentials(a) == credentials(b):
            return "same"
        if not a.principal_id or not b.principal_id:
            return "unverified"
        return "distinct" if a.principal_id != b.principal_id else "same"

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

    def inject(
        self, context_id: str, url: str, headers: dict[str, str], *, method: str = "GET",
        identity_proof_id: str = "",
    ) -> dict[str, str]:
        context = self._get(context_id)
        if context.account_id and context.invalidated:
            raise AuthContextError("account context was invalidated")
        if context.account_id and context.verified_until <= time.monotonic():
            if method != "GET" or not self.is_identity_url(context_id, url):
                raise AuthContextError("identity GET is required before account reuse")
            if not identity_proof_id:
                raise AuthContextError("scoped identity transaction is required")
            with self._lock:
                if context.observed_principal_id and not context.revalidation_pending:
                    raise AuthContextError("identity revalidation is unavailable")
                now = time.monotonic()
                if context.identity_proof_id:
                    if now - context.identity_reserved_at <= 60:
                        raise AuthContextError("identity attempt is pending")
                    context.identity_proof_id = ""
                    context.identity_ready = False
                if context.identity_attempts >= 3:
                    raise AuthContextError("identity check retry limit reached")
                context.identity_attempts += 1
                context.identity_proof_id = identity_proof_id
                context.identity_reserved_at = now
                context.identity_ready = False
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

    def update_cookies(self, context_id: str, url: str, response: httpx.Response) -> None:
        with self._lock:
            context = self._get(context_id)
            if _origin(url) != context.origin or response.request.url != httpx.URL(url):
                raise AuthContextError("Response origin or request URL mismatch")
            context.cookies.extract_cookies(response)
            if self._secret_observer is not None:
                self._secret_observer(_credential_values(context.headers, context.cookies))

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

    def snapshot_id(self, context_id: str, url: str) -> str:
        """Opaque fingerprint of the current credential set for this destination."""
        context = self._get(context_id)
        if _origin(url) != context.origin:
            raise AuthContextError("auth context origin does not match request origin")
        with self._lock:
            request = httpx.Request("GET", url)
            context.cookies.set_cookie_header(request)
            credentials = sorted(
                (name.lower(), value) for name, value in context.headers.items()
                if name.lower() in _SECRET or is_sensitive_name(name)
            )
            if "Cookie" in request.headers:
                credentials.append(("cookie", request.headers["Cookie"]))
            payload = json.dumps(credentials, separators=(",", ":"), ensure_ascii=False).encode()
            return "as1-" + hmac.digest(self._snapshot_key, payload, "sha256").hex()

    def clear(self) -> None:
        with self._lock:
            self._contexts.clear()
            self._account_contexts.clear()
            self._login_counts.clear()
            self._logins_in_progress.clear()
            self._identity_proofs.clear()
            self._principal_accounts.clear()

    def _get(self, context_id: str) -> _AuthContext:
        try:
            return self._contexts[context_id]
        except KeyError as exc:
            raise AuthContextError(f"unknown auth context: {context_id}") from exc


__all__ = (
    "OPERATOR_PHP_AUTH_CONTEXT_ID",
    "AuthContextError",
    "AuthContextStore",
    "canonical_http_origin",
    "validate_php_session_value",
)
