"""실행용 인증정보를 모델·도구 인자와 분리해 보관한다.

공용 HTTP 도구의 session_id와 독립된 저장소다.
"""

from __future__ import annotations

import hmac
import json
import math
import re
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from copy import copy
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from http.cookies import SimpleCookie
from secrets import token_bytes
from threading import RLock
from typing import TYPE_CHECKING
from urllib.parse import urlsplit
from uuid import UUID

import httpx

from base_harness.auth_contract import (
    OPERATOR_PHP_AUTH_CONTEXT_ID,
    AuthContextError,
    canonical_http_origin,
    validate_php_session_value,
)
from base_harness.redaction import is_sensitive_name

if TYPE_CHECKING:
    from base_harness.tools.transactions import TransactionStore

_FORBIDDEN = {"host", "content-length", "transfer-encoding", "connection"}
_SECRET = {"authorization", "proxy-authorization", "cookie", "x-api-key"}
# These routes are identity endpoints, never object or user-supplied echo routes.
_IDENTITY_FIELDS = {"/api/users/me": "id"}
# One initial login and one refresh: the cap of a store built without a run length.
DEFAULT_ACCOUNT_LOGINS = 2
MAX_ACCOUNT_LOGINS = 200
# A login that was never published keeps its reservation this long, so the worker that logged
# in can publish it; after that nobody can acquire it and another login is the only way on.
_ACCOUNT_PUBLISH_GRACE_S = 300.0
_ACCOUNT_REFRESH_INTERVAL_S = 600.0
# Name fragments of cookies that may carry a session, credential or anti-forgery token. A
# response cookie whose name contains one of them is never treated as a non-credential cookie.
_SESSION_COOKIE_FRAGMENTS = (
    "session", "sess", "sid", "id", "auth", "token", "jwt", "access", "refresh", "csrf",
    "xsrf", "sso", "login", "user", "remember", "saml", "oauth", "oidc", "bearer", "cred",
    "secret", "key", "ticket", "principal", "account", "identity", "pass", "sign", "nonce",
    "connect", "aspxauth",
)
_SET_COOKIE_ATTRIBUTES = frozenset(
    {"expires", "max-age", "domain", "path", "secure", "httponly", "samesite", "priority",
     "partitioned"}
)
_COOKIE_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+")
# RFC 6265 cookie-value: cookie-octets, optionally in one pair of double quotes. No comma,
# semicolon, backslash, whitespace or control character.
_COOKIE_VALUE = re.compile(r'"?[\x21\x23-\x2B\x2D-\x3A\x3C-\x5B\x5D-\x7E]*"?')
# Expires must be one IMF-fixdate (RFC 7231 7.1.1.1); anything after it may be a folded cookie.
_EXPIRES = re.compile(
    r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{2} "
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4} "
    r"\d{2}:\d{2}:\d{2} GMT"
)
_COOKIE_ATTRIBUTE_VALUES = {
    "max-age": re.compile(r"-?\d{1,12}"),
    "domain": re.compile(r"\.?[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?"),
    "path": re.compile(r"/[\x21-\x2B\x2D-\x3A\x3C-\x7E]{0,1023}"),
    "samesite": re.compile(r"(?i:strict|lax|none)"),
    "priority": re.compile(r"(?i:low|medium|high)"),
}
_COOKIE_FLAG_ATTRIBUTES = frozenset({"secure", "partitioned"})
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]")
# Identity GETs one account context may reserve before a publication resets the count.
_IDENTITY_ATTEMPT_LIMIT = 3


def is_session_like_set_cookie(value: str) -> bool:
    """True unless one Set-Cookie header value plainly sets a non-credential cookie.

    Fail closed: an unparseable or folded header, an opaque short name (`s`, `sid`), a
    `__Host-`/`__Secure-` prefix, an `HttpOnly` flag or a session/credential name fragment
    all count as a possible session cookie. `transferGrade=vip; Path=/; SameSite=Lax` does not.
    """
    if not isinstance(value, str) or not value.isascii() or _CONTROL_CHARACTERS.search(value):
        return True
    pair, *attributes = value.split(";")
    name, separator, cookie_value = pair.partition("=")
    name, cookie_value = name.strip(" \t"), cookie_value.strip(" \t")
    if (
        not separator
        or _COOKIE_NAME.fullmatch(name) is None
        or _COOKIE_VALUE.fullmatch(cookie_value) is None
        or cookie_value.count('"') not in {0, 2}
        or (cookie_value.count('"') == 2 and not (
            cookie_value.startswith('"') and cookie_value.endswith('"')
        ))
    ):
        return True
    lowered = name.lower()
    if (
        len(lowered) < 4
        or lowered.startswith(("__host-", "__secure-"))
        or any(fragment in lowered for fragment in _SESSION_COOKIE_FRAGMENTS)
        or is_sensitive_name(name)
    ):
        return True
    for attribute in attributes:
        attribute_name, has_value, attribute_value = attribute.partition("=")
        attribute_name = attribute_name.strip(" \t").lower()
        attribute_value = attribute_value.strip(" \t")
        if attribute_name not in _SET_COOKIE_ATTRIBUTES or attribute_name == "httponly":
            return True
        if attribute_name in _COOKIE_FLAG_ATTRIBUTES:
            if has_value:
                return True
            continue
        pattern = _EXPIRES if attribute_name == "expires" else _COOKIE_ATTRIBUTE_VALUES[
            attribute_name
        ]
        # A full match leaves no room for a comma-folded second cookie after the value.
        if not has_value or pattern.fullmatch(attribute_value) is None:
            return True
        if attribute_name == "domain" and (
            ".." in attribute_value
            or not all(
                label and not label.startswith("-") and not label.endswith("-")
                for label in attribute_value.lstrip(".").split(".")
            )
        ):
            return True
        if attribute_name == "expires":
            try:
                parsed = datetime.strptime(attribute_value, "%a, %d %b %Y %H:%M:%S GMT")
            except ValueError:
                return True
            if parsed.strftime("%a, %d %b %Y %H:%M:%S GMT") != attribute_value:
                return True
    return False


def account_login_budget(run_seconds: float | None) -> int:
    """Successful logins one account may complete in a run of this length.

    One initial login plus one refresh per ten minutes of run time, never below the default of
    two and never above MAX_ACCOUNT_LOGINS. A run without a wall-clock limit gets the maximum.
    Only completed logins are counted; rejected attempts are capped by the login tools."""
    if run_seconds is None:
        return MAX_ACCOUNT_LOGINS
    if isinstance(run_seconds, bool) or not isinstance(run_seconds, (int, float)) or not (
        math.isfinite(run_seconds) and run_seconds >= 0
    ):
        raise ValueError("run_seconds must be a non-negative finite number or None")
    return min(
        MAX_ACCOUNT_LOGINS,
        max(DEFAULT_ACCOUNT_LOGINS, 1 + math.ceil(run_seconds / _ACCOUNT_REFRESH_INTERVAL_S)),
    )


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


def _canonical_uuid(value: object) -> bool:
    try:
        return isinstance(value, str) and str(UUID(value)) == value
    except (TypeError, ValueError, AttributeError):
        return False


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
    owner_worker_run_id: str = ""
    account_id: str = ""
    account_login_at: float = 0.0
    spa_storage_key: str = field(default="", repr=False)
    spa_token_field: str = field(default="", repr=False)
    spa_user_id: str = field(default="", repr=False)
    verified_until: float = 0.0
    invalidated: bool = False
    revalidation_pending: bool = False
    # Registered by the operator for the whole run (configured header, operator session),
    # never by a login. Only such a context may be used without a run binding.
    operator_static: bool = False
    identity_attempts: int = 0
    identity_proof_id: str = ""
    identity_reserved_at: float = 0.0
    identity_ready: bool = False
    verified_identity_proof_id: str = ""
    xss_cookie_session: bool = False
    # The operator configured a Cookie header: the context authenticates with cookies.
    cookie_credentials: bool = False
    xss_credential_id: str = ""
    xss_verification_url: str = ""
    xss_landing_url: str = ""
    trusted_snapshot_id: str = ""
    trusted_until: datetime | None = None
    reviewed_roster_digest: str = ""
    reviewed_inventories: dict[str, _ReviewedInventory] = field(default_factory=dict, repr=False)


@dataclass(frozen=True, slots=True)
class _ReviewedInventory:
    run_id: str
    case_run_id: str
    origin: str
    account_id: str
    principal_id: str
    snapshot_id: str
    family: str
    policy_ref: str
    expires_at: datetime
    owned: frozenset[str]
    delegated: frozenset[str]
    shared: frozenset[str]


def _origin(url: str) -> str:
    return canonical_http_origin(url)


@dataclass(frozen=True, slots=True)
class SessionCookie:
    """One store cookie. Identity is `(name, domain, path)`; a name alone is never a key."""

    name: str
    domain: str
    domain_specified: bool
    path: str
    secure: bool
    value: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class SessionSnapshot:
    """One consistent read of a reusable browser-login context (browser session reuse).

    `active` is False for anything that is not a live, published, run-bound account context;
    every other field is then empty.
    """

    active: bool
    origin: str = ""
    account_id: str = ""
    principal_id: str = ""
    storage_key: str = ""
    token_field: str = ""
    spa_user_id: str = ""
    bearer: str = field(default="", repr=False)
    cookies: tuple[SessionCookie, ...] = field(default=(), repr=False)


_INACTIVE_SESSION = SessionSnapshot(active=False)
_MAX_SESSION_CONTEXT_ID = 128

# Coverage Unlock Slice 0 seam (docs/engineering/coverage-unlock-rfc.md section 3.5, R1): the
# opaque host handle a host verifier passes through `HostGetSender.get` and `send_recorded` to
# `AuthContextStore.inject_variant`. It names which credential carrier a request carries and
# how; it never holds a credential value. Logged strings (carrier, mode, mutation) are a
# compatibility contract.
CREDENTIAL_VARIANT_CARRIERS = frozenset({"bearer", "cookie"})
# owner: the real carrier alone; absent: no credential; tampered: the mutated carrier alone.
CREDENTIAL_VARIANT_MODES = frozenset({"owner", "absent", "tampered"})
CREDENTIAL_VARIANT_MUTATIONS = frozenset({
    "jwt_alg_none", "jwt_sig_strip", "jwt_sig_corrupt", "jwt_claim_swap", "cookie_value_corrupt",
})
# The fixed reason every credential-variant refusal of the seam raises (public, BUG-15).
CREDENTIAL_VARIANT_UNAVAILABLE = "credential variant is unavailable"


@dataclass(frozen=True, slots=True)
class CredentialVariant:
    """Which credential carrier one host-sent request carries, and how (seam handle).

    `mutation` is set exactly for `mode="tampered"`; `claim` / `claim_value_from` only for
    `jwt_claim_swap` (the claim name and `account:<id>` or `literal:<value>`). Neither claim
    field is ever shown (`repr=False`); `label` is the only public projection."""

    carrier: str
    mode: str
    mutation: str = ""
    claim: str = field(default="", repr=False)
    claim_value_from: str = field(default="", repr=False)

    def __post_init__(self) -> None:
        if self.carrier not in CREDENTIAL_VARIANT_CARRIERS:
            raise ValueError("unknown credential variant carrier")
        if self.mode not in CREDENTIAL_VARIANT_MODES:
            raise ValueError("unknown credential variant mode")
        if (self.mode == "tampered") != bool(self.mutation):
            raise ValueError("a mutation is required for, and only for, a tampered variant")
        if self.mutation and self.mutation not in CREDENTIAL_VARIANT_MUTATIONS:
            raise ValueError("unknown credential variant mutation")
        if self.mutation and (self.carrier == "cookie") != (
            self.mutation == "cookie_value_corrupt"
        ):
            raise ValueError("mutation does not fit the credential carrier")
        if (self.mutation == "jwt_claim_swap") != bool(self.claim and self.claim_value_from):
            raise ValueError("a claim and its value source are required for, and only for, "
                             "jwt_claim_swap")

    @property
    def label(self) -> str:
        """`carrier:mode[:mutation]`, the public record of the variant (no value, no claim)."""
        return ":".join(part for part in (self.carrier, self.mode, self.mutation) if part)


class AuthContextStore:
    """Harness 인스턴스가 소유하는 메모리 전용 인증 컨텍스트 저장소."""

    def __init__(
        self, *, secret_observer: Callable[[tuple[str, ...]], None] | None = None,
        transaction_store: TransactionStore | None = None,
        max_account_logins: int = DEFAULT_ACCOUNT_LOGINS,
    ) -> None:
        if (
            isinstance(max_account_logins, bool) or not isinstance(max_account_logins, int)
            or max_account_logins < 1
        ):
            raise ValueError("max_account_logins must be a positive integer")
        self._max_account_logins = max_account_logins
        self._lock = RLock()
        self._contexts: dict[str, _AuthContext] = {}
        # Append-only: every context ID ever inserted, never removed (intent-lineage exclusion).
        self._ever_registered: set[str] = set()
        self._secret_observer = secret_observer
        self._transaction_store = transaction_store
        self._snapshot_key = token_bytes(32)
        self._account_contexts: dict[tuple[str, str, str], str] = {}
        self._planner_account_aliases: dict[tuple[str, str, str], str] = {}
        # Reverse index of the above: (run, origin, display alias) -> private account ID.
        self._planner_alias_accounts: dict[tuple[str, str, str], str] = {}
        self._login_counts: dict[tuple[str, str, str], int] = {}
        # ENH-06 (4.6): after a recovery every account starts at the highest login count any
        # account had before the crash. One integer, no account ID.
        self._login_floor = 0
        self._logins_in_progress: set[tuple[str, str, str]] = set()
        self._identity_proofs: set[tuple[str, str, str]] = set()
        self._trusted_bindings_used: set[tuple[str, str, str]] = set()
        self._principal_accounts: dict[tuple[str, str, str], str] = {}
        self._xss_cookie_contexts: dict[tuple[str, str, str], str] = {}
        self._xss_login_counts: dict[tuple[str, str, str], int] = {}
        self._xss_logins_in_progress: set[tuple[str, str, str]] = set()

    def begin_xss_cookie_login(self, run_id: str, origin: str, credential_id: str) -> None:
        """Reserve a bounded XSS cookie login without changing bearer account state."""
        key = (run_id, _origin(origin), credential_id)
        if not run_id or not credential_id:
            raise AuthContextError("run and credential reference are required")
        with self._lock:
            current_id = self._xss_cookie_contexts.get(key)
            current = self._contexts.get(current_id) if current_id else None
            if key in self._xss_logins_in_progress:
                raise AuthContextError("XSS cookie login already in progress")
            if (
                current is not None and not current.invalidated
                and current.verified_until > time.monotonic()
            ):
                raise AuthContextError("verified XSS cookie session already exists")
            if self._xss_login_counts.get(key, 0) >= 2:
                raise AuthContextError("XSS cookie login refresh limit reached")
            self._xss_logins_in_progress.add(key)

    def finish_xss_cookie_login(self, run_id: str, origin: str, credential_id: str) -> None:
        with self._lock:
            self._xss_logins_in_progress.discard((run_id, _origin(origin), credential_id))

    def register_xss_cookie_session(
        self, context_id: str, *, run_id: str, origin: str, credential_id: str,
        verification_url: str, cookies: httpx.Cookies, lease_seconds: float = 300.0,
        landing_url: str = "",
    ) -> None:
        """Retain original cookie attributes after an authenticated browser GET."""
        canonical = _origin(origin)
        host = urlsplit(canonical).hostname or ""
        if (
            not context_id or not run_id or not credential_id or not cookies
            or origin != canonical or _origin(verification_url) != canonical
            or urlsplit(verification_url).fragment or lease_seconds <= 0
            or (landing_url and (
                _origin(landing_url) != canonical
                or urlsplit(landing_url).query or urlsplit(landing_url).fragment
            ))
        ):
            raise AuthContextError("invalid XSS cookie session scope")
        copied = httpx.Cookies()
        for cookie in cookies.jar:
            domain = cookie.domain.lstrip(".").lower()
            if (
                not domain or (
                    cookie.domain_specified and host != domain and not host.endswith("." + domain)
                ) or (not cookie.domain_specified and domain != host)
            ):
                raise AuthContextError("XSS cookie domain outside approved host")
            copied.jar.set_cookie(copy(cookie))
        key = (run_id, canonical, credential_id)
        with self._lock:
            if context_id in self._contexts or key not in self._xss_logins_in_progress:
                raise AuthContextError("XSS cookie login reservation mismatch")
            if self._secret_observer is not None:
                self._secret_observer(_credential_values({}, copied))
            self._insert_context(context_id, _AuthContext(
                origin=canonical, cookies=copied, run_id=run_id,
                verified_until=time.monotonic() + lease_seconds,
                xss_cookie_session=True, xss_credential_id=credential_id,
                xss_verification_url=verification_url,
                xss_landing_url=landing_url,
            ))
            self._xss_cookie_contexts[key] = context_id
            self._xss_login_counts[key] = self._xss_login_counts.get(key, 0) + 1

    def acquire_xss_cookie_session(self, run_id: str, origin: str, credential_id: str) -> str:
        key = (run_id, _origin(origin), credential_id)
        with self._lock:
            context_id = self._xss_cookie_contexts.get(key)
            context = self._contexts.get(context_id) if context_id else None
            if (
                context is None or not context.xss_cookie_session or context.invalidated
                or context.verified_until <= time.monotonic()
            ):
                raise AuthContextError("no verified XSS cookie session is available")
            return context_id

    def xss_cookie_session_scope(self, context_id: str) -> tuple[str, str, str]:
        """Return only the verified run/origin/reference binding, never cookie data."""
        with self._lock:
            context = self._get(context_id)
            if (
                not context.xss_cookie_session or context.invalidated
                or context.verified_until <= time.monotonic()
                or self._xss_cookie_contexts.get((
                    context.run_id, context.origin, context.xss_credential_id,
                )) != context_id
            ):
                raise AuthContextError("no verified XSS cookie session is available")
            return context.run_id, context.origin, context.xss_credential_id

    def xss_cookie_verification_url(self, context_id: str) -> str:
        with self._lock:
            self.xss_cookie_session_scope(context_id)
            return self._get(context_id).xss_verification_url

    def xss_cookie_landing_url(self, context_id: str) -> str:
        """Return the safe post-login document lead bound to this cookie session."""
        with self._lock:
            self.xss_cookie_session_scope(context_id)
            return self._get(context_id).xss_landing_url

    def xss_browser_cookies(self, context_id: str, url: str) -> tuple[dict[str, object], ...]:
        """Export scoped cookie metadata to a browser without flattening Cookie headers."""
        with self._lock:
            context = self._get(context_id)
            if not context.xss_cookie_session:
                return ()
            if (
                context.invalidated
                or context.verified_until <= time.monotonic()
                or _origin(url) != context.origin
            ):
                raise AuthContextError("XSS browser session outside verified scope")
            result: list[dict[str, object]] = []
            for cookie in context.cookies.jar:
                entry: dict[str, object] = {
                    "name": cookie.name, "value": cookie.value,
                    "domain": cookie.domain, "path": cookie.path,
                    "secure": cookie.secure,
                    "httpOnly": "HttpOnly" in cookie._rest,
                }
                same_site = cookie._rest.get("SameSite")
                if isinstance(same_site, str) and same_site.lower() in {"strict", "lax", "none"}:
                    entry["sameSite"] = same_site.title()
                if cookie.expires is not None:
                    entry["expires"] = cookie.expires
                result.append(entry)
            return tuple(result)

    def begin_account_login(self, run_id: str, origin: str, account_id: str) -> None:
        """Reserve one account login, up to `max_account_logins` completed logins per account.

        A login is refused while the account's context can still be used through
        auth_context_handoff: its verification lease is current, or it was just logged in and
        is still inside the publish grace. Once `acquire_account` would refuse the context
        (invalidated, lease expired, or never published in time) a new login is allowed, so a
        worker is never left with neither an acquirable context nor a permitted login."""
        if not run_id or not account_id:
            raise AuthContextError("run and account are required")
        key = (run_id, _origin(origin), account_id)
        with self._lock:
            current_id = self._account_contexts.get(key)
            current = self._contexts.get(current_id) if current_id else None
            if key in self._logins_in_progress:
                raise AuthContextError("account login is already in progress")
            now = time.monotonic()
            if current is not None and not current.invalidated and (
                current.verified_until > now
                or (
                    not current.observed_principal_id
                    and now - current.account_login_at < _ACCOUNT_PUBLISH_GRACE_S
                )
            ):
                raise AuthContextError(
                    "account context already exists; use auth_context_handoff with "
                    "action='acquire' (not browser_login); if acquire reports the context is "
                    "awaiting publication, retry acquire shortly"
                )
            used = max(self._login_counts.get(key, 0), self._login_floor)
            if used >= self._max_account_logins:
                raise AuthContextError("account login refresh limit reached")
            self._logins_in_progress.add(key)

    def finish_account_login(
        self,
        run_id: str,
        origin: str,
        account_id: str,
        context_id: str | None,
        *,
        worker_run_id: str = "",
        credential_reference_login: bool = False,
    ) -> None:
        key = (run_id, _origin(origin), account_id)
        with self._lock:
            self._logins_in_progress.discard(key)
            if context_id is not None:
                context = self._get(context_id)
                context.run_id, context.account_id = run_id, account_id
                context.owner_worker_run_id = worker_run_id
                context.account_login_at = time.monotonic()
                self._clear_trusted_principal(context)
                self._account_contexts[key] = context_id
                if credential_reference_login:
                    # Keep the private binding for lease checks. Its display alias survives
                    # release and refresh and cannot be guessed from a list of usernames.
                    payload = json.dumps(["planner-account", *key]).encode()
                    digest = hmac.digest(self._snapshot_key, payload, "sha256").hex()
                    alias = "account-" + digest[:32]
                    self._planner_account_aliases[key] = alias
                    self._planner_alias_accounts[(key[0], key[1], alias)] = account_id
                self._login_counts[key] = (
                    max(self._login_counts.get(key, 0), self._login_floor) + 1
                )

    def login_floor(self) -> int:
        """ENH-06: the highest completed login count of any account (and of the restored floor)."""
        with self._lock:
            return max((self._login_floor, *self._login_counts.values()))

    def restore_login_floor(self, count: int) -> None:
        """ENH-06: apply a recovered run's login floor to every account (stricter than the truth
        for accounts that logged in less; stores no account name)."""
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise ValueError("login floor must be a non-negative integer")
        with self._lock:
            self._login_floor = max(self._login_floor, count)

    def release_unpublished_worker_logins(self, worker_run_id: str) -> int:
        """Invalidate and release unpublished login contexts owned by a finished worker.

        Prevents a worker that logged in but exited before `auth_context_handoff publish`
        from holding the `_ACCOUNT_PUBLISH_GRACE_S` lock and deadlocking later workers.
        Published contexts (`observed_principal_id` set) are preserved for handoff.
        """
        if not worker_run_id:
            return 0
        released = 0
        with self._lock:
            stale_keys = [
                key
                for key, context_id in self._account_contexts.items()
                if (context := self._contexts.get(context_id)) is not None
                and not context.invalidated
                and not context.observed_principal_id
                and context.owner_worker_run_id == worker_run_id
            ]
            for key in stale_keys:
                context_id = self._account_contexts.pop(key, None)
                if context_id is None:
                    continue
                context = self._contexts.get(context_id)
                if context is not None:
                    context.invalidated = True
                    self._clear_trusted_principal(context)
                    released += 1
        return released

    def verify_account(
        self, run_id: str, origin: str, account_id: str, context_id: str,
        *, principal_id: str, proof_id: str, lease_seconds: float = 300.0,
    ) -> None:
        with self._lock:
            key = self._account_key_locked(run_id, origin, account_id)
            context = self._get(context_id)
            account_id = key[2]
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
            self._clear_trusted_principal(context)
            # The site's /me response is an observed token identity. It is not an
            # operator-trusted account roster or ownership attestation for BOLA.
            context.observed_principal_id = principal_id
            context.verified_identity_proof_id = proof_id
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

    def _account_key_locked(
        self, run_id: str, origin: str, account_ref: str
    ) -> tuple[str, str, str]:
        """Binding key for a model-supplied account reference. Caller holds `_lock`.

        `account_ref` is the private account ID or the display alias that planner facts and
        handoff replies show for a credential-reference login. An ID that has itself logged in
        always means itself, so an alias can never redirect a real account's lookups; an
        unknown reference resolves to itself and simply finds no binding."""
        key = (run_id, _origin(origin), account_ref)
        if key in self._login_counts or key in self._logins_in_progress:
            return key
        account_id = self._planner_alias_accounts.get(key)
        return key if account_id is None else (key[0], key[1], account_id)

    def resolve_account_id(self, run_id: str, origin: str, account_ref: str) -> str:
        """Private account ID for an account ID or display alias; unknown values unchanged.

        Host-side only: the result may be an operator username and must not be returned to a
        model. Use it to canonicalize a model-supplied reference before recording it."""
        with self._lock:
            return self._account_key_locked(run_id, origin, account_ref)[2]

    def account_label(self, run_id: str, origin: str, account_id: str) -> str:
        """Model-visible label for a private account ID (or alias): the display alias of a
        credential-reference login, else the ID itself. Use it before echoing a receipt's
        `account_id` to a model."""
        with self._lock:
            key = self._account_key_locked(run_id, origin, account_id)
            return self._planner_account_aliases.get(key, key[2])

    def acquire_account(self, run_id: str, origin: str, account_id: str) -> str:
        """Fresh context for a private account ID. Display aliases are not resolved here:
        callers record `account_id` on receipts and must hold the private ID (see
        `resolve_account_id`)."""
        key = (run_id, _origin(origin), account_id)
        with self._lock:
            if self._account_state_locked(key, time.monotonic()) != "lease_fresh":
                raise AuthContextError("no current verified account context")
            return self._account_contexts[key]

    def acquire_account_or_state(
        self, run_id: str, origin: str, account_id: str
    ) -> tuple[str | None, str]:
        """`(context_id, "lease_fresh")`, or `(None, state)` read under the same lock.

        One locked read decides both, so a login or publication that lands between an
        acquire and a later state lookup can never turn into a misleading hint.
        `account_id` may be the account's display alias."""
        with self._lock:
            key = self._account_key_locked(run_id, origin, account_id)
            context_id = self._account_contexts.get(key)
            state = self._account_state_locked(key, time.monotonic())
            return (context_id if state == "lease_fresh" else None), state

    def account_context_state(self, run_id: str, origin: str, account_id: str) -> str:
        """Why `acquire_account` would or would not hand out this account's context.

        One of `missing`, `login_in_progress`, `invalidated`, `unpublished` (a login still
        inside its publish grace), `unpublished_expired`, `lease_fresh`,
        `revalidation_pending`, `needs_revalidate` or `revalidation_exhausted`. A scheduling
        hint only; no ID, credential or principal."""
        with self._lock:
            try:
                key = self._account_key_locked(run_id, origin, account_id)
            except (AuthContextError, ValueError):
                return "missing"
            return self._account_state_locked(key, time.monotonic())

    def _account_state_locked(self, key: tuple[str, str, str], now: float) -> str:
        """Caller holds `_lock`. Adds to `_lease_state`: `login_in_progress` (a
        `begin_account_login` not finished yet), `unpublished_expired` and
        `revalidation_exhausted` (no identity GET may be reserved any more)."""
        context_id = self._account_contexts.get(key)
        context = self._contexts.get(context_id) if context_id else None
        if context is not None and self._lease_state(context, now) == "lease_fresh":
            return "lease_fresh"
        if key in self._logins_in_progress:
            return "login_in_progress"
        if context is None:
            return "missing"
        if (
            not context.invalidated and not context.observed_principal_id
            and now - context.account_login_at >= _ACCOUNT_PUBLISH_GRACE_S
        ):
            return "unpublished_expired"
        state = self._lease_state(context, now)
        if (
            state in {"needs_revalidate", "revalidation_pending"}
            and self._identity_budget_spent(context)
        ):
            return "revalidation_exhausted"
        return state

    @staticmethod
    def _identity_budget_spent(context: _AuthContext) -> bool:
        """No identity GET may be reserved on this context any more (`inject` would refuse)."""
        return context.identity_attempts >= _IDENTITY_ATTEMPT_LIMIT and not context.identity_ready

    @staticmethod
    def _lease_state(context: _AuthContext, now: float) -> str:
        if context.invalidated:
            return "invalidated"
        if not context.observed_principal_id:
            return "unpublished"
        if context.verified_until > now:
            return "lease_fresh"
        if context.revalidation_pending:
            return "revalidation_pending"
        return "needs_revalidate"

    def describe_handoff_context_id(
        self, run_id: str, origin: str, maybe_context_id: str,
        *, unless_bound_to: str | None = None,
    ) -> str | None:
        """Return the context's display label, optionally only for a mismatched binding.

        `unless_bound_to` may be the private account ID or its display alias."""
        if not run_id or not maybe_context_id:
            return None
        target_origin = _origin(origin)
        with self._lock:
            if unless_bound_to:
                unless_bound_to = self._account_key_locked(run_id, origin, unless_bound_to)[2]
            context = self._contexts.get(maybe_context_id)
            if (
                context is None
                or context.run_id != run_id
                or context.origin != target_origin
                or not context.account_id
                or context.account_id == unless_bound_to
            ):
                return None
            key = (run_id, target_origin, context.account_id)
            return self._planner_account_aliases.get(key, context.account_id)

    def acquire_spa_session(
        self, run_id: str, origin: str, account_id: str,
    ) -> tuple[str, str, str, str]:
        """Return only a current same-run browser login's private SPA bootstrap metadata.

        The returned context ID is opaque. Callers obtain its Bearer value with
        ``inject`` for the exact display URL; no credential is published here.
        """
        with self._lock:
            context_id = self.acquire_account(run_id, origin, account_id)
            context = self._get(context_id)
            if (
                not context.spa_storage_key or not context.spa_token_field
                or not context.spa_user_id
                or context.spa_user_id != context.observed_principal_id
            ):
                raise AuthContextError("verified SPA browser session is unavailable")
            return (
                context_id, context.spa_storage_key,
                context.spa_token_field, context.spa_user_id,
            )

    @contextmanager
    def session_section(
        self, context_id: object, *, run_id: str,
    ) -> Iterator[SessionSnapshot]:
        """Yield a session snapshot while holding the store lock.

        Nothing can revoke, re-login or change cookies until the block exits, so a check and
        a spend made inside one section are atomic with respect to the store. The block must
        not do network or browser I/O. Read-only: no flag, counter or cookie is changed.
        """
        with self._lock:
            yield self._session_snapshot_locked(context_id, run_id)

    def session_snapshot(self, context_id: object, *, run_id: str) -> SessionSnapshot:
        """One consistent view for browser session reuse. Never raises, never mutates."""
        with self.session_section(context_id, run_id=run_id) as snapshot:
            return snapshot

    def _session_snapshot_locked(self, context_id: object, run_id: str) -> SessionSnapshot:
        try:
            if (
                not isinstance(context_id, str) or not context_id
                or len(context_id) > _MAX_SESSION_CONTEXT_ID
                or not isinstance(run_id, str) or not run_id
            ):
                return _INACTIVE_SESSION
            context = self._contexts.get(context_id)
            if (
                context is None or context.invalidated or context.run_id != run_id
                or context.operator_static or context.xss_cookie_session
                or not context.account_id
                or self._account_contexts.get((run_id, context.origin, context.account_id))
                != context_id
                or not context.observed_principal_id
                or context.verified_until <= time.monotonic()
                or not context.spa_storage_key or not context.spa_token_field
                or not context.spa_user_id
                or context.spa_user_id != context.observed_principal_id
                or len(context.headers) != 1
            ):
                return _INACTIVE_SESSION
            ((name, bearer),) = context.headers.items()
            if name.lower() != "authorization" or not isinstance(bearer, str):
                return _INACTIVE_SESSION
            cookies = tuple(
                SessionCookie(
                    name=cookie.name, domain=cookie.domain or "",
                    domain_specified=bool(cookie.domain_specified),
                    path=cookie.path or "/", secure=bool(cookie.secure),
                    value=cookie.value or "",
                )
                for cookie in context.cookies.jar
                if not cookie.is_expired()
            )
            return SessionSnapshot(
                active=True, origin=context.origin, account_id=context.account_id,
                principal_id=context.observed_principal_id,
                storage_key=context.spa_storage_key, token_field=context.spa_token_field,
                spa_user_id=context.spa_user_id, bearer=bearer, cookies=cookies,
            )
        except Exception:
            return _INACTIVE_SESSION

    def verified_accounts(self, run_id: str, origin: str) -> tuple[str, ...]:
        """Return account aliases with fresh, separately published contexts.

        This is a scheduling signal only. It is not ownership or delegation proof.
        """
        return tuple(self.verified_account_labels(run_id, origin).values())

    def verified_account_labels(self, run_id: str, origin: str) -> dict[str, str]:
        """Private account IDs used on receipts as keys, model-visible labels as values."""
        canonical = _origin(origin)
        with self._lock:
            now = time.monotonic()
            return {
                key[2]: self._planner_account_aliases.get(key, key[2])
                for key, context_id in sorted(self._account_contexts.items())
                if key[:2] == (run_id, canonical)
                and (context := self._contexts.get(context_id)) is not None
                and not context.invalidated
                and bool(context.observed_principal_id)
                and context.verified_until > now
            }

    def revalidation_candidate(self, run_id: str, origin: str, account_id: str) -> str:
        """Return only a previously verified account context for an identity GET.

        `account_id` may be the account's display alias."""
        context_id, _state = self.revalidation_candidate_or_state(run_id, origin, account_id)
        if context_id is None:
            raise AuthContextError("account context does not need revalidation")
        return context_id

    def revalidation_candidate_or_state(
        self, run_id: str, origin: str, account_id: str
    ) -> tuple[str | None, str]:
        """`(context_id, state)` for a revalidation, or `(None, state)` when refused.

        Like `acquire_account_or_state`, one locked read decides both, so the refusal can
        name why (`lease_fresh`, `missing`, `invalidated`, `unpublished`, ...) without a
        second lookup racing a login or publication. `account_id` may be the display alias."""
        with self._lock:
            key = self._account_key_locked(run_id, origin, account_id)
            context_id = self._account_contexts.get(key)
            context = self._contexts.get(context_id) if context_id else None
            now = time.monotonic()
            state = self._account_state_locked(key, now)
            if (context is None or context.invalidated
                or not context.observed_principal_id
                or context.verified_until > now
                # Fail closed on a spent identity retry budget (BUG-15): no context ID is
                # handed out for a revalidation that inject() would refuse anyway, whether
                # or not the revalidation was already pending. Read from the context, not
                # from `state`: a refresh login in progress reports `login_in_progress`
                # first and would otherwise hide the exhaustion and leak the old ID.
                or state == "revalidation_exhausted"
                or self._identity_budget_spent(context)):
                return None, state
            if context.revalidation_pending:
                # Idempotent while pending: a revalidation that was never published (worker
                # ended, lease ran out) must not lock the account until a new login. The
                # identity GETs on this context stay capped at 3 attempts (see inject).
                return context_id, "revalidation_pending"
            context.revalidation_pending = True
            self._clear_trusted_principal(context)
            return context_id, "revalidation_pending"

    def publication_candidate_or_state(
        self, run_id: str, origin: str, account_id: str, *, worker_run_id: str,
    ) -> tuple[str | None, str]:
        """`(context_id, "unpublished")` for this worker's own unpublished login, else
        `(None, state)`.

        One locked read, like `acquire_account_or_state` and `revalidation_candidate_or_state`.
        The context ID is returned only while the login is inside its publish grace, was
        finished by `worker_run_id` (`finish_account_login(worker_run_id=...)`), and can still
        reserve an identity GET; a login owned by another worker is never handed out, so
        `auth_context_handoff` `ensure` cannot publish someone else's login. A spent identity
        retry budget reports `revalidation_exhausted`. Nothing is changed.
        `account_id` may be the account's display alias."""
        with self._lock:
            key = self._account_key_locked(run_id, origin, account_id)
            context_id = self._account_contexts.get(key)
            context = self._contexts.get(context_id) if context_id else None
            state = self._account_state_locked(key, time.monotonic())
            if state != "unpublished" or context is None:
                return None, state
            if self._identity_budget_spent(context):
                return None, "revalidation_exhausted"
            if not worker_run_id or context.owner_worker_run_id != worker_run_id:
                return None, state
            return context_id, state

    def sole_account_id(self, run_id: str, origin: str) -> str | None:
        """The one account with a login binding on (run, origin), or None.

        Counts every account that has logged in, is logging in or is bound on this origin,
        whatever its state, so a second account appearing anywhere makes the answer None
        (never a guess). Host-side only: the result may be a private account ID and must not
        be returned to a model (use `account_label`). XSS cookie sessions and operator
        contexts are not account logins and are not counted."""
        canonical = _origin(origin)
        with self._lock:
            accounts = {
                key[2]
                for keys in (self._account_contexts, self._logins_in_progress, self._login_counts)
                for key in keys
                if key[:2] == (run_id, canonical)
            }
        return next(iter(accounts)) if len(accounts) == 1 else None

    def identity_url(self, context_id: str) -> str:
        """The one identity endpoint URL of this context's origin (the single reader of the
        identity path table). `is_identity_url` holds for the result."""
        if len(_IDENTITY_FIELDS) != 1:
            raise AuthContextError("untrusted identity endpoint")
        (path,) = _IDENTITY_FIELDS
        return self._get(context_id).origin + path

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
            context = self._get(context_id)
            context.invalidated = True
            self._clear_trusted_principal(context)

    @staticmethod
    def _clear_trusted_principal(context: _AuthContext) -> None:
        context.principal_id = ""
        context.trusted_snapshot_id = ""
        context.trusted_until = None
        context.reviewed_roster_digest = ""
        context.reviewed_inventories.clear()

    def bind_reviewed_inventory_pair(
        self, *, run_id: str, case_run_id: str, origin: str, family: str, policy_ref: str,
        expires_at: datetime, owner_context_id: str, requester_context_id: str,
        owner_account_id: str, requester_account_id: str,
        owner_principal_id: str, requester_principal_id: str,
        owner_object_id: str, requester_object_id: str,
        owner_owned: frozenset[str], owner_delegated: frozenset[str],
        owner_shared: frozenset[str], requester_owned: frozenset[str],
        requester_delegated: frozenset[str], requester_shared: frozenset[str],
    ) -> None:
        """Install a complete operator-reviewed A/B policy atomically, outside worker tools.

        The caller must first validate saved list/detail/identity receipts and the
        operator's exact manifest. This method binds that decision to current
        credentials and rejects an expired or cross-family reuse.
        """
        canonical = _origin(origin)
        now = datetime.now(UTC)
        if (
            not run_id or not case_run_id or not family
            or not family.replace("_", "").replace("-", "").isalnum()
            or len(policy_ref) != 64
            or any(char not in "0123456789abcdef" for char in policy_ref)
            or expires_at.tzinfo is None or not now < expires_at <= now + timedelta(minutes=5)
            or owner_context_id == requester_context_id
            or owner_account_id == requester_account_id
            or owner_principal_id == requester_principal_id
            or owner_object_id == requester_object_id
        ):
            raise AuthContextError("invalid reviewed inventory scope")
        sets = (
            (owner_owned, owner_delegated, owner_shared),
            (requester_owned, requester_delegated, requester_shared),
        )
        if any(
            not isinstance(group, frozenset) or any(not isinstance(v, str) or not v for v in group)
            for triple in sets for group in triple
        ) or any(a & b or a & c or b & c for a, b, c in sets):
            raise AuthContextError("ambiguous reviewed object inventory")
        if (
            owner_object_id not in owner_owned
            or requester_object_id not in requester_owned
            or owner_object_id in requester_owned | requester_delegated | requester_shared
        ):
            raise AuthContextError("reviewed owner or nondelegation proof missing")
        with self._lock:
            scoped = (
                (owner_context_id, owner_account_id, owner_principal_id, *sets[0]),
                (requester_context_id, requester_account_id, requester_principal_id, *sets[1]),
            )
            pending: list[tuple[_AuthContext, _ReviewedInventory]] = []
            for context_id, account_id, principal_id, owned, delegated, shared in scoped:
                context = self._get(context_id)
                if (
                    context.run_id != run_id or context.origin != canonical
                    or context.account_id != account_id
                    or self._account_contexts.get((run_id, canonical, account_id)) != context_id
                    or self.trusted_principal_for(context_id, run_id, account_id, canonical)
                    != principal_id
                    or context.trusted_until is None
                    or expires_at > context.trusted_until
                ):
                    raise AuthContextError("reviewed inventory credentials changed")
                snapshot = self.snapshot_id(context_id, canonical + "/api/users/me")
                pending.append((context, _ReviewedInventory(
                    run_id, case_run_id, canonical, account_id, principal_id, snapshot, family,
                    policy_ref, expires_at.astimezone(UTC), owned, delegated, shared,
                )))
            for context, inventory in pending:
                context.reviewed_inventories[policy_ref] = inventory

    def reviewed_object_access(
        self, context_id: str, object_id: str, *, run_id: str,
        family: str, policy_ref: str, origin: str,
    ) -> str:
        """Return a decision only from the current exact reviewed family policy."""
        with self._lock:
            context = self._get(context_id)
            inventory = context.reviewed_inventories.get(policy_ref)
            if inventory is None or not isinstance(object_id, str):
                return "unknown"
            if (
                inventory.case_run_id != run_id or inventory.origin != _origin(origin)
                or inventory.family != family
            ):
                return "unknown"
            if (
                datetime.now(UTC) >= inventory.expires_at
                or self.trusted_principal_for(
                    context_id, inventory.run_id, inventory.account_id, inventory.origin
                ) != inventory.principal_id
                or self.snapshot_id(context_id, inventory.origin + "/api/users/me")
                != inventory.snapshot_id
            ):
                context.reviewed_inventories.pop(policy_ref, None)
                return "unknown"
            if object_id in inventory.owned:
                return "owner"
            if object_id in inventory.delegated:
                return "delegated"
            if object_id in inventory.shared:
                return "shared"
            return "none"

    def case_object_access(
        self, context_id: str, object_id: str, *, run_id: str,
        family: str, policy_ref: str, origin: str,
    ) -> str:
        """POST cases require scoped policy for a login context.

        Explicit non-login fixture registrations retain their legacy inventory.
        """
        with self._lock:
            if not self._get(context_id).account_id:
                return self.object_access(context_id, object_id)
        if not family or not origin or not policy_ref:
            return "unknown"
        return self.reviewed_object_access(
            context_id, object_id, run_id=run_id, family=family,
            policy_ref=policy_ref, origin=origin,
        )

    def bind_trusted_principal(
        self, run_id: str, origin: str, account_id: str, context_id: str,
        expected_principal_id: str, fresh_identity_transaction_id: str,
        reviewed_roster_digest: str, expires_at: datetime,
    ) -> None:
        """Bind an independently reviewed roster to a fresh, saved /me capture.

        Harness-side operator API only; never expose it as a worker tool. The
        caller must independently review the roster represented by its digest.
        """
        canonical = _origin(origin)
        try:
            if (
                not run_id or not account_id or not context_id
                or str(UUID(expected_principal_id)) != expected_principal_id
                or len(reviewed_roster_digest) != 64
                or any(c not in "0123456789abcdef" for c in reviewed_roster_digest)
                or expires_at.tzinfo is None
            ):
                raise ValueError("invalid binding")
        except (TypeError, ValueError, AttributeError) as exc:
            raise AuthContextError("invalid operator binding") from exc
        with self._lock:
            context = self._get(context_id)
            key = (run_id, canonical, account_id)
            now = datetime.now(UTC)
            expiry = expires_at.astimezone(UTC)
            if (
                self._transaction_store is None
                or self._account_contexts.get(key) != context_id
                or context.run_id != run_id or context.origin != canonical
                or context.account_id != account_id or context.invalidated
                or context.revalidation_pending
                or context.verified_until <= time.monotonic()
                or context.observed_principal_id != expected_principal_id
                or not now < expiry <= now + timedelta(minutes=5)
            ):
                raise AuthContextError("trusted principal prerequisites are missing")
            proof_suffix = ":" + fresh_identity_transaction_id
            proof_id = context.verified_identity_proof_id
            if (
                not fresh_identity_transaction_id or not proof_id.endswith(proof_suffix)
                or len(proof_id) <= len(proof_suffix)
            ):
                raise AuthContextError("identity transaction was not verified")
            worker_id = proof_id[:-len(proof_suffix)]
            binding_key = (run_id, context_id, proof_id)
            if binding_key in self._trusted_bindings_used:
                raise AuthContextError("identity capture was already bound")
            traffic = self._transaction_store
            binding = traffic.get_worker_binding(worker_id)
            if binding is not None and binding[0] != run_id:
                raise AuthContextError("identity capture belongs to another run")
            record = traffic.get(worker_id, fresh_identity_transaction_id)
            if record is None:
                raise AuthContextError("identity capture is unavailable")
            request = record.get("request") or {}
            response = record.get("response") or {}
            execution = record.get("execution") or {}
            body = response.get("body") or {}
            identity_url = canonical + "/api/users/me"
            snapshot = self.snapshot_id(context_id, identity_url)
            try:
                sent = datetime.fromisoformat(execution["sent_at"])
                if sent.tzinfo is None or not timedelta(0) <= now - sent <= timedelta(minutes=1):
                    raise ValueError("stale capture")

                def unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
                    result = dict(pairs)
                    if len(result) != len(pairs):
                        raise ValueError("ambiguous identity")
                    return result

                identity = json.loads(body["text"], object_pairs_hook=unique_pairs)
                if not isinstance(identity, dict) or identity.get("id") != expected_principal_id:
                    raise ValueError("identity differs")
            except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
                raise AuthContextError("identity capture is incomplete or stale") from exc
            if (
                record.get("run_id") != worker_id
                or record.get("transaction_id") != fresh_identity_transaction_id
                or request.get("method") != "GET" or request.get("url") != identity_url
                or request.get("auth_context_id") != context_id
                or response.get("status") != 200
                or body.get("state") != "captured" or body.get("truncated") is not False
                or execution.get("auth_snapshot_id") != snapshot
                or execution.get("error") is not None
                or execution.get("timeout") is not False
                or execution.get("redirects") != []
            ):
                raise AuthContextError("identity capture does not match current credentials")
            for other in self._contexts.values():
                if (
                    other is not context and other.run_id == run_id
                    and other.origin == canonical and other.account_id != account_id
                    and other.observed_principal_id == expected_principal_id
                    and not other.invalidated
                ):
                    raise AuthContextError("principal is bound to another account")
            context.principal_id = expected_principal_id
            context.trusted_snapshot_id = snapshot
            context.trusted_until = expiry
            context.reviewed_roster_digest = reviewed_roster_digest
            self._trusted_bindings_used.add(binding_key)

    def register(
        self,
        context_id: str,
        *,
        origin: str,
        headers: dict[str, str] | None = None,
        principal_id: str = "",
        owned_object_ids: frozenset[str] | None = None,
        delegated_object_ids: frozenset[str] | None = None,
        spa_storage_key: str = "",
        spa_token_field: str = "",
        spa_user_id: str = "",
        operator_static: bool = False,
    ) -> None:
        """`operator_static`: an operator-configured context that serves the whole run with
        no run binding. Login flows leave it False; their context is unusable elsewhere until
        `finish_account_login` binds it to a run."""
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
        spa_fields = (spa_storage_key, spa_token_field, spa_user_id)
        if any(spa_fields) and (
            not all(spa_fields)
            or re.fullmatch(r"[A-Za-z0-9._-]{1,100}", spa_storage_key) is None
            or re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]{0,63}", spa_token_field) is None
            or not _canonical_uuid(spa_user_id)
            or not any(name.lower() == "authorization" and value.startswith("Bearer ")
                       for name, value in normalized.items())
        ):
            raise AuthContextError("invalid browser SPA session metadata")
        if urlsplit(origin).path not in {"", "/"} or "?" in origin or "#" in origin:
            raise AuthContextError("Expected a bare HTTP origin")
        with self._lock:
            if context_id in self._contexts:
                raise AuthContextError("Duplicate auth context")
            if self._secret_observer is not None:
                self._secret_observer(_credential_values(normalized, cookies))
            self._insert_context(context_id, _AuthContext(
                canonical,
                normalized,
                cookies,
                principal_id,
                frozenset(owned_object_ids) if owned_object_ids is not None else None,
                frozenset(delegated_object_ids) if delegated_object_ids is not None else None,
                spa_storage_key=spa_storage_key,
                spa_token_field=spa_token_field,
                spa_user_id=spa_user_id,
                operator_static=operator_static,
                cookie_credentials=bool(cookies),
            ))

    def _insert_context(self, context_id: str, context: _AuthContext) -> None:
        """The only assignment into `_contexts`: records the ID in the ever-registered set in
        the same locked block. Callers hold `_lock` and have already checked uniqueness."""
        with self._lock:
            self._contexts[context_id] = context
            self._ever_registered.add(context_id)

    def ever_registered_context_ids(self) -> frozenset[str]:
        """Every context ID ever registered in this store, including released ones."""
        with self._lock:
            return frozenset(self._ever_registered)

    def account_lease_states(
        self, run_id: str, origins: Sequence[str]
    ) -> tuple[tuple[str, str, str], ...]:
        """(canonical origin, alias, state) for each bound account of `run_id` in `origins`.

        A scheduling signal only: no context ID, credential or principal is returned. A binding
        whose context is missing (or was released) is not returned.
        """
        canonical: set[str] = set()
        for origin in origins:
            try:
                canonical.add(_origin(origin))
            except AuthContextError:
                continue
        rows: list[tuple[str, str, str]] = []
        with self._lock:
            now = time.monotonic()
            for key, context_id in self._account_contexts.items():
                bound_run, bound_origin, account_id = key
                if bound_run != run_id or bound_origin not in canonical:
                    continue
                context = self._contexts.get(context_id)
                if context is None:
                    continue
                alias = self._planner_account_aliases.get(key, account_id)
                rows.append((bound_origin, alias, self._lease_state(context, now)))
        return tuple(sorted(rows))

    def exists(self, context_id: str) -> bool:
        return context_id in self._contexts

    @contextmanager
    def exclusive(self) -> Iterator[None]:
        """Hold the store lock across several reads that must agree (Iter42 A3: the sole
        account selected and the lease or candidate it is used for). Reentrant; never hold it
        across a network request."""
        with self._lock:
            yield

    def usable_for(self, context_id: object, *, run_id: str, origin: str) -> bool:
        """True when `context_id` may authenticate a replay of a request to `origin` in
        `run_id` (the planner run that owns account contexts, `cookie_run_id`).

        The context must exist, be bound to the same canonical origin and not be
        invalidated, and belong to `run_id`. Only a context registered with
        `operator_static=True` and no run binding serves any run: a login context that is
        registered but not yet bound (`finish_account_login`) has no run and never passes.
        Lease freshness is left to `inject`, which may require an identity GET first."""
        if not isinstance(context_id, str) or not context_id:
            return False
        if not isinstance(run_id, str) or not run_id:
            return False
        try:
            canonical = _origin(origin)
        except (AuthContextError, ValueError):
            return False
        with self._lock:
            context = self._contexts.get(context_id)
            return (
                context is not None
                and not context.invalidated
                and context.origin == canonical
                and (
                    context.run_id == run_id
                    or (context.operator_static and not context.run_id)
                )
            )

    def principal_id(self, context_id: str) -> str:
        """Return the trusted principal registered for an auth context."""
        with self._lock:
            context = self._get(context_id)
            if not context.account_id:
                return context.principal_id if not context.invalidated else ""
            if (
                context.invalidated or context.revalidation_pending
                or context.verified_until <= time.monotonic()
                or context.trusted_until is None
                or datetime.now(UTC) >= context.trusted_until
                or self._account_contexts.get(
                    (context.run_id, context.origin, context.account_id)
                ) != context_id
            ):
                self._clear_trusted_principal(context)
                return ""
            try:
                current_snapshot = self.snapshot_id(
                    context_id, context.origin + "/api/users/me"
                )
                if current_snapshot != context.trusted_snapshot_id:
                    self._clear_trusted_principal(context)
                    return ""
            except AuthContextError:
                self._clear_trusted_principal(context)
                return ""
            return context.principal_id

    def trusted_principal_for(
        self, context_id: str, run_id: str, account_id: str, origin: str
    ) -> str:
        """Return current operator-bound principal for this exact account scope."""
        canonical = _origin(origin)
        with self._lock:
            context = self._get(context_id)
            if (
                not account_id or not run_id or context.run_id != run_id
                or context.account_id != account_id or context.origin != canonical
                or self._account_contexts.get((run_id, canonical, account_id)) != context_id
            ):
                return ""
            return self.principal_id(context_id)

    def trusted_principal_binding(self, context_id: str) -> tuple[str, str, str]:
        """Current operator-bound (principal, roster digest, auth snapshot)."""
        with self._lock:
            context = self._get(context_id)
            principal = self.principal_id(context_id) if context.account_id else ""
            if not principal:
                return ("", "", "")
            return (principal, context.reviewed_roster_digest, context.trusted_snapshot_id)

    def observed_principal_id(self, context_id: str) -> str:
        """Return the UUID observed under this context, without a trust assertion."""
        with self._lock:
            return self._get(context_id).observed_principal_id

    def host_verified_principal(self, context_id: str) -> str:
        """Identity the host itself observed and published for a login context, or "".

        Nonempty only for a context that `browser_login` bound to one run account and whose
        identity GET `auth_context_handoff` published: the account still maps to this context,
        the context was not invalidated, no revalidation is pending, and the published
        principal is still bound to this account alone. The lease may have run out since:
        `inject` refuses every non-identity request of an expired lease, so a stored request
        of this context was sent while it held, and a context never changes its principal.

        This is the token's observed identity. It is no operator roster and no ownership
        statement; callers that need either must not read it as one.
        """
        with self._lock:
            context = self._get(context_id)
            principal = context.observed_principal_id
            if (
                not context.account_id or not context.run_id or context.invalidated
                or context.revalidation_pending or not principal
                or not context.verified_identity_proof_id
                or self._account_contexts.get(
                    (context.run_id, context.origin, context.account_id)
                ) != context_id
                or self._principal_accounts.get(
                    (context.run_id, context.origin, principal)
                ) != context.account_id
            ):
                return ""
            return principal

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
        a_principal, b_principal = self.principal_id(left), self.principal_id(right)
        if not a_principal or not b_principal:
            return "unverified"
        return "distinct" if a_principal != b_principal else "same"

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
        if context.invalidated:
            raise AuthContextError("auth context was invalidated")
        if context.xss_cookie_session and context.verified_until <= time.monotonic():
            raise AuthContextError("XSS cookie session verification expired")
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
                if context.identity_attempts >= _IDENTITY_ATTEMPT_LIMIT:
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

    def inject_variant(
        self, context_id: str, url: str, headers: dict[str, str], variant: CredentialVariant,
        *, method: str = "GET", register_secrets: Callable[[Sequence[str]], None],
    ) -> dict[str, str]:
        """The headers of one request carrying `variant` of this context's credential.

        Seam signature (Coverage Unlock Slice 0); the body is Slice 3 (ENH-09). Contract for the
        body, fixed here: build the credential part from the variant's carrier alone (T1), keep
        the context's non-credential headers, refuse a caller header `inject` would refuse, and
        pass every forged or mutated credential value to `register_secrets` **before**
        returning (R2), so `send_recorded` has registered it in the run's secret index before
        the request is sent. It never changes the stored context: no cookie update, lease,
        identity attempt or invalidation (R3); `send_recorded` itself skips all of those for a
        variant request. Every refusal raises `AuthContextError` with a public reason.

        Until the body lands every variant is refused, so nothing is sent."""
        del context_id, url, headers, variant, method, register_secrets
        # A literal, as tests/test_auth_context_store.py reads every raised reason from source.
        raise AuthContextError("credential variant is unavailable")

    def cookie_auth_possible(self, context_id: str) -> bool:
        """False only for a header-authenticated context no cookie may authenticate.

        Such a context carries a credential header, was configured without cookies, is no
        cookie session, and holds no session-like cookie. `update_cookies` keeps every
        non-credential response cookie out of it, so a server's preference cookie (for
        example `transferGrade`) never changes what the context sends or its snapshot."""
        with self._lock:
            context = self._contexts.get(context_id)
            if context is None:
                return True
            return self._cookie_auth_possible(context)

    @staticmethod
    def _cookie_auth_possible(context: _AuthContext) -> bool:
        # Any stored cookie is sent with every request and may authenticate it, whatever its
        # name: `update_cookies` only ever lets session-like cookies into a header context, so
        # a non-empty jar means the server once set one, even if that cookie is gone now.
        if context.xss_cookie_session or context.cookie_credentials or len(context.cookies.jar):
            return True
        return not any(
            name.lower() in _SECRET or is_sensitive_name(name) for name in context.headers
        )

    def update_cookies(self, context_id: str, url: str, response: httpx.Response) -> None:
        with self._lock:
            context = self._get(context_id)
            if _origin(url) != context.origin or response.request.url != httpx.URL(url):
                raise AuthContextError("Response origin or request URL mismatch")
            if not self._cookie_auth_possible(context):
                # A header-authenticated context keeps only cookies that may be session or
                # credential cookies; a non-credential preference cookie stays out of it.
                kept = [
                    ("Set-Cookie", value)
                    for value in response.headers.get_list("set-cookie")
                    if is_session_like_set_cookie(value)
                ]
                response = httpx.Response(
                    response.status_code, request=response.request, headers=kept
                )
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
            "principal_declared": bool(self.principal_id(context_id)),
            "authorization_inventory_declared": context.delegated_object_ids is not None,
        }

    def snapshot_id(self, context_id: str, url: str) -> str:
        """Opaque fingerprint of the current credential set for this destination."""
        context = self._get(context_id)
        if context.invalidated:
            raise AuthContextError("auth context was invalidated")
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
            self._planner_account_aliases.clear()
            self._planner_alias_accounts.clear()
            self._login_counts.clear()
            self._logins_in_progress.clear()
            self._identity_proofs.clear()
            self._trusted_bindings_used.clear()
            self._principal_accounts.clear()
            self._xss_cookie_contexts.clear()
            self._xss_login_counts.clear()
            self._xss_logins_in_progress.clear()

    def _get(self, context_id: str) -> _AuthContext:
        try:
            return self._contexts[context_id]
        except KeyError as exc:
            raise AuthContextError(f"unknown auth context: {context_id}") from exc



# Host-authored AuthContextError reasons a worker may read (BUG-15). Each is a fixed string
# raised in this module or `auth_contract`; none carries a credential, header value, cookie,
# account name, principal or context ID. `tests/test_auth_context_store.py` checks that every
# constant message raised there is listed, so a new reason is reviewed before it is shown.
PUBLIC_AUTH_REASONS = frozenset({
    "account context already exists; use auth_context_handoff with action='acquire' "
    "(not browser_login); if acquire reports the context is awaiting publication, retry "
    "acquire shortly",
    "account context binding mismatch",
    "account context does not need revalidation",
    "account login is already in progress",
    "account login refresh limit reached",
    "ambiguous reviewed object inventory",
    "auth context id must be nonempty and unique",
    "auth context origin does not match request origin",
    "Auth context registration changed",
    "auth context was invalidated",
    CREDENTIAL_VARIANT_UNAVAILABLE,
    "Duplicate auth context",
    "Expected a bare HTTP origin",
    "fresh identity check is required",
    "identity attempt is pending",
    "identity capture belongs to another run",
    "identity capture does not match current credentials",
    "identity capture is incomplete or stale",
    "identity capture is unavailable",
    "identity capture was already bound",
    "identity check retry limit reached",
    "identity GET is required before account reuse",
    "identity principal changed",
    "identity revalidation is unavailable",
    "identity transaction already used",
    "identity transaction was not the scoped check",
    "identity transaction was not verified",
    "invalid browser SPA session metadata",
    "Invalid configured Cookie header",
    "Invalid HTTP origin",
    "invalid operator binding",
    "Invalid PHPSESSID value",
    "invalid reviewed inventory scope",
    "invalid XSS cookie session scope",
    "Inventory origin mismatch",
    "no current verified account context",
    "no verified XSS cookie session is available",
    "owned and delegated object inventories must both be provided or both omitted",
    "principal is bound to another account",
    "Response origin or request URL mismatch",
    "reviewed inventory credentials changed",
    "reviewed owner or nondelegation proof missing",
    "run and account are required",
    "run and credential reference are required",
    "scoped identity transaction is required",
    "trusted principal prerequisites are missing",
    "untrusted identity endpoint",
    "verified SPA browser session is unavailable",
    "verified XSS cookie session already exists",
    "XSS browser session outside verified scope",
    "XSS cookie domain outside approved host",
    "XSS cookie login already in progress",
    "XSS cookie login refresh limit reached",
    "XSS cookie login reservation mismatch",
    "XSS cookie session verification expired",
})
# Messages built from runtime values: only the fixed lead-in is public. The value after it (a
# model-supplied context ID or header names) is dropped, whatever it holds.
PUBLIC_AUTH_REASON_PREFIXES = (
    "forbidden auth context header",
    "request must not override auth context headers",
    "unknown auth context",
)


def public_auth_reason(exc: BaseException) -> str:
    """The worker-visible reason of an `AuthContextError`, or "" when it has none.

    Only an exact reason from `PUBLIC_AUTH_REASONS`, or the fixed lead-in of a
    `PUBLIC_AUTH_REASON_PREFIXES` message, is returned; anything else (another class, extra
    arguments, text built elsewhere) yields "", so a token, cookie or password that reached
    an exception message can never be passed on through this function."""
    if not isinstance(exc, AuthContextError) or len(exc.args) != 1:
        return ""
    message = exc.args[0]
    if not isinstance(message, str):
        return ""
    if message in PUBLIC_AUTH_REASONS:
        return message
    for prefix in PUBLIC_AUTH_REASON_PREFIXES:
        if message.startswith(prefix + ":"):
            return prefix
    return ""

__all__ = (
    "CREDENTIAL_VARIANT_UNAVAILABLE",
    "OPERATOR_PHP_AUTH_CONTEXT_ID",
    "PUBLIC_AUTH_REASONS",
    "PUBLIC_AUTH_REASON_PREFIXES",
    "AuthContextError",
    "AuthContextStore",
    "CredentialVariant",
    "canonical_http_origin",
    "is_session_like_set_cookie",
    "public_auth_reason",
    "validate_php_session_value",
)
