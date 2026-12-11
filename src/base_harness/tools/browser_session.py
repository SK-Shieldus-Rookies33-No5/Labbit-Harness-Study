"""Reuse of a verified browser-login account context by the browser E2E tools (Iteration 17).

Session mode never puts the real credential into the renderer. The host keeps the bearer and
cookies of one published, lease-fresh `browser_login` context and injects them per request
into the outgoing headers only; the page sees an opaque sentinel in `sessionStorage`.

Security contract (design v5, §3):

* One atomic snapshot (`AuthContextStore.session_section`): liveness and every handler-side
  grant spend happen in one store critical section (`SessionGate.authorize`).
* Every request is checked again immediately before it is fetched; a lost session never
  spends again and never sends a credential again.
* Every result leaves through `BrowserSessions.run_sealed`: masked against every value the
  call read, verified, and replaced by a fixed message when verification or masking fails.
* Catalog rows are masked and verified before they are inserted, and again, whole, every
  time a later observation (a probed or executed target URL) is written to them.
* Response bodies are screened whole before the renderer receives them; companion-status
  requests are sent host-side (no browser cookie jar) after a grant spent via `authorize`.
* Sensitive form values a call types join the seal and the egress screen (R2, Astra 6.2).
"""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import re
import secrets
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from ipaddress import ip_address
from threading import Lock
from typing import Any
from urllib.parse import urlsplit

from base_harness.auth_contract import canonical_http_origin
from base_harness.redaction import expand_literal_secrets, mask_text, sanitize_output_text
from base_harness.tools.auth import AuthContextStore, SessionCookie, SessionSnapshot
from base_harness.tools.builtin.common.browser_permissions import (
    forward_without_redirect,
    route_companion_status,
    secret_forms,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import PolicyDecision, ToolContext, ToolOutput

# Closed set of public messages. None of them carries a value from the call.
SESSION_UNAVAILABLE = "No reusable verified session is available"
PROFILE_UNAVAILABLE = "Session reuse is not available to this worker profile"
SESSION_FAILED = "Browser E2E session failed"
OUTPUT_WITHHELD = "Browser E2E session output withheld"
_PUBLIC_MESSAGES = frozenset({SESSION_UNAVAILABLE, PROFILE_UNAVAILABLE, SESSION_FAILED})

LOST_REASONS = frozenset({
    "revoked_or_expired", "credential_changed", "cookie_scope", "unauthorized_response",
    "login_redirect",
})
# Fields that only the login mode accepts; session mode rejects each by name.
SESSION_FORBIDDEN_FIELDS = (
    "login_url", "login_page_url", "credential_id", "user_selector", "password_selector",
    "login_submit_selector", "login_activations", "login_success_selector",
)
# Today's required list of browser_e2e_flow beyond the session-mode schema's.
FLOW_LOGIN_REQUIRED = (
    "login_url", "login_page_url", "credential_id", "user_selector", "password_selector",
    "login_submit_selector",
)
_BEARER = re.compile(r"Bearer ([A-Za-z0-9._~+/=-]{8,4096})\Z")
_MAX_HANDLE = 128
# A response body is screened whole before the renderer sees any byte of it; a body larger
# than this is withheld (never forwarded with an unscreened tail).
_MAX_SCREEN_BODY = 8 * 1024 * 1024
# Companion-status responses are small JSON documents; a larger one is withheld.
_MAX_COMPANION_BODY = 64 * 1024
_COMPANION_TIMEOUT_S = 5.0
_URLSAFE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
_STRIPPED_REQUEST_HEADERS = frozenset({"authorization", "cookie", "host", "content-length"})
_STRIPPED_RESPONSE_HEADERS = frozenset({
    "set-cookie", "set-cookie2", "content-length", "content-encoding", "transfer-encoding",
})
_CREDITABLE_TYPES = frozenset({"xhr", "fetch"})


class SessionUnavailable(Exception):
    """`str()` is one of a closed set of fixed messages; never a value from the call."""

    def __init__(self, message: str = SESSION_UNAVAILABLE) -> None:
        super().__init__(message if message in _PUBLIC_MESSAGES else SESSION_UNAVAILABLE)

    @property
    def public(self) -> str:
        return str(self)


class _Stop(Exception):
    def __init__(self, outcome: str) -> None:
        super().__init__(outcome)
        self.outcome = outcome


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


def _secure_transport(origin: str) -> bool:
    parts = urlsplit(origin)
    return parts.scheme == "https" or _is_loopback(parts.hostname or "")


def path_matches(cookie_path: str, request_path: str) -> bool:
    """RFC 6265 §5.1.4 path-match."""
    request_path = request_path or "/"
    if cookie_path == request_path:
        return True
    return request_path.startswith(cookie_path) and (
        cookie_path.endswith("/") or request_path[len(cookie_path):][:1] == "/"
    )


def cookie_in_scope(cookie: SessionCookie, origin: str) -> bool:
    """Whole-jar rule: exact host (never a parent domain), absolute path, Secure only where
    the transport is secure."""
    host = (urlsplit(origin).hostname or "").lower()
    domain = cookie.domain.lstrip(".").lower()
    # http.cookiejar stores a host-only cookie of a dotless host as "<host>.local".
    exact = domain == host or ("." not in host and domain == host + ".local")
    return (
        bool(host) and exact and cookie.path.startswith("/")
        and (not cookie.secure or _secure_transport(origin))
    )


def cookie_header(cookies: tuple[SessionCookie, ...], url: str, origin: str) -> str:
    """`Cookie` header for one URL, chosen by the `(name, domain, path)` triples."""
    path = urlsplit(url).path or "/"
    secure = _secure_transport(origin)
    picked = [
        (index, cookie) for index, cookie in enumerate(cookies)
        if path_matches(cookie.path, path) and (not cookie.secure or secure)
    ]
    picked.sort(key=lambda item: (-len(item[1].path), item[0]))
    return "; ".join(f"{cookie.name}={cookie.value}" for _index, cookie in picked)


def short_credential(snapshot: SessionSnapshot) -> bool:
    """A non-empty session cookie value shorter than `Seal.MIN_LENGTH`.

    Such a value can be neither masked nor screened without matching ordinary text, so the
    session is refused (fail closed) instead of being opened with an unsealed credential.
    """
    return any(
        cookie.value and len(cookie.value) < Seal.MIN_LENGTH for cookie in snapshot.cookies
    )


def mint_sentinel(token: str) -> str:
    """An opaque, non-credential stand-in of the token's shape; random per call."""
    parts = token.split(".")
    if len(parts) == 3 and all(parts):
        signature = "".join(secrets.choice(_URLSAFE) for _ in parts[2])
        while signature == parts[2]:
            signature = "".join(secrets.choice(_URLSAFE) for _ in parts[2])
        return f"{parts[0]}.{parts[1]}.{signature}"
    return "".join(secrets.choice(_URLSAFE) for _ in range(max(32, len(token))))


# --------------------------------------------------------------------------------------------
# Seal
# --------------------------------------------------------------------------------------------

# Catalog fields the catalog itself reads (identity, replay state, provenance). A seal that
# would rewrite one of their values refuses the row instead of storing a different schema.
_ROW_STRUCTURAL_FIELDS = frozenset({
    "candidate_id", "status", "kind", "auth_mode", "discovered_by", "session_ref",
    "credential_id", "account_id",
})
_ALNUM = re.compile(r"[A-Za-z0-9]")


def _key_carries(key: str, values: Iterable[str], min_length: int) -> bool:
    """A mapping key carries a value: any form of a value of `min_length` or more anywhere
    in the key; a form of a shorter value as a delimited token (not inside a run of letters
    and digits), so a typed "did" refuses `did` or `pin_did` but not `candidate_id`."""
    for value in values:
        for form in value_forms(value):
            if len(value) >= min_length:
                if form in key:
                    return True
                continue
            start = key.find(form)
            while start != -1:
                end = start + len(form)
                before = key[start - 1:start]
                after = key[end:end + 1]
                if not (before and _ALNUM.match(before)) and not (after and _ALNUM.match(after)):
                    return True
                start = key.find(form, start + 1)
    return False


def value_forms(value: str) -> frozenset[str]:
    """Every encoded form of one value that any screen in this module looks for.

    The union of `browser_permissions.secret_forms` (egress screen) and
    `redaction.expand_literal_secrets` (the run's output masker), so the egress screen, the
    response screen, masking and verification agree, e.g. on percent-encoded Unicode with
    lowercase hex digits (`%c3%a9` next to upper-case text).
    """
    if not value:
        return frozenset()
    forms: set[str] = {value, html.escape(value, quote=True), html.escape(value, quote=False)}
    forms.update(expand_literal_secrets((value,), min_length=1))
    for form in secret_forms(value):
        try:
            forms.add(form.decode("ascii"))
        except UnicodeDecodeError:
            forms.add(form.decode("utf-8", "replace"))
    return frozenset(form for form in forms if form)


def carries_value_form(data: bytes | str | None, values: Iterable[str]) -> bool:
    """True when `data` holds any of `values` in any form of `value_forms`."""
    if not data:
        return False
    blob = data.encode("utf-8", "surrogatepass") if isinstance(data, str) else data
    return any(
        form.encode("utf-8", "surrogatepass") in blob
        for value in values for form in value_forms(value)
    )



class Seal:
    """Values one session call has read; grows, never shrinks.

    `mask` rewrites every raw and encoded form; `verify` fails when any form remains,
    including both HTML-escaped forms (`html.escape(s, quote=True)` and `quote=False`).
    Session credentials (`add`) need at least 8 characters to be masked and verified; a
    session whose bearer or cookie is shorter is never opened (`short_credential`), so no
    credential is silently left out. Explicitly sensitive form values (`add_sensitive`)
    are masked and verified at any length: a 4-digit PIN is protected like a long one.
    Masking never rewrites a key; `verify_tree` refuses a key that carries a value.
    """

    MIN_LENGTH = 8

    def __init__(self) -> None:
        self._values: list[str] = []
        self._sensitive: list[str] = []
        self._lock = Lock()
        self.withheld_output_count = 0
        self.refused_catalog_count = 0
        # Host-stamped provenance a sealed row must carry unchanged (`bind_provenance`).
        self._provenance: dict[str, str] = {}

    def add(self, *values: str) -> None:
        with self._lock:
            for value in values:
                if isinstance(value, str) and value and value not in self._values:
                    self._values.append(value)

    def add_sensitive(self, *values: str) -> None:
        """Explicitly sensitive form values: no minimum length applies."""
        with self._lock:
            for value in values:
                if isinstance(value, str) and value and value not in self._sensitive:
                    self._sensitive.append(value)

    def bind_provenance(self, **fields: str) -> None:
        """The session's provenance (`account_id`, `session_ref`, ...): a row that states
        one of these fields with any other value is refused by `seal_row`."""
        with self._lock:
            self._provenance.update({key: str(value) for key, value in fields.items()})

    def credential_values(self) -> tuple[str, ...]:
        """Session credentials only (bearer, cookies, sentinel), never typed form values."""
        with self._lock:
            return tuple(value for value in self._values if len(value) >= self.MIN_LENGTH)

    def values(self) -> tuple[str, ...]:
        """Every value masked and verified: credentials, then sensitive form values."""
        credentials = self.credential_values()
        with self._lock:
            sensitive = tuple(value for value in self._sensitive if value not in credentials)
        return credentials + sensitive

    def _forms(self) -> tuple[str, ...]:
        forms: set[str] = set()
        for value in self.values():
            forms |= value_forms(value)
        return tuple(sorted(forms, key=lambda item: (-len(item), item)))

    def _mask_node(self, value: Any, forms: tuple[str, ...]) -> Any:
        if isinstance(value, str):
            return mask_text(value, forms)
        if isinstance(value, Mapping):
            # Keys are schema, never rewritten: a short typed value ("did") must not turn
            # `candidate_id` into another key. A key that carries a value fails `verify`.
            return {str(key): self._mask_node(item, forms) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [self._mask_node(item, forms) for item in value]
        if isinstance(value, (set, frozenset)):
            return sorted(self._mask_node(item, forms) for item in value)
        return value

    def mask(self, value: Any) -> Any:
        """Leaf-by-leaf masking of string values; keys and structure are preserved."""
        return self._mask_node(value, self._forms())

    def mask_string(self, text: str) -> str:
        return sanitize_output_text(mask_text(text, self._forms()))

    def verify(self, serialized: str) -> bool:
        """True only when no registered value remains in any known form."""
        values = self.values()
        return not values or not carries_value_form(serialized, values)

    def verify_tree(self, value: Any) -> bool:
        """`verify` for structured output: every string and scalar value is checked against
        every registered value, and every key too (`_key_carries`: a value shorter than
        `MIN_LENGTH` counts as a delimited token, so a schema word such as `candidate_id`
        survives a typed "did" while a key `did` or `pin_4821` is refused). Keys are never
        rewritten, so a key that carries a value refuses the whole tree."""
        values = self.values()
        if not values:
            return True

        def walk(node: Any) -> bool:
            if isinstance(node, Mapping):
                return all(
                    not _key_carries(str(key), values, self.MIN_LENGTH) and walk(item)
                    for key, item in node.items()
                )
            if isinstance(node, (list, tuple, set, frozenset)):
                return all(walk(item) for item in node)
            if node is None or isinstance(node, bool):
                return True
            return not carries_value_form(str(node), values)

        return walk(value)

    def apply(self, out: Any) -> ToolOutput:
        """Mask, then verify; any doubt becomes the fixed withheld error."""
        if isinstance(out, Mapping):
            masked: Any = self.mask(out)
            is_error = False
        elif isinstance(out, ToolOutput):
            if out.findings:
                return self._withheld()
            is_error = out.is_error
            text = out.content if isinstance(out.content, str) else ""
            parsed: Any = None
            if text[:1] in {"{", "["}:
                try:
                    parsed = json.loads(text)
                except ValueError:
                    parsed = None
            if isinstance(parsed, (dict, list)):
                masked = self.mask(parsed)
            else:
                content = self.mask_string(text)
                if not self.verify(content):
                    return self._withheld()
                return ToolOutput(content, is_error=is_error)
        else:
            return self._withheld()
        if not self.verify_tree(masked):
            return self._withheld()
        return ToolOutput(json.dumps(masked), is_error=is_error)

    def _withheld(self) -> ToolOutput:
        with self._lock:
            self.withheld_output_count += 1
        return ToolOutput(OUTPUT_WITHHELD, is_error=True)

    def seal_row(self, row: Mapping[str, Any]) -> dict[str, Any] | None:
        """Mask one catalog row and verify it before it may be stored.

        A seal that would change the row's schema is refused, never stored: keys are never
        rewritten, and a structural field (`_ROW_STRUCTURAL_FIELDS`) whose value masking
        would alter refuses the row instead. Once provenance is bound (`bind_provenance`),
        a row must state every bound field with the bound value: a differing or omitted
        field (e.g. no `session_ref`) refuses the row.
        """
        with self._lock:
            provenance = dict(self._provenance)
        masked = self.mask(row)
        if not isinstance(masked, dict) or set(masked) != {str(key) for key in row} or any(
            key in row and masked.get(key) != row[key] for key in _ROW_STRUCTURAL_FIELDS
        ) or any(
            row.get(key) != value for key, value in provenance.items()
        ) or not self.verify_tree(masked):
            with self._lock:
                self.refused_catalog_count += 1
            return None
        return masked


# --------------------------------------------------------------------------------------------
# Binding, document tokens, gate
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SessionBinding:
    context_id: str = field(repr=False)
    run_id: str
    origin: str
    account_id: str
    principal_id: str = field(repr=False)
    storage_key: str = field(repr=False)
    token_field: str = field(repr=False)
    spa_user_id: str = field(repr=False)
    token: str = field(repr=False)
    sentinel: str = field(repr=False)
    session_ref: str = ""

    @property
    def owner(self) -> tuple[str, ...]:
        return ("session", self.origin, self.account_id, self.principal_id)


@dataclass(frozen=True, slots=True)
class DocToken:
    generation: int
    page_url: str


@dataclass(frozen=True, slots=True)
class _Stamp:
    generation: int
    is_main: bool
    issuer_url: str
    creditable: bool
    resource_type: str
    navigation: bool


class SessionGate:
    """Per-call gate: liveness, spending, request swap and document provenance."""

    def __init__(
        self, auth_store: AuthContextStore, binding: SessionBinding, seal: Seal,
        *, store: TransactionStore | None = None, worker_run_id: str = "",
        companion_fetcher: Callable[..., Any] | None = None,
    ) -> None:
        self.binding = binding
        self.seal = seal
        self.lost_reason = ""
        self._auth = auth_store
        self._store = store
        self._worker_run_id = worker_run_id
        self._lock = Lock()
        self._inflight = Lock()
        self._generation = 0
        self._page_url = ""
        self._credits: dict[int, int] = {}
        self._page: Any = None
        self._browser_context: Any = None
        self._presented = False
        # Sensitive form values typed by this call: refused in every URL, header and companion
        # request, and in every request body except the one that submits them.
        self._sensitive: list[str] = []
        self._companion_fetcher = companion_fetcher or host_companion_fetch
        # Routes this gate is handling right now, each with its `_AuthRoute` (whose
        # `resolved` says the browser already took a fulfilment or abort). Closing the page
        # while one is paused lets Chromium release it unrouted, so `close_page` aborts each
        # first. `_gone` records a page close or renderer crash seen by the browser.
        self._open_routes: list[tuple[Any, _AuthRoute]] = []
        self._gone = False
        self._counters: dict[str, int] = {
            "swapped_request_count": 0, "refused_request_count": 0,
            "withheld_response_count": 0, "concurrent_aborted_count": 0,
            "session_lost_spend_count": 0, "companion_request_count": 0,
        }

    @property
    def account_label(self) -> str:
        """Model-visible label of the bound account: the auth store's display alias of a
        credential-reference login, else the account ID itself. `binding.account_id` may be a
        private operator username; it stays host-side (owner keys, seal provenance, catalog)."""
        label = getattr(self._auth, "account_label", None)
        if label is None:
            return self.binding.account_id
        return label(self.binding.run_id, self.binding.origin, self.binding.account_id)

    # -- liveness ------------------------------------------------------------------------

    def _count(self, key: str, amount: int = 1) -> None:
        with self._lock:
            self._counters[key] = self._counters.get(key, 0) + amount

    def _lose(self, reason: str) -> None:
        with self._lock:
            if not self.lost_reason:
                self.lost_reason = reason if reason in LOST_REASONS else "revoked_or_expired"

    def _read(self, snapshot: SessionSnapshot) -> None:
        """Every value a check reads joins the seal (and the run's secret fingerprints)."""
        values = [snapshot.bearer, *(cookie.value for cookie in snapshot.cookies)]
        if snapshot.bearer.startswith("Bearer "):
            values.append(snapshot.bearer[7:])
        fresh = [value for value in values if value and value not in self.seal.values()]
        self.seal.add(*values)
        if fresh and self._store is not None and self._worker_run_id:
            with suppress(Exception):
                self._store.register_run_secrets(self._worker_run_id, *fresh)

    def _current(self, snapshot: SessionSnapshot, url: str) -> bool:
        """The binding still holds for `url`; sets `lost_reason` on a loss."""
        if self.lost_reason:
            return False
        try:
            if canonical_http_origin(url) != self.binding.origin:
                self._count("refused_request_count")
                return False  # refused, not a loss
        except Exception:
            self._count("refused_request_count")
            return False
        self._read(snapshot)
        if not snapshot.active or snapshot.origin != self.binding.origin:
            self._lose("revoked_or_expired")
            return False
        if not hmac.compare_digest(
            snapshot.bearer.encode(), ("Bearer " + self.binding.token).encode(),
        ):
            self._lose("credential_changed")
            return False
        if not all(cookie_in_scope(cookie, self.binding.origin) for cookie in snapshot.cookies):
            self._lose("cookie_scope")
            return False
        if short_credential(snapshot):
            self._lose("credential_changed")  # a credential the seal cannot cover
            return False
        return True

    def check(self, url: str) -> tuple[bool, str]:
        """A fresh snapshot, no spend: (current, Cookie header for `url`)."""
        with self._auth.session_section(
            self.binding.context_id, run_id=self.binding.run_id,
        ) as snapshot:
            if not self._current(snapshot, url):
                return False, ""
            return True, cookie_header(snapshot.cookies, url, self.binding.origin)

    def authorize(
        self, url: str, spend: Callable[[], bool], *, companion: bool = False,
    ) -> bool:
        """The only way session mode spends a handler-side grant: liveness, then spend, in
        one auth-store critical section. `spend` may only call `guard_check`.

        `companion=True` is the loopback companion-status endpoint: it is never the session
        origin, so liveness is read for the session origin while `url` is still screened.
        """
        if self.lost_reason:
            self._count("session_lost_spend_count")
            return False
        if self._carries_secret(url):
            self._count("refused_request_count")
            return False  # refused before any grant is spent
        liveness_url = self.binding.origin + "/" if companion else url
        with self._auth.session_section(
            self.binding.context_id, run_id=self.binding.run_id,
        ) as snapshot:
            if not self._current(snapshot, liveness_url):
                if self.lost_reason:
                    self._count("session_lost_spend_count")
                return False
            return bool(spend())

    # -- browser wiring ------------------------------------------------------------------

    def init_script(self) -> str:
        binding = self.binding
        return (
            "(() => {"
            "if (window !== window.top || location.origin !== "
            f"{json.dumps(binding.origin)}) return;"
            "try { const pair = Object.create(null);"
            f"pair[{json.dumps(binding.token_field)}] = {json.dumps(binding.sentinel)};"
            f"pair.user = {{id:{json.dumps(binding.spa_user_id)}}};"
            f"sessionStorage.setItem({json.dumps(binding.storage_key)},"
            "JSON.stringify(pair)); } catch (_) {}"
            "})();"
        )

    def install(self, browser_context: Any, page: Any) -> None:
        """Bind the gate to one fresh context and its one page."""
        if browser_context.cookies():
            raise SessionUnavailable()
        self._browser_context = browser_context
        self._page = page
        browser_context.add_init_script(script=self.init_script())

        def on_page(other: Any) -> None:
            if other is not page:
                with suppress(Exception):
                    other.close()

        def on_frame(frame: Any) -> None:
            try:
                if frame == page.main_frame:
                    self.bump()
            except Exception:
                self.bump()

        browser_context.on("page", on_page)
        page.on("framenavigated", on_frame)
        page.on("crash", lambda *_args: self._mark_gone())
        page.on("close", lambda *_args: self._mark_gone())

    def _mark_gone(self) -> None:
        with self._lock:
            self._gone = True
        self.bump()

    def renderer_gone(self) -> bool:
        """The bound page was closed or its renderer crashed: nothing fulfilled can reach it."""
        with self._lock:
            if self._gone:
                return True
        page = self._page
        if page is None:
            return False
        try:
            return bool(page.is_closed())
        except Exception:
            return True

    def abort_inflight(self, *, strict: bool = True) -> int:
        """Abort every route this gate is still handling; returns how many it aborted.

        A route paused in the browser while its page closes is released by Chromium and
        sent unrouted (without the host credential, but as a second copy of the request).
        Aborting first resolves it in the browser, so the only copy is the host's own.
        A route whose fulfilment already returned is resolved and skipped. When an abort
        fails, every other route is still tried, then `RouteUnresolved` is raised
        (`strict=True`), so no caller closes the page over a route still paused.
        `strict=False` is for teardown only, which closes the whole browser (that does not
        release paused requests; only a page close does) and must not be skipped.
        """
        with self._lock:
            entries = list(self._open_routes)
        aborted = unresolved = 0
        for route, wrapped in entries:
            if wrapped.resolved:
                continue
            try:
                route.abort()
            except Exception:
                unresolved += 1
                continue
            wrapped.resolved = True
            aborted += 1
        if unresolved and strict:
            raise RouteUnresolved()
        return aborted

    def guard_route(self, handler: Callable[[Any], None]) -> Callable[[Any], None]:
        """A route handler that never leaves its route paused: any exception aborts the
        route (best effort) before it propagates, so neither a later page close nor a crash
        can release the request unrouted."""

        def guarded(route: Any) -> None:
            try:
                handler(route)
            except Exception:
                with suppress(Exception):
                    route.abort()
                raise

        return guarded

    def close_page(self) -> None:
        """The only way session mode closes its page: abort every route in flight, then
        close. A route that could not be aborted raises `RouteUnresolved` and the page is
        left open (never closed over a paused request)."""
        self.abort_inflight(strict=True)
        page = self._page
        if page is not None:
            with suppress(Exception):
                page.close()

    def bump(self) -> None:
        with self._lock:
            self._generation += 1

    def begin_page(self, page: Any, page_url: str) -> None:
        with self._lock:
            self._generation += 1
            self._page_url = page_url

    def document(self, page: Any) -> DocToken | None:
        try:
            current_url = page.url
        except Exception:
            return None
        with self._lock:
            if current_url != self._page_url:
                return None
            return DocToken(self._generation, self._page_url)

    def credited(self, doc: DocToken | None) -> int:
        if doc is None:
            return 0
        with self._lock:
            if doc.generation != self._generation or doc.page_url != self._page_url:
                return 0
            return self._credits.get(doc.generation, 0)

    @property
    def presented(self) -> bool:
        return self._presented

    def counters(self) -> dict[str, int]:
        with self._lock:
            counters = dict(self._counters)
        counters["withheld_output_count"] = self.seal.withheld_output_count
        counters["refused_catalog_count"] = self.seal.refused_catalog_count
        return counters

    def _stamp(self, request: Any) -> _Stamp:
        try:
            resource_type = str(request.resource_type)
        except Exception:
            resource_type = ""
        try:
            frame = request.frame
            navigation = bool(request.is_navigation_request())
            is_main = self._page is not None and frame == self._page.main_frame
            issuer = frame.url
            if navigation and is_main:
                self.bump()  # a main-frame navigation request starts a new document
            with self._lock:
                generation = self._generation
            return _Stamp(generation, is_main, issuer, True, resource_type, navigation)
        except Exception:
            with self._lock:
                generation = self._generation
            return _Stamp(generation, False, "", False, resource_type, False)

    def _credit(self, stamp: _Stamp, status: int) -> None:
        with self._lock:
            if (
                stamp.creditable and stamp.is_main and not stamp.navigation
                and stamp.resource_type in _CREDITABLE_TYPES
                and 200 <= status < 300
                and stamp.issuer_url == self._page_url
                and stamp.generation == self._generation
                and not self.lost_reason
            ):
                self._credits[stamp.generation] = self._credits.get(stamp.generation, 0) + 1

    def add_sensitive(self, *values: str) -> None:
        """A sensitive form value this call is about to type: it joins the seal (output
        masking, sealed rows) and the egress screen before the renderer ever holds it.

        No minimum length: an explicitly sensitive value (a 4-digit PIN, a short
        `value_env`) is never dropped; a short value may over-refuse, never under-protect.
        """
        fresh = [value for value in values if isinstance(value, str) and value]
        with self._lock:
            for value in fresh:
                if value not in self._sensitive:
                    self._sensitive.append(value)
        self.seal.add_sensitive(*fresh)
        if fresh and self._store is not None and self._worker_run_id:
            with suppress(Exception):
                self._store.register_run_secrets(self._worker_run_id, *fresh)

    def _carries_secret(
        self, data: bytes | str | None, *, sentinel: bool = True, sensitive: bool = True,
        allow: tuple[str, ...] | list[str] = (),
    ) -> bool:
        """Egress screen. `sensitive=False` screens only session credentials (a response the
        renderer receives may echo what it typed); `allow` exempts the typed values a request
        body legitimately submits.

        Exclusions (`sensitive=False`, `allow`) apply only to typed values; a session
        credential is always screened, even when the same string was also typed or allowed.
        """
        with self._lock:
            typed = list(self._sensitive)
        values = [self.binding.token, *self.seal.credential_values()]
        if sentinel:
            values.append(self.binding.sentinel)
        if sensitive:
            allowed = set(allow)
            values.extend(value for value in typed if value not in allowed)
        return carries_value_form(data, [value for value in dict.fromkeys(values) if value])

    def _hop_safe(self, url: str) -> bool:
        try:
            same_origin = canonical_http_origin(url) == self.binding.origin
        except Exception:
            same_origin = False
        if not same_origin or self._carries_secret(url):
            self._count("refused_request_count")
            return False
        return True

    def _refuse(self, route: Any) -> str:
        self._count("refused_request_count")
        with suppress(Exception):
            route.abort()
        return "refused"

    def forward(
        self, route: Any, allow_get_hop: Callable[[str], bool], *, post_body_ok: bool = False,
        body_values: tuple[str, ...] | list[str] = (),
    ) -> str:
        """`forward_dispatch` without the per-call dispatch flag."""
        return self.forward_dispatch(
            route, allow_get_hop, post_body_ok=post_body_ok, body_values=body_values,
        )[0]

    def forward_dispatch(
        self, route: Any, allow_get_hop: Callable[[str], bool], *, post_body_ok: bool = False,
        body_values: tuple[str, ...] | list[str] = (),
        on_dispatch: Callable[[], None] | None = None,
    ) -> tuple[str, bool]:
        """Send one routed request with host-side credentials: `(outcome, sent)`.

        `body_values` are the sensitive values this request's body submits; every other
        sensitive value and every credential form is still refused in the body.
        `outcome` is "delivered" | "redirect_blocked" | "withheld" | "refused" |
        "session_lost" | "response_lost" (handed to the network, then no response could be
        delivered, e.g. a fetch timeout). `sent` is whether this call's own request was
        handed to the network; it is per call, so a reentrant route cannot overwrite it.
        `on_dispatch` runs once, immediately before this call's own request is handed to
        `route.fetch` (after every screen and the liveness check), so a caller records a
        send even when the call later raises, and never records one for a pre-send failure.
        """
        request = route.request
        if self.lost_reason:
            with suppress(Exception):
                route.abort()
            return "session_lost", False
        outcome = self._forward(
            route, request, allow_get_hop, post_body_ok, body_values, on_dispatch,
        )
        if isinstance(outcome, tuple):
            return outcome
        return outcome, False

    def _forward(
        self, route: Any, request: Any, allow_get_hop: Callable[[str], bool],
        post_body_ok: bool, body_values: tuple[str, ...] | list[str],
        on_dispatch: Callable[[], None] | None = None,
    ) -> str | tuple[str, bool]:
        """Screens, then dispatch; a plain string is an outcome reached before any send."""
        stamp = self._stamp(request)
        try:
            if self._page is not None and request.frame.page != self._page:
                return self._refuse(route)  # popups and foreign pages never send
        except Exception:
            return self._refuse(route)
        method = request.method
        if method not in {"GET", "HEAD"} and not (post_body_ok and method == "POST"):
            return self._refuse(route)
        headers = dict(request.headers)
        authorization = [value for key, value in headers.items() if key.lower() == "authorization"]
        swap = False
        if authorization:
            if len(authorization) != 1 or not hmac.compare_digest(
                authorization[0].encode(), ("Bearer " + self.binding.sentinel).encode(),
            ):
                return self._refuse(route)
            swap = True
        other_headers = "\n".join(
            f"{key}: {value}" for key, value in headers.items()
            if key.lower() != "authorization"
        )
        if self._carries_secret(request.url) or self._carries_secret(other_headers):
            return self._refuse(route)
        if method != "GET":
            try:
                body = request.post_data_buffer
            except Exception:
                return self._refuse(route)
            if body and self._carries_secret(body, allow=tuple(body_values)):
                return self._refuse(route)
        if swap and not self._inflight.acquire(blocking=False):
            self._count("concurrent_aborted_count")
            with suppress(Exception):
                route.abort()
            return "refused"
        wrapped = _AuthRoute(self, route, headers, swap, stamp, on_dispatch)
        with self._lock:
            self._open_routes.append((route, wrapped))
        try:
            outcome = forward_without_redirect(
                wrapped, lambda url: self._hop_safe(url) and allow_get_hop(url),
            )
            if wrapped.withheld:
                return "withheld", wrapped.sent
            if wrapped.lost:
                return "session_lost", wrapped.sent
            return outcome, wrapped.sent
        except _Stop as stop:
            if not wrapped.finished:
                wrapped.try_abort()
            return stop.outcome, wrapped.sent
        except Exception:
            if wrapped.finished:
                raise
            if not wrapped.sent:
                # Never leave a route paused: a page closing over it would release it.
                wrapped.try_abort()
                raise
            # Dispatched, then the response never reached the renderer (fetch timeout,
            # connection reset, body read failure): the write may have happened.
            wrapped.try_abort()
            return "response_lost", True
        finally:
            # Unregister only a route the browser confirmed resolved (a fulfilment that
            # returned, or an abort that succeeded). One whose fulfil and abort both failed
            # stays registered, so `close_page` raises `RouteUnresolved` instead of closing
            # the page over it.
            if wrapped.resolved:
                with self._lock, suppress(ValueError):
                    self._open_routes.remove((route, wrapped))
            if swap:
                self._inflight.release()

    def companion(
        self, route: Any, status_url: str, policy: Any, guard: Any, worker_run_id: str,
    ) -> bool:
        """Run `route_companion_status` (unedited) with no session credential on the wire.

        The companion endpoint is a separate local process, never the session origin:

        * its grant is spent only through `authorize(..., companion=True)` (liveness and
          spend in one store section), via a guard proxy handed to the handler;
        * its request is sent host-side with no cookie jar, so it neither reads nor writes
          the browser context's jar, and leaves without Authorization or Cookie;
        * one whose URL or remaining headers carry the sentinel, a credential form or a typed
          sensitive value is refused; its response is screened like any other.

        Returns whether the handler claimed the request.
        """
        wrapped = _CompanionRoute(self, route)
        try:
            return route_companion_status(
                wrapped, status_url, policy, _CompanionGuard(self, guard), worker_run_id,
            )
        except _Stop:
            if not wrapped.finished:
                with suppress(Exception):
                    route.abort()
            return True


@dataclass(frozen=True, slots=True)
class HostResponse:
    """A response fetched host-side; the shape `forward_without_redirect` reads."""

    status: int
    headers: Mapping[str, str]
    url: str
    content: bytes = field(repr=False, default=b"")

    def body(self) -> bytes:
        return self.content


def host_companion_fetch(*, url: str, method: str, headers: Mapping[str, str]) -> HostResponse:
    """Send one companion-status request from the host, outside the browser.

    A fresh client per request: no cookie jar is read or written (the browser context's jar
    never sees the companion), no redirect is followed, no proxy environment is used. A body
    over `_MAX_COMPANION_BODY` stops the call (fail closed).
    """
    import httpx

    with (
        httpx.Client(follow_redirects=False, trust_env=False,
                     timeout=_COMPANION_TIMEOUT_S) as client,
        client.stream(method, url, headers=dict(headers)) as response,
    ):
        chunks: list[bytes] = []
        size = 0
        for chunk in response.iter_bytes():
            size += len(chunk)
            if size > _MAX_COMPANION_BODY:
                raise _Stop("withheld")
            chunks.append(chunk)
        return HostResponse(
            status=response.status_code,
            headers={key.lower(): value for key, value in response.headers.items()},
            url=str(response.url), content=b"".join(chunks),
        )


class _CompanionGuard:
    """The guard `route_companion_status` sees in session mode: every grant it spends goes
    through `SessionGate.authorize(..., companion=True)`, so a lost session spends nothing."""

    def __init__(self, gate: SessionGate, guard: Any) -> None:
        self._gate = gate
        self._guard = guard

    def check(
        self, spec: Any, arguments: dict[str, Any], *, worker_run_id: str | None = None,
    ) -> PolicyDecision:
        url = arguments.get("url") if isinstance(arguments, Mapping) else None
        if not isinstance(url, str):
            return PolicyDecision(False, rule="session_gate", reason="companion URL missing")
        decided: list[PolicyDecision] = []

        def spend() -> bool:
            decision = self._guard.check(spec, arguments, worker_run_id=worker_run_id)
            decided.append(decision)
            return bool(decision.allowed)

        self._gate.authorize(url, spend, companion=True)
        if decided:
            return decided[0]
        return PolicyDecision(False, rule="session_gate",
                              reason="session companion request refused")


class _CompanionRoute:
    """The route `route_companion_status` drives in session mode: credentials removed, sent
    host-side (never through the browser context's request API and its cookie jar)."""

    def __init__(self, gate: SessionGate, route: Any) -> None:
        self._gate = gate
        self._route = route
        self.finished = False

    @property
    def request(self) -> Any:
        return self._route.request

    def abort(self, *args: Any, **kwargs: Any) -> None:
        self.finished = True
        self._route.abort(*args, **kwargs)

    def fetch(
        self, url: str | None = None, method: str | None = None, max_redirects: int = 0,
    ) -> Any:
        request = self._route.request
        target = url if url is not None else request.url
        headers = {
            key: value for key, value in dict(request.headers).items()
            if key.lower() not in _STRIPPED_REQUEST_HEADERS
        }
        header_text = "\n".join(f"{key}: {value}" for key, value in headers.items())
        if self._gate._carries_secret(target) or self._gate._carries_secret(header_text):
            self._gate._count("refused_request_count")
            raise _Stop("refused")
        self._gate._count("companion_request_count")
        try:
            return self._gate._companion_fetcher(
                url=target, method=method or request.method, headers=headers,
            )
        except _Stop:
            raise
        except Exception as exc:
            raise _Stop("refused") from exc

    def fulfill(
        self, *, response: Any = None, status: int | None = None,
        headers: Mapping[str, str] | None = None, body: bytes | None = None,
    ) -> None:
        if response is not None:
            status = int(response.status)
            pairs = dict(response.headers)
            body = response.body()
        else:
            pairs = dict(headers or {})
        body = body or b""
        kept = {
            key: value for key, value in pairs.items()
            if key.lower() not in _STRIPPED_RESPONSE_HEADERS
        }
        self.finished = True
        header_text = "\n".join(f"{key}: {value}" for key, value in kept.items())
        if len(body) > _MAX_COMPANION_BODY or self._gate._carries_secret(
            header_text, sensitive=False,
        ) or self._gate._carries_secret(body, sensitive=False):
            self._gate._count("withheld_response_count")
            self._route.fulfill(status=502, headers={}, body=b"")
            return
        self._route.fulfill(status=status, headers=kept, body=body)


class _AuthRoute:
    """The route `forward_without_redirect` drives: credentials are added per fetch."""

    def __init__(
        self, gate: SessionGate, route: Any, headers: dict[str, str], swap: bool, stamp: _Stamp,
        on_dispatch: Callable[[], None] | None = None,
    ) -> None:
        self._gate = gate
        self._route = route
        self._headers = {
            key: value for key, value in headers.items()
            if key.lower() not in _STRIPPED_REQUEST_HEADERS
        }
        self._swap = swap
        self._stamp = stamp
        self.finished = False
        self.withheld = False
        self.lost = False
        # The browser took a fulfilment or an abort for this route (no longer paused).
        self.resolved = False
        # Whether this route's own request was handed to the network (per call).
        self.sent = False
        self._on_dispatch = on_dispatch

    @property
    def request(self) -> Any:
        return self._route.request

    def try_abort(self) -> bool:
        """Abort the underlying route; `resolved` records a confirmed abort. A failed abort
        never clears an earlier confirmed fulfilment."""
        try:
            self._route.abort()
        except Exception:
            return False
        self.resolved = True
        return True

    def _clear_jar(self) -> None:
        context = self._gate._browser_context
        if context is not None:
            context.clear_cookies()

    def fetch(
        self, url: str | None = None, method: str | None = None, max_redirects: int = 0,
    ) -> Any:
        target = url if url is not None else self._route.request.url
        # Browser I/O (clearing the jar) happens before the liveness read; between the read
        # and the dispatch below there is no browser call, only local header assembly.
        self._clear_jar()
        current, cookies = self._gate.check(target)
        if not current:
            raise _Stop("session_lost" if self._gate.lost_reason else "refused")
        headers = dict(self._headers)
        if self._swap:
            headers["authorization"] = "Bearer " + self._gate.binding.token
            self._gate._presented = True
            self._gate._count("swapped_request_count")
        if cookies:
            headers["cookie"] = cookies
        options: dict[str, Any] = {"url": target, "headers": headers, "max_redirects": 0}
        if method is not None:
            options["method"] = method
        if not self.sent:
            if self._on_dispatch is not None:
                self._on_dispatch()
            self.sent = True
        try:
            return self._route.fetch(**options)
        finally:
            self._clear_jar()

    def fulfill(
        self, *, response: Any = None, status: int | None = None,
        headers: Mapping[str, str] | None = None, body: bytes | None = None,
    ) -> None:
        gate = self._gate
        if response is not None:
            status = int(response.status)
            pairs = list(getattr(response, "headers_array", None) or [
                {"name": key, "value": value} for key, value in response.headers.items()
            ])
            body = response.body()
        else:
            pairs = [{"name": key, "value": value} for key, value in (headers or {}).items()]
            body = body or b""
        kept = {
            pair["name"]: pair["value"] for pair in pairs
            if pair["name"].lower() not in _STRIPPED_RESPONSE_HEADERS
        }
        # `finished` is set only once the renderer accepted the fulfilment: a fulfil that
        # raises (renderer or page closed) leaves the send as "response_lost".
        if self._swap and status == 401:
            gate._lose("unauthorized_response")
            self.lost = True
            self._route.fulfill(status=401, headers={}, body=b"")
            self._delivered()
            return
        header_text = "\n".join(f"{key}: {value}" for key, value in kept.items())
        # The whole body is screened before any of it is released; a body too large to
        # screen is withheld, never forwarded with an unscreened tail.
        reflected = (
            len(body) > _MAX_SCREEN_BODY
            or gate._carries_secret(header_text, sentinel=False, sensitive=False)
            or gate._carries_secret(body, sentinel=False, sensitive=False)
            or _reflects_bearer(body, gate.binding.token)
        )
        if reflected:
            gate._count("withheld_response_count")
            self.withheld = True
            self._route.fulfill(status=502, headers={}, body=b"")
            self._delivered()
            return
        self._route.fulfill(status=status, headers=kept, body=body)
        self._delivered()
        if self._swap and status is not None:
            gate._credit(self._stamp, status)


    def _delivered(self) -> None:
        """Playwright's `route.fulfill` returns normally when the page already closed or
        crashed (the target-closed race is swallowed): count it delivered only while the
        page is still live, otherwise the send is "response_lost"."""
        self.resolved = True  # `route.fulfill` returned: the route is no longer paused
        if self._gate.renderer_gone():
            raise _RendererGone()
        self.finished = True


class RouteUnresolved(Exception):
    """An in-flight route could not be aborted; the page must not be closed over it."""


class _RendererGone(Exception):
    """The renderer was gone when a fulfilment returned; never carries call data."""


def _reflects_bearer(body: bytes, token: str) -> bool:
    from base_harness.tools.builtin.common.e2e_body import _contains_bearer_form

    try:
        return _contains_bearer_form(body, token)
    except Exception:
        return True


# --------------------------------------------------------------------------------------------
# Run-level owner
# --------------------------------------------------------------------------------------------


class BrowserSessions:
    """One per session-reuse run; built by `default_tools`, bound to workers by the host."""

    def __init__(
        self,
        auth_store: AuthContextStore,
        store: TransactionStore,
        policy: Any,
        *,
        eligible_profiles: Mapping[str, frozenset[str]],
        companion_fetcher: Callable[..., Any] | None = None,
    ) -> None:
        self._auth = auth_store
        self._companion_fetcher = companion_fetcher
        self._store = store
        self._policy = policy
        self._eligible = {name: frozenset(ids) for name, ids in eligible_profiles.items()}
        self._lock = Lock()
        self._bound: dict[str, str] = {}
        self._leases: dict[tuple[str, str], Lock] = {}

    @contextmanager
    def bind_worker(self, worker_run_id: str, profile_id: str) -> Iterator[None]:
        """Host only: record the worker's profile for the duration of its run."""
        with self._lock:
            previous = self._bound.get(worker_run_id)
            self._bound[worker_run_id] = profile_id
        try:
            yield
        finally:
            with self._lock:
                if previous is None:
                    self._bound.pop(worker_run_id, None)
                else:
                    self._bound[worker_run_id] = previous

    def bound_profile(self, worker_run_id: str) -> str | None:
        with self._lock:
            return self._bound.get(worker_run_id)

    def _require_profile(self, tool_name: str, context: ToolContext) -> None:
        profile = self.bound_profile(context.run_id)
        if profile is None or profile not in self._eligible.get(tool_name, frozenset()):
            raise SessionUnavailable(PROFILE_UNAVAILABLE)

    def _origin_of(self, url: object) -> str:
        if not isinstance(url, str):
            raise SessionUnavailable()
        try:
            origin = canonical_http_origin(url)
        except Exception as exc:
            raise SessionUnavailable() from exc
        parts = urlsplit(url)
        if parts.scheme != "https" and not _is_loopback(parts.hostname or ""):
            raise SessionUnavailable()
        if self._policy.url_scope_error("url", url) is not None:
            raise SessionUnavailable()
        return origin

    def _usable(self, snapshot: SessionSnapshot, origin: str) -> bool:
        return (
            snapshot.active and snapshot.origin == origin
            and _BEARER.fullmatch(snapshot.bearer) is not None
            and all(cookie_in_scope(cookie, origin) for cookie in snapshot.cookies)
            and not short_credential(snapshot)
        )

    def preflight_for(
        self, tool_name: str,
    ) -> Callable[[dict[str, Any], ToolContext], dict[str, Any]]:
        """`ToolSpec.resolve_arguments`: runs before the guard spends anything."""

        def preflight(args: dict[str, Any], context: ToolContext) -> dict[str, Any]:
            session = tool_name != "browser_e2e_flow" or "auth_context_id" in args
            if not session:
                missing = [name for name in FLOW_LOGIN_REQUIRED if name not in args]
                if missing:
                    raise ValueError(f"login mode requires {missing[0]}")
                return args
            self._require_profile(tool_name, context)
            present = [name for name in SESSION_FORBIDDEN_FIELDS if name in args]
            if present:
                raise ValueError(f"session mode does not accept {present[0]}")
            handle = args.get("auth_context_id")
            if not isinstance(handle, str) or not handle or len(handle) > _MAX_HANDLE:
                raise SessionUnavailable()
            origin = self._origin_of(args.get("url"))
            snapshot = self._auth.session_snapshot(
                handle, run_id=self._store.cookie_run_id(context.run_id),
            )
            if not self._usable(snapshot, origin):
                raise SessionUnavailable()
            return args

        return preflight

    @contextmanager
    def _open(
        self, tool_name: str, context: ToolContext, args: Mapping[str, Any], seal: Seal,
    ) -> Iterator[SessionGate]:
        self._require_profile(tool_name, context)
        handle = args.get("auth_context_id")
        if not isinstance(handle, str) or not handle or len(handle) > _MAX_HANDLE:
            raise SessionUnavailable()
        origin = self._origin_of(args.get("url"))
        run_id = self._store.cookie_run_id(context.run_id)
        with self._lock:
            lease = self._leases.setdefault((run_id, handle), Lock())
        if not lease.acquire(blocking=False):
            raise SessionUnavailable()
        try:
            snapshot = self._auth.session_snapshot(handle, run_id=run_id)
            if not self._usable(snapshot, origin):
                raise SessionUnavailable()
            token = snapshot.bearer[7:]
            sentinel = mint_sentinel(token)
            session_ref = hashlib.sha256("\0".join((
                "e2e-session-1", run_id, origin, snapshot.account_id,
                snapshot.principal_id, handle,
            )).encode()).hexdigest()[:16]
            binding = SessionBinding(
                context_id=handle, run_id=run_id, origin=origin,
                account_id=snapshot.account_id, principal_id=snapshot.principal_id,
                storage_key=snapshot.storage_key, token_field=snapshot.token_field,
                spa_user_id=snapshot.spa_user_id, token=token, sentinel=sentinel,
                session_ref=session_ref,
            )
            values = [token, snapshot.bearer, sentinel,
                      *(cookie.value for cookie in snapshot.cookies)]
            seal.add(*values)
            seal.bind_provenance(
                auth_mode="session", account_id=snapshot.account_id, session_ref=session_ref,
            )
            self._store.register_run_secrets(
                context.run_id, *[value for value in values if value],
            )
            yield SessionGate(
                self._auth, binding, seal, store=self._store, worker_run_id=context.run_id,
                companion_fetcher=self._companion_fetcher,
            )
        finally:
            lease.release()

    def run_sealed(
        self,
        tool_name: str,
        context: ToolContext,
        args: Mapping[str, Any],
        body: Callable[[SessionGate], ToolOutput | Mapping[str, Any]],
    ) -> ToolOutput:
        """The only entry to and the only exit from session mode.

        `seal.apply` runs inside the outer exception boundary: any failure while masking or
        verifying returns the fixed generic error, never unmasked content or exception text.
        """
        seal = Seal()
        try:
            try:
                with self._open(tool_name, context, args, seal) as gate:
                    out: Any = body(gate)
            except SessionUnavailable as exc:
                out = ToolOutput(exc.public, is_error=True)
            except Exception:
                out = ToolOutput(SESSION_FAILED, is_error=True)
            return seal.apply(out)
        except Exception:
            return ToolOutput(SESSION_FAILED, is_error=True)
