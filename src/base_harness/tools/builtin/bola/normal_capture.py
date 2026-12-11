"""Preview one bounded, authenticated UI request without sending its target.

Every browser upstream request needs an exact preapproved method, URL and count.
The expected GET or POST is aborted and remains a private lead until an approved
common HTTP sender makes a separate real transaction. JavaScript hints alone are
never executable request sources.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Lock
from typing import Any
from urllib.parse import urlsplit

from base_harness.bola_post_gate import prepared_request_digest
from base_harness.config import CredentialReference, PolicyConfig
from base_harness.redaction import mask_url
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.common.browser_login import (
    _STORAGE_CANDIDATES,
    _STORAGE_SNAPSHOT,
    BrowserLoginError,
    _origin,
    _storage_candidates,
    _validated_submit,
)
from base_harness.tools.builtin.common.browser_permissions import grant_scoped_loopback_access
from base_harness.tools.builtin.common.credential_refs import (
    PASSWORD_INPUT_ONLY_ERROR,
    CredentialResolutionError,
    build_credential_schema,
    is_password_input_handle,
    request_contains_secret_variant,
    resolve_login_credentials,
    secret_request_variants,
    snapshot_login_credentials,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec


@dataclass(frozen=True, slots=True)
class NormalRequestPreview:
    """One aborted browser GET/POST; not an observed source transaction."""

    preview_id: str
    worker_run_id: str
    auth_context_id: str
    auth_snapshot_id: str
    method: str
    url: str
    request_sha256: str
    expires_at: datetime
    headers: tuple[tuple[str, str], ...] = field(repr=False)
    raw_body: bytes = field(repr=False)
    run_id: str = ""
    intent_id: str = ""
    account_id: str = ""
    approval_ref: str = ""


class NormalRequestPreviewRegistry:
    def __init__(self) -> None:
        self._items: dict[str, NormalRequestPreview] = {}
        self._inflight: set[str] = set()
        self._consumed: set[str] = set()
        self._lock = Lock()

    def put(self, preview: NormalRequestPreview) -> None:
        with self._lock:
            if preview.preview_id in self._items:
                raise ValueError("duplicate preview")
            self._items[preview.preview_id] = preview

    def get(self, worker_run_id: str, preview_id: str) -> NormalRequestPreview | None:
        with self._lock:
            item = self._items.get(preview_id)
            if (
                item is None
                or item.worker_run_id != worker_run_id
                or datetime.now(UTC) >= item.expires_at
            ):
                return None
            return item

    def reserve(self, worker_run_id: str, preview_id: str) -> NormalRequestPreview | None:
        """Hold one preview during a send; no HTTP budget is consumed here."""
        with self._lock:
            item = self._items.get(preview_id)
            if (
                item is None or item.worker_run_id != worker_run_id
                or preview_id in self._inflight or preview_id in self._consumed
                or datetime.now(UTC) >= item.expires_at
            ):
                return None
            self._inflight.add(preview_id)
            return item

    def finish(self, preview_id: str, *, sent_or_uncertain: bool) -> None:
        with self._lock:
            if preview_id not in self._inflight:
                raise ValueError("preview is not reserved")
            self._inflight.remove(preview_id)
            if sent_or_uncertain:
                self._consumed.add(preview_id)


@dataclass(frozen=True, slots=True)
class BrowserObservation:
    method: str
    url: str
    headers: tuple[tuple[str, str], ...]
    body: bytes
    status: int | None
    response_headers: tuple[tuple[str, str], ...]
    response_body: bytes
    response_truncated: bool
    sent: bool
    requests_seen: int
    target_requests_seen: int
    token: str = field(repr=False)


ApprovalManifest = dict[tuple[str, str], int]
BrowserRunner = Callable[
    [dict[str, Any], PolicyConfig, float, ApprovalManifest, "NormalFlowLease"], BrowserObservation
]


@dataclass(frozen=True, slots=True)
class NormalFlowApproval:
    """Trusted, exact browser request grant for one run, worker and intent."""

    run_id: str
    worker_run_id: str
    intent_id: str
    approval_ref: str
    account_id: str
    method: str
    url: str
    max_calls: int
    expires_at: datetime


class NormalFlowLease:
    """A single browser attempt; only continued requests consume send grants."""

    def __init__(
        self,
        ledger: NormalFlowApprovalLedger,
        prefix: tuple[str, str, str, str],
        account_id: str,
        requests: ApprovalManifest,
        preview: tuple[str, str],
        login_url: str,
    ) -> None:
        self._ledger = ledger
        self._prefix = prefix
        self._account_id = account_id
        self._requests = requests.copy()
        self._consumed: dict[tuple[str, str], int] = {}
        self._preview = preview
        self._preview_consumed = False
        self._login_url = login_url
        self._closed = False

    def consume(self, method: str, url: str) -> bool:
        """Call immediately before route.continue_(); uncertain sends stay spent."""
        request = (method, url)
        ledger = self._ledger
        with ledger._lock:
            key = (*self._prefix, method, url)
            grant = ledger._grants.get(key)
            if (
                self._closed
                or grant is None
                or grant.expires_at <= datetime.now(UTC)
                or self._consumed.get(request, 0) >= self._requests.get(request, 0)
                or ledger._held.get(key, 0) < 1
            ):
                return False
            login = request == ("POST", self._login_url)
            login_key = (self._prefix[0], self._account_id)
            if login and ledger._login_used.get(login_key, 0) >= ledger._login_attempt_limit:
                return False
            ledger._held[key] -= 1
            ledger._used[key] = ledger._used.get(key, 0) + 1
            self._consumed[request] = self._consumed.get(request, 0) + 1
            if login:
                ledger._login_used[login_key] = ledger._login_used.get(login_key, 0) + 1
            return True

    def mark_preview(self) -> bool:
        """Mark one aborted target; never consumes an upstream send grant."""
        ledger = self._ledger
        with ledger._lock:
            method, url = self._preview
            key = (*self._prefix, method, url)
            grant = ledger._grants.get(key)
            if (
                self._closed
                or self._preview_consumed
                or grant is None
                or grant.expires_at <= datetime.now(UTC)
                or ledger._preview_held.get(key, 0) < 1
            ):
                return False
            ledger._preview_held[key] -= 1
            ledger._preview_used[key] = ledger._preview_used.get(key, 0) + 1
            self._preview_consumed = True
            return True

    def evidence_ready(self) -> bool:
        """The browser sent its approved login and aborted one target preview."""
        with self._ledger._lock:
            return self._consumed.get(("POST", self._login_url), 0) == 1 and self._preview_consumed

    def close(self) -> None:
        ledger = self._ledger
        with ledger._lock:
            if self._closed:
                return
            for (method, url), count in self._requests.items():
                key = (*self._prefix, method, url)
                ledger._held[key] -= count - self._consumed.get((method, url), 0)
            if not self._preview_consumed:
                method, url = self._preview
                ledger._preview_held[(*self._prefix, method, url)] -= 1
            self._closed = True


class NormalFlowApprovalLedger:
    """Atomically reserves all browser requests before opening a browser.

    Grants must be inserted by trusted application code after operator review;
    model arguments and auto-in-scope policy cannot create grants.
    """

    def __init__(self, *, login_attempt_limit: int = 2) -> None:
        self._grants: dict[tuple[str, str, str, str, str, str], NormalFlowApproval] = {}
        self._used: dict[tuple[str, str, str, str, str, str], int] = {}
        self._held: dict[tuple[str, str, str, str, str, str], int] = {}
        self._preview_used: dict[tuple[str, str, str, str, str, str], int] = {}
        self._preview_held: dict[tuple[str, str, str, str, str, str], int] = {}
        self._login_used: dict[tuple[str, str], int] = {}
        self._login_attempt_limit = login_attempt_limit
        self._lock = Lock()

    @staticmethod
    def _key(grant: NormalFlowApproval) -> tuple[str, str, str, str, str, str]:
        return (
            grant.run_id,
            grant.worker_run_id,
            grant.intent_id,
            grant.approval_ref,
            grant.method,
            grant.url,
        )

    def grant(self, approval: NormalFlowApproval) -> None:
        if (
            not all(
                (
                    approval.run_id,
                    approval.worker_run_id,
                    approval.intent_id,
                    approval.approval_ref,
                    approval.account_id,
                    approval.url,
                )
            )
            or approval.method not in {"GET", "POST"}
            or approval.max_calls < 1
            or approval.expires_at.tzinfo is None
            or urlsplit(approval.url).fragment
        ):
            raise ValueError("invalid exact normal flow approval")
        key = self._key(approval)
        with self._lock:
            if key in self._grants:
                raise ValueError("duplicate exact normal flow approval")
            self._grants[key] = approval

    def install_reviewed(self, approvals: tuple[NormalFlowApproval, ...]) -> None:
        """Atomically install a validated operator manifest; identical retries are safe."""
        with self._lock:
            if any(self._grants.get(self._key(item), item) != item for item in approvals):
                raise ValueError("conflicting exact normal flow approval")
            for item in approvals:
                self._grants[self._key(item)] = item

    def reserve(
        self,
        *,
        run_id: str,
        worker_run_id: str,
        intent_id: str,
        approval_ref: str,
        account_id: str,
        requests: ApprovalManifest,
        preview_method: str,
        preview_url: str,
        login_url: str,
    ) -> NormalFlowLease | None:
        """All-or-nothing temporary lease; no call budget spent yet."""
        if not requests or not all((run_id, worker_run_id, intent_id, approval_ref, account_id)):
            return None
        target = (preview_method, preview_url)
        if target in requests or any(count < 1 for count in requests.values()):
            return None
        with self._lock:
            now = datetime.now(UTC)
            grants: list[tuple[tuple[str, str, str, str, str, str], int]] = []
            for (method, url), count in requests.items():
                key = (run_id, worker_run_id, intent_id, approval_ref, method, url)
                grant = self._grants.get(key)
                if (
                    grant is None
                    or grant.account_id != account_id
                    or grant.expires_at <= now
                    or self._used.get(key, 0) + self._held.get(key, 0) + count > grant.max_calls
                ):
                    return None
                grants.append((key, count))
            preview_key = (run_id, worker_run_id, intent_id, approval_ref, *target)
            preview_grant = self._grants.get(preview_key)
            if (
                preview_grant is None
                or preview_grant.account_id != account_id
                or preview_grant.expires_at <= now
                or self._preview_used.get(preview_key, 0) + self._preview_held.get(preview_key, 0)
                >= preview_grant.max_calls
            ):
                return None
            login_key = (run_id, account_id)
            if (
                requests.get(("POST", login_url), 0) != 1
                or self._login_used.get(login_key, 0) >= self._login_attempt_limit
            ):
                return None
            for key, count in grants:
                self._held[key] = self._held.get(key, 0) + count
            self._preview_held[preview_key] = self._preview_held.get(preview_key, 0) + 1
            return NormalFlowLease(
                self,
                (run_id, worker_run_id, intent_id, approval_ref),
                account_id,
                requests,
                target,
                login_url,
            )

    def used(self, approval: NormalFlowApproval) -> int:
        with self._lock:
            return self._used.get(self._key(approval), 0)

    def login_attempts(self, run_id: str, account_id: str) -> int:
        with self._lock:
            return self._login_used.get((run_id, account_id), 0)


OperatorReviewProvider = Callable[..., tuple[NormalFlowApproval, ...] | None]


def _validate_reviewed_manifest(
    approvals: object,
    *,
    run_id: str,
    worker_run_id: str,
    intent_id: str,
    account_id: str,
    approval_ref: str,
    requests: ApprovalManifest,
    preview_method: str,
    preview_url: str,
) -> tuple[NormalFlowApproval, ...] | None:
    """Reject extra URLs and any scope, count or expiry mismatch before installation."""
    if not isinstance(approvals, tuple):
        return None
    expected = {**requests, (preview_method, preview_url): 1}
    if len(approvals) != len(expected):
        return None
    now = datetime.now(UTC)
    seen: set[tuple[str, str]] = set()
    for item in approvals:
        if not isinstance(item, NormalFlowApproval):
            return None
        key = (item.method, item.url)
        if (
            key in seen
            or key not in expected
            or item.run_id != run_id
            or item.worker_run_id != worker_run_id
            or item.intent_id != intent_id
            or item.account_id != account_id
            or item.approval_ref != approval_ref
            or item.max_calls != expected[key]
            or item.expires_at.tzinfo is None
            or item.expires_at <= now
        ):
            return None
        seen.add(key)
    return approvals


def _same_origin_scoped(policy: PolicyConfig, origin: str, url: str) -> bool:
    try:
        return _origin(url) == origin and policy.url_scope_error("url", url) is None
    except (TypeError, ValueError):
        return False


def _resource_valid(policy: PolicyConfig, origin: str, url: Any) -> bool:
    try:
        return (
            isinstance(url, str)
            and not urlsplit(url).fragment
            and _same_origin_scoped(policy, origin, url)
        )
    except ValueError:
        return False


def _request_bytes(request: Any) -> bytes:
    raw = getattr(request, "post_data_buffer", None)
    if isinstance(raw, bytes):
        return raw
    if raw is None:
        return b""
    raise ValueError("browser did not expose request body bytes")


def _header_pairs(request: Any) -> tuple[tuple[str, str], ...]:
    headers = getattr(request, "headers", None)
    if not isinstance(headers, dict):
        raise ValueError("browser request headers unavailable")
    if any(not isinstance(k, str) or not isinstance(v, str) for k, v in headers.items()):
        raise ValueError("invalid browser headers")
    return tuple(headers.items())


def _playwright_observe(
    args: dict[str, Any],
    policy: PolicyConfig,
    timeout_s: float,
    allowed_requests: ApprovalManifest,
    lease: NormalFlowLease,
    *,
    user_id: str | None = None,
    password: str | None = None,
    used_reference: bool = False,
) -> BrowserObservation:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise BrowserLoginError("dependency", "Playwright is not installed") from exc

    effective_user_id = args["user_id"] if user_id is None else user_id
    effective_password = args["password"] if password is None else password
    secret_variants = secret_request_variants(effective_password) if used_reference else ()
    origin = _origin(args["login_url"])
    if not all(
        _same_origin_scoped(policy, origin, args[name])
        for name in ("page_url", "action_page_url", "expected_url")
    ):
        raise ValueError("normal flow leaves approved origin or scope")
    if urlsplit(args["login_url"]).query or urlsplit(args["login_url"]).fragment:
        raise ValueError("login URL must not contain query or fragment")
    if policy.url_scope_error("login_url", args["login_url"]) is not None:
        raise ValueError("login URL outside scope")
    deadline = time.monotonic() + max(1.0, timeout_s - 2.0)
    counts = {"all": 0, "login": 0, "target": 0, "login_started": False, "action_started": False}
    sent_counts: dict[tuple[str, str], int] = {}
    observed: dict[str, Any] = {}

    def remaining_ms() -> int:
        value = int((deadline - time.monotonic()) * 1000)
        if value < 1000:
            raise TimeoutError("normal flow deadline exceeded")
        return min(value, 10_000)

    def route_request(route: Any) -> None:
        request = route.request
        counts["all"] += 1
        method, url = request.method.upper(), request.url
        if counts["all"] > 60 or not _same_origin_scoped(policy, origin, url):
            route.abort()
            return
        is_approved_login_post = (
            method == "POST"
            and url == args["login_url"]
            and counts["login_started"]
            and counts["login"] == 0
        )
        if (
            used_reference
            and secret_variants
            and not is_approved_login_post
            and request_contains_secret_variant(
                url,
                getattr(request, "headers", None) or {},
                _request_bytes(request),
                secret_variants,
            )
        ):
            route.abort()
            return
        key = (method, url)
        if method == "POST" and url == args["login_url"]:
            counts["login"] += 1
            if (
                counts["login"] != 1
                or not counts["login_started"]
                or sent_counts.get(key, 0) >= allowed_requests.get(key, 0)
                or not lease.consume(method, url)
            ):
                route.abort()
            else:
                sent_counts[key] = sent_counts.get(key, 0) + 1
                if used_reference:
                    try:
                        resp = route.fetch(max_redirects=0)
                    except Exception:
                        route.abort()
                        return
                    if 300 <= resp.status < 400:
                        with contextlib.suppress(Exception):
                            resp.dispose()
                        route.fulfill(status=502, content_type="text/plain", body=b"")
                        return
                    try:
                        route.fulfill(response=resp)
                    finally:
                        with contextlib.suppress(Exception):
                            resp.dispose()
                else:
                    route.continue_()
            return
        if url == args["expected_url"] and method == args["expected_method"]:
            counts["target"] += 1
            if counts["target"] != 1 or not counts["action_started"]:
                route.abort()
                return
            captured = False
            try:
                observed["request"] = request
                # Both GET and POST are request preparation. Neither target reaches
                # upstream through this browser; the common HTTP tool must do so.
                observed["body"] = _request_bytes(request)
                observed["headers"] = _header_pairs(request)
                captured = True
            finally:
                route.abort()
            if captured and not lease.mark_preview():
                raise ValueError("target preview approval exhausted")
            return
        if (
            counts["action_started"]
            or method != "GET"
            or sent_counts.get(key, 0) >= allowed_requests.get(key, 0)
            or not lease.consume(method, url)
        ):
            # No undeclared same-origin background request can reach upstream.
            route.abort()
            return
        sent_counts[key] = sent_counts.get(key, 0) + 1
        route.continue_()

    with sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(headless=True, channel="chrome")
        except Exception as chrome_error:
            if not Path(playwright.chromium.executable_path).exists():
                raise BrowserLoginError("browser_launch", "Chrome unavailable") from chrome_error
            browser = playwright.chromium.launch(headless=True)
        try:
            context = browser.new_context(service_workers="block")
            grant_scoped_loopback_access(context, policy, origin)
            context.route("**/*", route_request)
            if not hasattr(context, "route_web_socket"):
                raise ValueError("WebSocket routing is required")
            context.route_web_socket("**/*", lambda socket: socket.close())
            page = context.new_page()
            page.goto(args["page_url"], wait_until="domcontentloaded", timeout=remaining_ms())
            if _origin(page.url) != origin:
                raise ValueError("login page changed origin")
            for selector in args.get("form_activation_selectors", ()):
                locator = page.locator(selector)
                if locator.count() != 1 or not locator.is_visible() or not locator.is_enabled():
                    raise ValueError("form activation selector is not unique and usable")
                locator.click(timeout=remaining_ms())
                if _origin(page.url) != origin:
                    raise ValueError("form activation changed origin")
            if used_reference:
                user_locator = page.locator(args["user_selector"])
                if user_locator.count() != 1 or not user_locator.is_visible():
                    raise ValueError("login input selector is not unique and visible")
                user_locator.fill(effective_user_id, timeout=remaining_ms())
                submit, pw_handle = _validated_submit(page, args)
                if not pw_handle.is_visible():
                    raise ValueError("login input selector is not unique and visible")
                if not is_password_input_handle(pw_handle):
                    raise BrowserLoginError("login_password_input", PASSWORD_INPUT_ONLY_ERROR)
                pw_handle.fill(effective_password, timeout=remaining_ms())
                if not is_password_input_handle(pw_handle):
                    raise BrowserLoginError("login_password_input", PASSWORD_INPUT_ONLY_ERROR)
            else:
                for selector, value in (
                    (args["user_selector"], effective_user_id),
                    (args["password_selector"], effective_password),
                ):
                    locator = page.locator(selector)
                    if locator.count() != 1 or not locator.is_visible():
                        raise ValueError("login input selector is not unique and visible")
                    locator.fill(value, timeout=remaining_ms())
                submit, _ = _validated_submit(page, args)
            before = page.evaluate(_STORAGE_SNAPSHOT)
            if not isinstance(before, dict):
                raise ValueError("invalid session storage snapshot")
            counts["login_started"] = True
            with page.expect_response(
                lambda response: (
                    response.url == args["login_url"] and response.request.method == "POST"
                ),
                timeout=remaining_ms(),
            ) as pending_login:
                submit.click(timeout=remaining_ms())
            if counts["login"] != 1 or not 200 <= pending_login.value.status < 300:
                raise ValueError("login did not make one successful approved POST")
            page.wait_for_function(
                "async args => { const inspect = "
                + _STORAGE_CANDIDATES
                + "; const result = await inspect(args); "
                "return result.explicit_valid || result.candidates.length > 0; }",
                arg=[args["storage_key"], args["token_field"], before],
                timeout=remaining_ms(),
            )
            first = _storage_candidates(page, args["storage_key"], args["token_field"], before)
            if not first["explicit_present"]:
                page.wait_for_timeout(min(200, max(0, remaining_ms() - 1000)))
            found = _storage_candidates(page, args["storage_key"], args["token_field"], before)
            if found["explicit_present"] and found["explicit_valid"]:
                selected_key = args["storage_key"]
            elif len(first["candidates"]) == 1 and found["candidates"] == first["candidates"]:
                selected_key = found["candidates"][0]
            else:
                raise ValueError("session token storage entry is absent or ambiguous")
            token = page.evaluate(
                "([key, field]) => JSON.parse(sessionStorage.getItem(key))[field]",
                [selected_key, args["token_field"]],
            )
            if not isinstance(token, str) or not token:
                raise ValueError("login did not yield bearer token")
            page.goto(
                args["action_page_url"], wait_until="domcontentloaded", timeout=remaining_ms()
            )
            if _origin(page.url) != origin:
                raise ValueError("action page changed origin")
            selectors = args["action_selectors"]
            # Once the reviewed action begins, no incidental browser request may
            # consume a pre-action GET grant. Only the exact target is captured
            # and aborted by route_request.
            counts["action_started"] = True
            for selector in selectors[:-1]:
                locator = page.locator(selector)
                if locator.count() != 1 or not locator.is_visible() or not locator.is_enabled():
                    raise ValueError("action selector is not unique and usable")
                locator.click(timeout=remaining_ms())
                if _origin(page.url) != origin:
                    raise ValueError("action changed origin")
            for fill in args.get("action_fills", ()):
                locator = page.locator(fill["selector"])
                if locator.count() != 1 or not locator.is_visible() or not locator.is_enabled():
                    raise ValueError("action fill selector is not unique and usable")
                locator.fill(fill["value"], timeout=remaining_ms())
                if _origin(page.url) != origin:
                    raise ValueError("action fill changed origin")
            last = page.locator(selectors[-1])
            if last.count() != 1 or not last.is_visible() or not last.is_enabled():
                raise ValueError("final action selector is not unique and usable")
            with page.expect_request(
                lambda request: (
                    request.url == args["expected_url"]
                    and request.method == args["expected_method"]
                ),
                timeout=remaining_ms(),
            ):
                last.click(timeout=remaining_ms())
            if counts["target"] != 1 or "request" not in observed:
                raise ValueError("expected action did not make exactly one request")
            request = observed["request"]
            return BrowserObservation(
                method=args["expected_method"],
                url=args["expected_url"],
                headers=observed.get("headers", _header_pairs(request)),
                body=observed.get("body", _request_bytes(request)),
                status=None,
                response_headers=(),
                response_body=b"",
                response_truncated=False,
                sent=False,
                requests_seen=counts["all"],
                target_requests_seen=counts["target"],
                token=token,
            )
        finally:
            try:
                browser.close()
            finally:
                lease.close()


def normal_flow_account_id(
    auth_store: AuthContextStore,
    run_id: str,
    login_url: object,
    account_ref: object,
    user_id: str,
    credential_id: object = None,
) -> str | None:
    """Private account ID that a normal-flow `account_id` names, else None.

    A plaintext login names its account by its user ID. A credential-reference login
    (`credential_id` set) may instead name it by that credential ID or by the display alias
    an earlier reference login of the same account was given, so a worker that is never
    shown the operator username can still bind it. Either way the result is the private
    ID that approvals, leases and account logins are keyed by."""
    if not isinstance(account_ref, str) or not account_ref or not user_id:
        return None
    if account_ref == user_id:
        return user_id
    if not isinstance(credential_id, str) or not credential_id:
        return None
    if account_ref == credential_id:
        return user_id
    try:
        origin = _origin(login_url) if isinstance(login_url, str) else ""
        resolved = auth_store.resolve_account_id(run_id, origin, account_ref)
    except (TypeError, ValueError):
        return None
    return user_id if origin and resolved == user_id else None


def browser_observe_normal_request_tool(
    store: TransactionStore,
    auth_store: AuthContextStore,
    policy: PolicyConfig,
    *,
    approval_ledger: NormalFlowApprovalLedger | None = None,
    run_id: str = "",
    worker_run_id: str = "",
    intent_id: str = "",
    operator_review_provider: OperatorReviewProvider | None = None,
    previews: NormalRequestPreviewRegistry | None = None,
    runner: BrowserRunner = _playwright_observe,
    login_credentials: Mapping[str, CredentialReference] | None = None,
) -> ToolSpec:
    """Factory for an exact-request preview with trusted scoped grants."""
    previews = previews or NormalRequestPreviewRegistry()
    cred_map, cred_ids = snapshot_login_credentials(login_credentials)

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        if not run_id or context.run_id != worker_run_id or not intent_id:
            return ToolOutput(
                "Trusted normal flow run/worker/intent binding required", is_error=True
            )
        try:
            login_url_arg = args.get("login_url", "")
            page_url_arg = args.get("page_url", "")
            resolved = resolve_login_credentials(
                args,
                cred_map,
                login_url=login_url_arg if isinstance(login_url_arg, str) else "",
                page_url=page_url_arg if isinstance(page_url_arg, str) else "",
            )
        except CredentialResolutionError as exc:
            return ToolOutput(f"Invalid normal flow credentials: {exc}", is_error=True)
        account_id = normal_flow_account_id(
            auth_store, run_id, args.get("login_url"), args.get("account_id"),
            resolved.user_id,
            args.get("credential_id") if resolved.used_reference else None,
        )
        if not isinstance(args.get("approval_ref"), str) or account_id is None:
            return ToolOutput("Trusted approval and account binding required", is_error=True)
        try:
            method = args["expected_method"]
            login_parts = urlsplit(args["login_url"])
            target_parts = urlsplit(args["expected_url"])
        except (KeyError, TypeError, ValueError):
            return ToolOutput("Invalid normal flow request", is_error=True)
        if (
            method not in {"GET", "POST"}
            or not isinstance(args.get("action_selectors"), list)
            or not 1 <= len(args["action_selectors"]) <= 3
            or any(not isinstance(item, str) or not item for item in args["action_selectors"])
            or not isinstance(args.get("action_fills", []), list)
            or len(args.get("action_fills", [])) > 2
            or any(
                not isinstance(item, dict)
                or set(item) != {"selector", "value"}
                or not isinstance(item["selector"], str)
                or not 1 <= len(item["selector"]) <= 200
                or not isinstance(item["value"], str)
                or not 1 <= len(item["value"]) <= 128
                or any(ord(char) < 32 for char in item["value"])
                for item in args.get("action_fills", [])
            )
            or not isinstance(args.get("resource_urls", []), list)
            or len(args.get("resource_urls", [])) > 20
            or login_parts.query
            or login_parts.fragment
            or target_parts.fragment
        ):
            return ToolOutput("Invalid normal flow request", is_error=True)
        try:
            origin = _origin(args["login_url"])
        except ValueError:
            return ToolOutput("Invalid normal flow login origin", is_error=True)
        resources = args.get("resource_urls", [])
        if (
            not all(_resource_valid(policy, origin, url) for url in resources)
            or args["expected_url"] in resources
            or (
                method == "GET"
                and args["expected_url"] in (args["page_url"], args["action_page_url"])
            )
            or not all(
                _same_origin_scoped(policy, origin, args[name])
                for name in ("page_url", "action_page_url", "expected_url")
            )
            or policy.url_scope_error("login_url", args["login_url"]) is not None
        ):
            return ToolOutput("Normal flow URL outside approved origin", is_error=True)
        allowed_requests: ApprovalManifest = {("POST", args["login_url"]): 1}
        for url in (args["page_url"], args["action_page_url"], *resources):
            key = ("GET", url)
            allowed_requests[key] = allowed_requests.get(key, 0) + 1
        if store.get(context.run_id, context.call_id) is not None:
            return ToolOutput("duplicate normal request transaction ID", is_error=True)
        context_id = f"{context.run_id}-{args['context_label']}"
        if auth_store.exists(context_id) or previews.get(context.run_id, context.call_id):
            return ToolOutput("normal flow context or preview already exists", is_error=True)
        if operator_review_provider is None or approval_ledger is None:
            return ToolOutput(
                "Operator-reviewed exact normal flow manifest required; no browser request sent",
                is_error=True,
            )
        try:
            review_kwargs = {
                "run_id": run_id,
                "worker_run_id": worker_run_id,
                "intent_id": intent_id,
                "account_id": account_id,
                "approval_ref": args["approval_ref"],
                "allowed_requests": allowed_requests.copy(),
                "preview_method": method,
                "preview_url": args["expected_url"],
                "login_url": args["login_url"],
            }
            if args.get("action_fills"):
                review_kwargs["action_fills"] = tuple(
                    (item["selector"], item["value"])
                    for item in args["action_fills"]
                )
                review_kwargs["action_selectors"] = tuple(args["action_selectors"])
            returned_grants = operator_review_provider(
                **review_kwargs,
            )
        except Exception:
            returned_grants = None
        reviewed = _validate_reviewed_manifest(
            returned_grants,
            run_id=run_id,
            worker_run_id=worker_run_id,
            intent_id=intent_id,
            account_id=account_id,
            approval_ref=args["approval_ref"],
            requests=allowed_requests,
            preview_method=method,
            preview_url=args["expected_url"],
        )
        if reviewed is None:
            return ToolOutput(
                "Operator review did not grant exact normal flow; no browser request sent",
                is_error=True,
            )
        try:
            approval_ledger.install_reviewed(reviewed)
        except ValueError:
            return ToolOutput(
                "Conflicting normal flow approval; no browser request sent", is_error=True
            )
        lease = (
            approval_ledger.reserve(
                run_id=run_id,
                worker_run_id=worker_run_id,
                intent_id=intent_id,
                approval_ref=args["approval_ref"],
                account_id=account_id,
                requests=allowed_requests,
                preview_method=method,
                preview_url=args["expected_url"],
                login_url=args["login_url"],
            )
            if approval_ledger is not None
            else None
        )
        if lease is None:
            return ToolOutput(
                "Exact scoped browser request approvals required; no browser request sent",
                is_error=True,
            )
        # The expected target is aborted for both GET and POST. A later common
        # HTTP sender needs its own exact request approval and source capture.
        registered = False
        login_reserved = False
        login_finished = False
        try:
            auth_store.begin_account_login(run_id, origin, account_id)
            login_reserved = True
            if runner is _playwright_observe:
                result = _playwright_observe(
                    args,
                    policy,
                    context.timeout_s,
                    allowed_requests,
                    lease,
                    user_id=resolved.user_id,
                    password=resolved.password,
                    used_reference=resolved.used_reference,
                )
            else:
                runner_args = (
                    {**args, "user_id": resolved.user_id, "password": resolved.password}
                    if resolved.used_reference
                    else args
                )
                result = runner(runner_args, policy, context.timeout_s, allowed_requests, lease)
            if (
                result.method != method
                or result.url != args["expected_url"]
                or result.target_requests_seen != 1
                or result.requests_seen > 60
                or result.sent
                or result.status is not None
                or result.response_body != b""
                or result.response_headers != ()
                or result.response_truncated
                or (method == "GET" and result.body != b"")
                or len(result.body) > 65_536
                or not lease.evidence_ready()
            ):
                raise ValueError("normal action capture mismatch")
            if not any(
                name.lower() == "authorization"
                and hmac.compare_digest(value, f"Bearer {result.token}")
                for name, value in result.headers
            ):
                raise ValueError("browser request authentication did not match login token")
            store.register_run_secrets(context.run_id, resolved.password, result.token)
            auth_store.register(
                context_id,
                origin=origin,
                headers={"Authorization": f"Bearer {result.token}"},
            )
            registered = True
            auth_store.finish_account_login(
                run_id, origin, account_id, context_id,
                worker_run_id=context.run_id,
                credential_reference_login=resolved.used_reference,
            )
            login_finished = True
            snapshot = auth_store.snapshot_id(context_id, result.url)
            digest = prepared_request_digest(method, result.url, result.headers, result.body)
            previews.put(
                NormalRequestPreview(
                    preview_id=context.call_id,
                    worker_run_id=context.run_id,
                    auth_context_id=context_id,
                    auth_snapshot_id=snapshot,
                    method=method,
                    url=result.url,
                    request_sha256=digest,
                    expires_at=datetime.now(UTC) + timedelta(minutes=5),
                    headers=result.headers,
                    raw_body=result.body,
                    run_id=run_id,
                    intent_id=intent_id,
                    account_id=account_id,
                    approval_ref=args["approval_ref"],
                )
            )
            return ToolOutput(
                json.dumps(
                    {
                        "preview_id": context.call_id,
                        "method": method,
                        "url": mask_url(result.url),
                        "sent": False,
                        "source_eligible": False,
                        "source_kind": "browser_request_lead",
                        "identity_verified": False,
                        "bola_role_eligible": False,
                        "request_sha256": digest,
                        "body_sha256": hashlib.sha256(result.body).hexdigest(),
                        "auth_context_id": context_id,
                        "reason": "target aborted; common HTTP sender approval required",
                    },
                    sort_keys=True,
                )
            )
        except Exception as exc:
            if registered:
                auth_store.invalidate(context_id)
            if login_reserved and not login_finished:
                auth_store.finish_account_login(run_id, origin, account_id, None)
            detail = (
                f"{type(exc).__name__}: {PASSWORD_INPUT_ONLY_ERROR}"
                if isinstance(exc, BrowserLoginError) and PASSWORD_INPUT_ONLY_ERROR in str(exc)
                else type(exc).__name__
            )
            return ToolOutput(
                "Normal flow observation failed: "
                + detail
                + "; no trusted source was registered",
                is_error=True,
            )
        finally:
            lease.close()

    base_description = (
        "Run one explicitly approved browser login and one observed UI action in the "
        "same browser session. Login and explicit page/resource GETs require exact grants. "
        "The expected GET or POST is aborted and retained as a private preview, never a "
        "source transaction. A later common HTTP send needs a separate exact approval. "
        "Its generic auth context requires a trusted /me handoff before BOLA role use. "
        "Requires observed page URLs and unique selectors. JavaScript leads are not inputs."
    )
    base_properties: dict[str, Any] = {
        "login_url": {"type": "string"},
        "page_url": {"type": "string"},
        "action_page_url": {"type": "string"},
        "expected_url": {"type": "string"},
        "expected_method": {"type": "string", "enum": ["GET", "POST"]},
        "user_id": {"type": "string", "minLength": 1},
        "password": {"type": "string", "minLength": 1},
        "user_selector": {"type": "string", "minLength": 1, "maxLength": 200},
        "password_selector": {"type": "string", "minLength": 1, "maxLength": 200},
        "submit_selector": {"type": "string", "minLength": 1, "maxLength": 200},
        "form_activation_selectors": {
            "type": "array",
            "items": {"type": "string", "minLength": 1, "maxLength": 200},
            "maxItems": 3,
        },
        "action_selectors": {
            "type": "array",
            "items": {"type": "string", "minLength": 1, "maxLength": 200},
            "minItems": 1,
            "maxItems": 3,
        },
        "action_fills": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "selector": {"type": "string", "minLength": 1, "maxLength": 200},
                    "value": {"type": "string", "minLength": 1, "maxLength": 128},
                },
                "required": ["selector", "value"],
                "additionalProperties": False,
            },
            "maxItems": 2,
            "description": (
                "Reviewed text fills before the final action click; "
                "target request remains aborted"
            ),
        },
        "resource_urls": {
            "type": "array",
            "items": {"type": "string", "minLength": 1},
            "maxItems": 20,
            "description": "Exact observed browser resource GET URLs, each allowed once",
        },
        "storage_key": {"type": "string", "minLength": 1},
        "token_field": {"type": "string", "minLength": 1},
        "context_label": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,32}$"},
        "account_id": {"type": "string", "minLength": 1},
        "approval_ref": {"type": "string", "minLength": 1},
    }
    base_required = [
        "login_url",
        "page_url",
        "action_page_url",
        "expected_url",
        "expected_method",
        "user_id",
        "password",
        "user_selector",
        "password_selector",
        "submit_selector",
        "action_selectors",
        "storage_key",
        "token_field",
        "context_label",
        "account_id",
        "approval_ref",
    ]
    properties, required, description = build_credential_schema(
        cred_ids, base_properties, base_required, base_description
    )

    return ToolSpec(
        name="bola_observe_normal_request",
        description=description,
        parameters={
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": False,
        },
        handler=handler,
        mutating=True,
        url_params=("login_url", "page_url", "action_page_url", "expected_url"),
    )
