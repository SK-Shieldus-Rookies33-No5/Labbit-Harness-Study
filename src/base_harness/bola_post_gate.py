"""Private, exact, one-use authorization for an observed BOLA POST case.

Grants are supplied by trusted operator code. No model tool can create one.
The HTTP sender and forward proxy both inspect the prepared request; a proxy
observation completes a tool reservation without consuming a second call.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Callable, Iterable
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from threading import Lock
from urllib.parse import urlsplit

import httpx

_TRANSPORT_HEADERS = frozenset({
    "host", "content-length", "transfer-encoding", "connection",
    "proxy-connection", "keep-alive", "te", "trailer", "upgrade",
})
CORRELATION_HEADERS = frozenset({
    "x-harness-run-id", "x-harness-intent-id", "x-harness-worker-run-id",
    "x-harness-transaction-id", "x-harness-call-id", "x-harness-binding-ticket",
})


def prepared_request_digest(
    method: str, url: str, headers: Iterable[tuple[str, str]], body: bytes
) -> str:
    """Hash the complete application request, excluding explicit transport headers."""
    material = [
        (name.lower(), value)
        for name, value in headers
        if name.lower() not in _TRANSPORT_HEADERS
        and name.lower() not in CORRELATION_HEADERS
        and not name.lower().startswith("x-base-harness-")
    ]
    serialized = json.dumps(
        [method.upper(), url, sorted(material), hashlib.sha256(body).hexdigest()],
        ensure_ascii=False, separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()


_PERCENT_ESCAPE = re.compile(r"%([0-9a-fA-F]{2})")


def _normalize_escape(match: re.Match[str]) -> str:
    char = chr(int(match[1], 16))
    if char.isascii() and (char.isalnum() or char in "-._~"):
        return char
    return match[0].upper()


def _route_key(url: str) -> tuple[str, str, str]:
    """Use the HTTP sender's spelling and normalize equivalent path escapes for guarding."""
    try:
        parts = urlsplit(str(httpx.URL(url)))
    except httpx.InvalidURL as exc:
        raise ValueError("invalid POST URL") from exc
    raw = (parts.scheme, parts.netloc, parts.path)
    if parts.scheme not in {"http", "https"}:
        return raw
    try:
        host = parts.hostname
        port = parts.port
    except ValueError:
        return raw
    if not host:
        return raw
    with suppress(ValueError):
        host = ipaddress.ip_address(host).compressed
    default_port = 443 if parts.scheme == "https" else 80
    authority = f"[{host}]" if ":" in host else host
    if port is not None and port != default_port:
        authority += f":{port}"
    return (parts.scheme, authority, _PERCENT_ESCAPE.sub(_normalize_escape, parts.path or "/"))


def _connection_hides_application_header(headers: tuple[tuple[str, str], ...]) -> bool:
    """Reject a proxy request that asks hop filtering to erase a granted header."""
    nominated = {
        token.strip().lower()
        for name, value in headers if name.lower() == "connection"
        for token in value.split(",") if token.strip()
    }
    return any(
        name.lower() in nominated
        and name.lower() not in _TRANSPORT_HEADERS
        and name.lower() not in CORRELATION_HEADERS
        and not name.lower().startswith("x-base-harness-")
        for name, _ in headers
    )


@dataclass(frozen=True, slots=True)
class ExactPostGrant:
    run_id: str
    call_id: str
    purpose: str  # source, requester_restore, cross, owner_restore
    method: str
    url: str  # full URL, including the exact query
    body_sha256: str
    request_sha256: str
    principal_id: str
    auth_context_id: str
    auth_snapshot_id: str
    source_transaction_id: str
    source_sha256: str  # requester_restore binds the pre-send source request hash
    candidate_id: str
    selector: str
    max_calls: int = 1
    required_restore_call_id: str = ""
    source_side_effect_free: bool = False
    expires_at: str = ""  # UTC operator-review deadline; empty is legacy test-only

    def __post_init__(self) -> None:
        if (
            self.method != "POST" or self.purpose not in {
                "source", "requester_restore", "cross", "owner_restore"
            }
            or self.max_calls != 1
            or not all((self.run_id, self.call_id, self.url, self.body_sha256,
                        self.request_sha256, self.principal_id, self.auth_context_id,
                        self.auth_snapshot_id, self.candidate_id, self.selector))
            or len(self.body_sha256) != 64 or len(self.request_sha256) != 64
        ):
            raise ValueError("POST case grant must bind one exact prepared call")
        if self.purpose != "source" and not (self.source_transaction_id and self.source_sha256):
            raise ValueError("derived POST grant needs the observed source")
        if self.purpose == "source" and not (
            self.required_restore_call_id or self.source_side_effect_free
        ):
            raise ValueError(
                "source POST needs a preapproved B restore or trusted no-change policy"
            )
        if self.expires_at:
            try:
                expiry = datetime.fromisoformat(self.expires_at)
            except ValueError as exc:
                raise ValueError("POST grant expiry must be ISO 8601") from exc
            if expiry.tzinfo is None:
                raise ValueError("POST grant expiry must have a timezone")


@dataclass(frozen=True, slots=True)
class SourcePostPreview:
    """Private prepared request shown to an operator callback before dispatch."""

    run_id: str
    call_id: str
    method: str
    url: str
    body_sha256: str
    request_sha256: str
    auth_context_id: str
    auth_snapshot_id: str
    headers: tuple[tuple[str, str], ...] = field(repr=False)
    body: bytes = field(repr=False)


@dataclass(eq=False, slots=True)
class _PolicyWriter:
    admitted: Callable[[str, str, str], bool]
    proxy_passes: dict[str, str] = field(default_factory=dict)


class BolaPostGate:
    """Case-scoped deny-by-default gate shared by HTTP sender and proxy."""

    def __init__(
        self, guarded_urls: Iterable[str], grants: Iterable[ExactPostGrant] = (),
        *,
        source_grant_reviewer: (
            Callable[[SourcePostPreview], tuple[ExactPostGrant, ...] | None] | None
        ) = None,
        on_completed_dispatch: (
            Callable[
                [ExactPostGrant, tuple[tuple[str, str, str], tuple[str, str]]], bool
            ] | None
        ) = None,
    ) -> None:
        self._urls = frozenset(guarded_urls)
        self._routes = frozenset(_route_key(url) for url in self._urls)
        # Case routes (constructor, `guard_url`) always need an exact grant. A route only
        # guarded because a worker's ordinary POST was observed (`guard_observed_url`) also
        # admits a non-BOLA worker's call that the run's write policy already charged.
        self._strict_routes = self._routes
        self._policy_writers: dict[str, _PolicyWriter] = {}
        self._lock = Lock()
        self._grants: dict[tuple[str, str], ExactPostGrant] = {}
        self._issued_at: dict[tuple[str, str], str] = {}
        self._used: set[tuple[str, str]] = set()
        self._tool_reserved: set[tuple[str, str]] = set()
        self._proxy_seen: set[tuple[str, str]] = set()
        self._proxy_pending: dict[tuple[str, str], str] = {}
        self._tool_receipts: dict[tuple[str, str], tuple[str, str, str]] = {}
        self._proxy_receipts: dict[tuple[str, str], tuple[str, str]] = {}
        self._audit_failed: set[tuple[str, str]] = set()
        self._source_grant_reviewer = source_grant_reviewer
        self._on_completed_dispatch = on_completed_dispatch
        for grant in grants:
            self.grant(grant)

    def set_dispatch_auditor(
        self,
        callback: Callable[
            [ExactPostGrant, tuple[tuple[str, str, str], tuple[str, str]]], bool
        ],
    ) -> None:
        """Attach the run-private ledger callback before any POST is reserved."""
        with self._lock:
            if self._on_completed_dispatch is not None or self._used or not callable(callback):
                raise ValueError("POST dispatch auditor must be installed before use")
            self._on_completed_dispatch = callback

    def _audit_completed_dispatch(
        self, key: tuple[str, str], grant: ExactPostGrant,
        sender: tuple[str, str, str], proxy: tuple[str, str],
    ) -> bool:
        callback = self._on_completed_dispatch
        if callback is None:
            return True
        try:
            accepted = callback(grant, (sender, proxy)) is True
        except Exception:
            accepted = False
        if not accepted:
            with self._lock:
                self._audit_failed.add(key)
        return accepted

    def grant(self, grant: ExactPostGrant) -> None:
        key = (grant.run_id, grant.call_id)
        with self._lock:
            if key in self._grants or grant.url not in self._urls:
                raise ValueError("duplicate or out-of-case POST grant")
            self._grants[key] = grant
            self._issued_at[key] = datetime.now(UTC).isoformat()

    def guard_url(self, url: str) -> None:
        """Guard a newly observed POST route before a later verifier can replay it."""
        parts = urlsplit(url)
        if parts.scheme not in {"http", "https"} or not parts.netloc:
            raise ValueError("invalid observed POST URL")
        route = _route_key(url)
        with self._lock:
            self._urls = self._urls | {url}
            self._routes = self._routes | {route}
            self._strict_routes = self._strict_routes | {route}

    def guard_observed_url(self, url: str) -> None:
        """Guard a route seen in a worker's ordinary successful POST (an observed_post lead).

        Grants can target it like any guarded URL. Unlike a case route, a call without a
        grant still passes when the sending worker is bound with `bind_policy_writer` and
        its admission callback confirms the run's write policy charged this exact call."""
        parts = urlsplit(url)
        if parts.scheme not in {"http", "https"} or not parts.netloc:
            raise ValueError("invalid observed POST URL")
        route = _route_key(url)
        with self._lock:
            self._urls = self._urls | {url}
            self._routes = self._routes | {route}

    def bind_policy_writer(
        self, worker_run_id: str, admitted: Callable[[str, str, str], bool],
    ) -> None:
        """Let one non-BOLA worker send write-policy-charged POSTs to observed routes.

        `admitted(call_id, method, url)` must be True only for a call the run's write-policy
        ledger reserved for this worker; it is asked once per tool-channel call."""
        if not worker_run_id or not callable(admitted):
            raise ValueError("policy writer needs a worker and an admission callback")
        with self._lock:
            self._policy_writers[worker_run_id] = _PolicyWriter(admitted)

    def release_policy_writer(self, worker_run_id: str) -> None:
        with self._lock:
            self._policy_writers.pop(worker_run_id, None)

    def _policy_write_pass(
        self, channel: str, key: tuple[str, str], method: str, url: str, digest: str,
        route: tuple[str, str, str],
    ) -> bool:
        """An observed-only route admits a write-policy-charged call of a bound worker.

        The tool channel asks the worker's admission callback and remembers the prepared
        digest; the proxy channel then admits only that same request, once. A call that
        already holds or used an exact grant never takes this path."""
        worker_id, call_id = key
        with self._lock:
            writer = self._policy_writers.get(worker_id)
            if writer is None or route in self._strict_routes or key in self._grants:
                return False
            if channel == "proxy":
                if writer.proxy_passes.get(call_id) != digest:
                    return False
                del writer.proxy_passes[call_id]
                return True
            if key in self._used:
                return False
        try:
            allowed = writer.admitted(call_id, method.upper(), url) is True
        except Exception:
            allowed = False
        if not allowed:
            return False
        with self._lock:
            # Release, rebind, or promotion to an exact case can race the ledger lookup.
            if (
                self._policy_writers.get(worker_id) is not writer
                or route in self._strict_routes or key in self._grants or key in self._used
            ):
                return False
            self._used.add(key)
            writer.proxy_passes[call_id] = digest
        return True

    def grant_cross_pair(
        self, cross: ExactPostGrant, restore: ExactPostGrant
    ) -> None:
        """Atomically install an operator-reviewed cross write and recovery write."""
        if (
            cross.purpose != "cross" or restore.purpose != "owner_restore"
            or cross.run_id != restore.run_id
            or cross.candidate_id != restore.candidate_id
            or cross.source_transaction_id != restore.source_transaction_id
            or cross.source_sha256 != restore.source_sha256
            or cross.call_id == restore.call_id
        ):
            raise ValueError("cross and recovery grants must describe one case")
        keys = ((cross.run_id, cross.call_id), (restore.run_id, restore.call_id))
        with self._lock:
            if any(key in self._grants for key in keys) or any(
                grant.url not in self._urls for grant in (cross, restore)
            ):
                raise ValueError("duplicate or out-of-case POST grant")
            issued = datetime.now(UTC).isoformat()
            for key, grant in zip(keys, (cross, restore), strict=True):
                self._grants[key] = grant
                self._issued_at[key] = issued

    def check(
        self, *, channel: str, run_id: str, call_id: str, method: str, url: str,
        headers: Iterable[tuple[str, str]], body: bytes,
        auth_context_id: str = "", auth_snapshot_id: str = "",
        principal_id: str = "",
        reserve_proxy: bool = False,
    ) -> bool:
        if method.upper() != "POST":
            return True
        route = _route_key(url)
        if route not in self._routes:
            return True
        if channel not in {"tool", "proxy"}:
            raise ValueError("unknown POST gate channel")
        key = (run_id, call_id)
        header_pairs = tuple(headers)
        if channel == "proxy" and _connection_hides_application_header(header_pairs):
            return False
        digest = prepared_request_digest(method, url, header_pairs, body)
        audit: tuple[ExactPostGrant, tuple[str, str, str], tuple[str, str]] | None = None
        if self._policy_write_pass(channel, key, method, url, digest, route):
            return True
        with self._lock:
            missing = key not in self._grants
        if missing and channel == "tool" and self._source_grant_reviewer is not None:
            preview = SourcePostPreview(
                run_id, call_id, method.upper(), url, hashlib.sha256(body).hexdigest(),
                digest, auth_context_id, auth_snapshot_id, header_pairs, body,
            )
            try:
                proposed = self._source_grant_reviewer(preview)
            except Exception:
                proposed = None
            if proposed:
                self._install_source_bundle(key, proposed)
        with self._lock:
            grant = self._grants.get(key)
            if (
                grant is None or grant.method != method.upper() or grant.url != url
                or grant.body_sha256 != hashlib.sha256(body).hexdigest()
                or grant.request_sha256 != digest
                or (grant.expires_at and datetime.now(UTC) >= datetime.fromisoformat(
                    grant.expires_at
                ).astimezone(UTC))
                or (channel == "tool" and (
                    grant.auth_context_id != auth_context_id
                    or grant.auth_snapshot_id != auth_snapshot_id
                    or not principal_id or grant.principal_id != principal_id
                ))
            ):
                return False
            if grant.purpose == "source" and grant.required_restore_call_id:
                restore = self._grants.get((run_id, grant.required_restore_call_id))
                if (
                    restore is None or restore.purpose != "requester_restore"
                    or restore.auth_context_id != grant.auth_context_id
                    or restore.principal_id != grant.principal_id
                    or restore.candidate_id != grant.candidate_id
                    or restore.source_transaction_id != grant.call_id
                    or restore.source_sha256 != grant.request_sha256
                ):
                    return False
            if channel == "tool":
                if key in self._used:
                    return False
                self._used.add(key)
                self._tool_reserved.add(key)
                self._tool_receipts[key] = (
                    digest, auth_snapshot_id, datetime.now(UTC).isoformat()
                )
                return True
            if key in self._proxy_seen:
                return False
            if key not in self._tool_reserved:
                if key in self._used:
                    return False
                self._used.add(key)
            self._proxy_seen.add(key)
            if reserve_proxy:
                self._proxy_pending[key] = digest
            else:
                proxy_receipt = (digest, datetime.now(UTC).isoformat())
                self._proxy_receipts[key] = proxy_receipt
                sender_receipt = self._tool_receipts.get(key)
                if sender_receipt is not None:
                    audit = grant, sender_receipt, proxy_receipt
        if audit is not None:
            return self._audit_completed_dispatch(key, *audit)
        return True

    def attest_proxy_dispatch(self, run_id: str, call_id: str, digest: str) -> None:
        """Complete a checked proxy reservation at the upstream send boundary."""
        key = (run_id, call_id)
        audit: tuple[ExactPostGrant, tuple[str, str, str], tuple[str, str]] | None = None
        with self._lock:
            if self._proxy_pending.get(key) != digest:
                raise ValueError("proxy dispatch has no matching exact POST reservation")
            del self._proxy_pending[key]
            proxy_receipt = (digest, datetime.now(UTC).isoformat())
            self._proxy_receipts[key] = proxy_receipt
            sender_receipt = self._tool_receipts.get(key)
            grant = self._grants.get(key)
            if sender_receipt is not None and grant is not None:
                audit = grant, sender_receipt, proxy_receipt
        if audit is not None:
            self._audit_completed_dispatch(key, *audit)

    def _install_source_bundle(
        self, key: tuple[str, str], proposed: tuple[ExactPostGrant, ...]
    ) -> None:
        """Install a dynamically approved source and its B restore atomically."""
        if not isinstance(proposed, tuple) or not proposed:
            return
        source = next(
            (grant for grant in proposed if (grant.run_id, grant.call_id) == key), None
        )
        if source is None or source.purpose != "source":
            return
        with self._lock:
            keys = [(grant.run_id, grant.call_id) for grant in proposed]
            expected_purposes = (
                {"source", "requester_restore"}
                if source.required_restore_call_id else {"source"}
            )
            if (
                len(proposed) != len(expected_purposes)
                or {grant.purpose for grant in proposed} != expected_purposes
                or len(set(keys)) != len(keys)
                or any(item in self._grants for item in keys)
                or any(grant.url not in self._urls for grant in proposed)
                or any(grant.run_id != source.run_id for grant in proposed)
                or any(grant.candidate_id != source.candidate_id for grant in proposed)
                or (source.required_restore_call_id and not any(
                    grant.call_id == source.required_restore_call_id
                    and grant.purpose == "requester_restore"
                    and grant.auth_context_id == source.auth_context_id
                    and grant.auth_snapshot_id == source.auth_snapshot_id
                    and grant.principal_id == source.principal_id
                    and grant.selector == source.selector
                    and grant.source_transaction_id == source.call_id
                    and grant.source_sha256 == source.request_sha256
                    for grant in proposed
                ))
            ):
                return
            issued = datetime.now(UTC).isoformat()
            for grant in proposed:
                grant_key = (grant.run_id, grant.call_id)
                self._grants[grant_key] = grant
                self._issued_at[grant_key] = issued

    def proxy_attested(self, run_id: str, call_id: str) -> bool:
        with self._lock:
            key = run_id, call_id
            return key in self._proxy_receipts and key not in self._audit_failed

    def receipts(
        self, run_id: str, call_id: str
    ) -> tuple[tuple[str, str, str] | None, tuple[str, str] | None]:
        """Private sender/proxy attestations for a verifier in the same run."""
        key = (run_id, call_id)
        with self._lock:
            proxy = None if key in self._audit_failed else self._proxy_receipts.get(key)
            return self._tool_receipts.get(key), proxy

    def grant_for(self, run_id: str, call_id: str) -> ExactPostGrant | None:
        with self._lock:
            return self._grants.get((run_id, call_id))

    def grant_issued_at(self, run_id: str, call_id: str) -> str:
        with self._lock:
            return self._issued_at.get((run_id, call_id), "")
