"""Grant browser loopback access only when the run policy includes a loopback host."""

from __future__ import annotations

import json
import re
from base64 import b64encode, urlsafe_b64encode
from collections.abc import Callable, Iterable
from ipaddress import ip_address
from typing import Any
from urllib.parse import parse_qs, quote, urljoin, urlsplit

from base_harness.config import PolicyConfig
from base_harness.protocols import PolicyGuard
from base_harness.types import PolicyDecision, ToolOutput, ToolSpec

from .e2e_verdict import sanitize_observation_url

_NONCE = re.compile(r"[A-Za-z0-9_-]{16,128}\Z")
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_MAX_REDIRECT_HOPS = 5
_DROPPED_REDIRECT_HEADERS = frozenset({
    "location", "content-length", "content-encoding", "transfer-encoding",
})
_SAFE_METADATA = re.compile(r"[^\x20-\x7e]")
REDACTED = "[REDACTED]"
_HASH_ROUTE = re.compile(r"/[A-Za-z0-9/_.~-]{0,200}")


def guard_check(
    guard: PolicyGuard, spec: ToolSpec, arguments: dict[str, Any], worker_run_id: str,
) -> PolicyDecision:
    """Check one browser-originated request with the run guard's worker binding."""
    return guard.check(spec, arguments, worker_run_id=worker_run_id)  # type: ignore[call-arg]


def read_request_spec() -> ToolSpec:
    """The guard identity of a browser read: an `http_request` GET."""
    return ToolSpec(
        name="http_request", description="", parameters={},
        handler=lambda _args, _context: ToolOutput(""),
        url_params=("url",),
    )


def forward_without_redirect(
    route: Any, allow_get_hop: Callable[[str], bool],
) -> str:
    """Send a routed request once; the browser never follows a redirect on its own.

    Chromium follows a fulfilled 3xx without calling the route handler again, so a
    `Location` handed to the browser would send an unchecked hop (a 307/308 would even
    replay a POST body and its credentials). A redirect of a GET/HEAD is followed here,
    hop by hop, only when `allow_get_hop` accepts the next URL; any other redirect,
    including every redirect of a non-GET request, is delivered as a final response
    without its `Location`. Returns "delivered" or "redirect_blocked".
    """
    request = route.request
    method = request.method
    response = route.fetch(max_redirects=0)
    hops = 0
    while response.status in REDIRECT_STATUSES:
        location = response.headers.get("location", "")
        try:
            target = urljoin(response.url or request.url, location) if location else ""
        except ValueError:
            target = ""
        if (
            method not in {"GET", "HEAD"} or not target or hops >= _MAX_REDIRECT_HOPS
            or not allow_get_hop(target)
        ):
            headers = {
                key: value for key, value in response.headers.items()
                if key.lower() not in _DROPPED_REDIRECT_HEADERS
            }
            route.fulfill(status=response.status, headers=headers, body=b"")
            return "redirect_blocked"
        hops += 1
        response = route.fetch(url=target, method=method, max_redirects=0)
    route.fulfill(response=response)
    return "delivered"


def secret_forms(secret: str) -> frozenset[bytes]:
    """Literal and common encoded/derived byte forms of one secret value."""
    if not secret:
        return frozenset()
    raw = secret.encode()
    forms = {
        raw,
        b64encode(raw), b64encode(raw).rstrip(b"="),
        urlsafe_b64encode(raw), urlsafe_b64encode(raw).rstrip(b"="),
        raw.hex().encode(), raw.hex().upper().encode(),
        quote(secret, safe="").encode(), quote(secret, safe="").lower().encode(),
        quote(secret, safe="").replace("%20", "+").encode(),
        json.dumps(secret)[1:-1].encode(),
    }
    return frozenset(form for form in forms if form)


def contains_secret_form(data: bytes | str | None, secrets: Iterable[str]) -> bool:
    """True when `data` holds any secret literally or in an encoded/derived form."""
    if not data:
        return False
    blob = data.encode("utf-8", "surrogatepass") if isinstance(data, str) else data
    return any(form in blob for secret in secrets for form in secret_forms(secret))


def sanitize_metadata(value: Any, secrets: Iterable[str], *, limit: int = 200) -> str:
    """Bound page-derived text for tool output; drop it entirely if it carries a secret."""
    text = value if isinstance(value, str) else ""
    secrets = tuple(secret for secret in secrets if secret)
    if contains_secret_form(text, secrets):
        return REDACTED
    text = _SAFE_METADATA.sub("?", text)
    return text if len(text) <= limit else text[:limit] + "..."


def sanitize_url_metadata(url: Any, secrets: Iterable[str] = ()) -> str:
    """Page/target URL for tool output: scheme://host/path, never query values or userinfo.

    A hash route (`#/path`) is kept only when it is plain path text, since SPA pages are
    addressed by it; any other fragment is dropped. A URL carrying a secret is redacted.
    """
    if not isinstance(url, str) or not url:
        return ""
    cleaned = sanitize_observation_url(url)
    if not cleaned:
        return ""
    try:
        fragment = urlsplit(url).fragment
    except ValueError:
        return ""
    if fragment and _HASH_ROUTE.fullmatch(fragment):
        cleaned += "#" + fragment
    return sanitize_metadata(cleaned, secrets, limit=300)


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


def grant_scoped_loopback_access(context: Any, policy: PolicyConfig, origin: str) -> None:
    """Permit the app origin to reach a policy-approved local companion service."""
    if any(
        (host := urlsplit(f"//{entry}").hostname) and _is_loopback(host)
        for entry in policy.allowed_hosts
    ):
        context.grant_permissions(["local-network-access"], origin=origin)


def valid_companion_status_url(url: str, policy: PolicyConfig) -> bool:
    """Accept one policy-scoped loopback status endpoint without query or fragment."""
    if not url:
        return True
    try:
        parsed = urlsplit(url)
        return (
            parsed.scheme in {"http", "https"}
            and bool(parsed.hostname and _is_loopback(parsed.hostname))
            and not parsed.username and not parsed.password
            and not parsed.query and not parsed.fragment
            and policy.url_scope_error("companion_status_url", url) is None
        )
    except ValueError:
        return False


def route_companion_status(
    route: Any,
    status_url: str,
    policy: PolicyConfig,
    guard: PolicyGuard,
    worker_run_id: str,
) -> bool:
    """Handle only a nonce-bound local status GET or its browser CORS preflight.

    Callers count this request against their request cap before calling. A redirect
    from the status endpoint is never followed.
    """
    if not status_url:
        return False
    request = route.request
    parsed = urlsplit(request.url)
    base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    if base != status_url:
        return False
    allowed_query = parse_qs(parsed.query, strict_parsing=False)
    nonce = allowed_query.get("nonce", [])
    valid = (
        request.method in {"GET", "OPTIONS"}
        and set(allowed_query) == {"nonce"}
        and len(nonce) == 1 and bool(_NONCE.fullmatch(nonce[0]))
        and policy.url_scope_error("companion_status_url", request.url) is None
    )
    if not valid:
        route.abort()
        return True
    decision = guard_check(
        guard, read_request_spec(), {"method": request.method, "url": request.url},
        worker_run_id,
    )
    if decision.allowed:
        forward_without_redirect(route, lambda _url: False)
    else:
        route.abort()
    return True
