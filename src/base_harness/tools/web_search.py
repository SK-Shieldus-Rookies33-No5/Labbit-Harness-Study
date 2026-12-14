"""Host-only search backends and outbound query screening for public research.

Only the host selects a backend. Search result links are text and are never fetched.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Callable, Collection
from dataclasses import dataclass
from ipaddress import ip_address
from math import isfinite
from time import monotonic
from typing import Any, Protocol
from urllib.parse import unquote_plus, urlsplit

import httpx

from base_harness.config import read_experiment_env
from base_harness.protocols import OutputGuard
from base_harness.redaction import sanitize_output_text

MAX_QUERY_CHARS = 256
MAX_RESULTS = 10
MAX_OUTPUT_BYTES = 16_384
SecretMatcher = Callable[[str], bool | None]


@dataclass(frozen=True, slots=True)
class SearchResult:
    title: str
    url: str
    snippet: str
    source: str
    published_at: str | None = None


class WebSearchProvider(Protocol):
    def search(self, query: str, *, max_results: int, timeout_s: float) -> list[SearchResult]:
        """Send one pre-screened query to the configured search API."""
        ...


class QueryBlocked(ValueError):
    """Only a fixed reason code may leave the screening boundary."""


_CREDENTIAL = re.compile(
    r"""(?ix)
    \b(?:bearer|basic)\s+\S+
    | \beyJ[\w-]*\.[\w-]+\.[\w-]*
    | \b(?:sk-|tvly-|gh[pousr]_|AKIA)[a-z0-9_-]{8,}
    | \b(?:authorization|cookie|api[ _-]?key|password|passwd|secret|token|session[_-]?id)
      ["']?\s*[:=]\s*\S+
    | ://[^\s/?#]*@
    | \bfile\s*:
    """
)
_IPV4 = re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
_IPV6 = re.compile(r"[a-f0-9:]*::[a-f0-9:]*|(?:[a-f0-9]{1,4}:){7}[a-f0-9]{1,4}")
# Reject ambiguous URL authorities such as abbreviated or integer IPv4 literals.
_NUMERIC_HOST = re.compile(r"//((?:0x[a-f0-9]+|\d+)(?:\.(?:0x[a-f0-9]+|\d+))*)\.?(?![\w.-])")
_DOTS = str.maketrans("。｡．", "...")


def _private_address(text: str) -> bool:
    for pattern in (_IPV4, _IPV6, _NUMERIC_HOST):
        for literal in pattern.findall(text):
            try:
                if not ip_address(literal).is_global:
                    return True
            except ValueError:
                return True
    return False


def _host(value: str) -> str:
    value = value.strip().translate(_DOTS)
    try:
        return str(ip_address(value))
    except ValueError:
        host = urlsplit(value if "://" in value else "//" + value).hostname
        if not host:
            raise ValueError("invalid blocked host") from None
        return host.rstrip(".").encode("idna").decode().casefold()


def _private_or_target(text: str, blocked_hosts: Collection[str]) -> bool:
    if _CREDENTIAL.search(text) or sanitize_output_text(text, redact_paths=False) != text:
        return True
    folded = text.translate(_DOTS).casefold()
    if _private_address(folded):
        return True
    if "localhost" in folded:
        return True
    for host in blocked_hosts:
        name = _host(host)
        if name in folded or name.encode().decode("idna") in folded:
            return True
    return False


def _strip_controls(text: str) -> str:
    return "".join(c for c in text if unicodedata.category(c) not in {"Cc", "Cf"}).strip()


def screen_search_query(
    query: str, *, secret_matcher: SecretMatcher | None, blocked_hosts: Collection[str] = ()
) -> str:
    """Return the exact safe text to send. Only a definite False certifies a miss.

    Bind the host's run-aware secret lookup to its run ID before passing it here.
    Never pass an index's bare contains method, which omits coverage state.
    """
    if not isinstance(query, str) or len(query) > MAX_QUERY_CHARS:
        raise QueryBlocked("invalid_query")
    cleaned = _strip_controls(query)
    if not cleaned or not cleaned.isprintable():
        raise QueryBlocked("invalid_query")
    # Check both the wire value and normalized/encoded forms without rewriting quoted searches.
    probes = {query, cleaned}
    decoded = cleaned
    for _ in range(3):
        expanded = unicodedata.normalize("NFKC", unquote_plus(decoded))
        if expanded == decoded:
            break
        decoded = _strip_controls(expanded)
        probes.update((expanded, decoded))
    else:
        raise QueryBlocked("query_blocked_private_or_target")
    try:
        safe = secret_matcher is not None and all(
            secret_matcher(probe) is False for probe in probes | {p.casefold() for p in probes}
        )
    except Exception:
        safe = False
    if not safe:
        raise QueryBlocked("query_blocked_secret_screening")
    try:
        private = any(_private_or_target(p, blocked_hosts) for p in probes)
    except ValueError:
        # A malformed host or undecodable name cannot certify a safe destination.
        private = True
    if private:
        raise QueryBlocked("query_blocked_private_or_target")
    return cleaned


class SearchProviderError(Exception):
    """A backend returned an unusable response."""


class SearchProviderUnconfigured(SearchProviderError):
    """Missing host configuration. No request was sent."""


def _result_url(value: str) -> str | None:
    if len(value) > 2048 or "\\" in value or not value.isprintable() or " " in value:
        return None
    try:
        url = urlsplit(value)
        if url.scheme not in {"http", "https"} or not url.hostname or url.username is not None:
            return None
        if url.port == 0 or sanitize_output_text(value, redact_paths=False) != value:
            return None
        return url._replace(netloc=url.netloc.lower(), fragment="").geturl()
    except ValueError:
        return None


def search_response(
    results: list[SearchResult], *, max_results: int, output_guard: OutputGuard,
    max_output_bytes: int = MAX_OUTPUT_BYTES,
) -> str:
    """Project only bounded, inert fields. Drop whole rows to preserve valid JSON."""
    rows: list[dict[str, Any]] = []

    def encode() -> str:
        return json.dumps({
            "evidence_eligible": False, "untrusted_external_content": True, "results": rows,
        }, ensure_ascii=False, separators=(",", ":"))

    content = encode()
    seen = set()
    for result in results:
        url = _result_url(result.url)
        if not url or url in seen:
            continue
        seen.add(url)
        row = {
            "title": result.title[:160], "url": url, "snippet": result.snippet[:400],
            "source": result.source[:64],
            "published_at": result.published_at[:64] if result.published_at else None,
        }
        signals = output_guard.inspect("web_search", "\n".join(v for v in row.values() if v))
        rows.append({**row, "injection_signals": signals})
        candidate = encode()
        if len(candidate.encode("utf-8")) > max_output_bytes:
            rows.pop()
            continue
        content = candidate
        if len(rows) >= max_results:
            break
    return content


def _key(name: str) -> str:
    key = (read_experiment_env(name) or "").strip()
    if not key:
        raise SearchProviderUnconfigured
    return key


@dataclass(frozen=True, kw_only=True)
class _JsonProvider:
    transport: httpx.BaseTransport | None = None
    max_response_bytes: int = 512 * 1024

    def _request(
        self, method: str, url: str, timeout_s: float, *, headers: dict[str, str] | None = None,
        params: dict[str, str | int] | None = None, body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if not isfinite(timeout_s) or timeout_s <= 0:
            raise TimeoutError
        deadline = monotonic() + timeout_s
        # No ambient proxy, persistent cookies, redirects, or unbounded decompression.
        with httpx.Client(
            transport=self.transport, timeout=timeout_s, trust_env=False, follow_redirects=False,
            headers={"Accept": "application/json", "Accept-Encoding": "identity"},
        ) as client, client.stream(
            method, url, params=params, json=body, headers=headers,
        ) as response:
            mime = response.headers.get("content-type", "").partition(";")[0].strip().lower()
            encoding = response.headers.get("content-encoding", "identity").lower()
            if response.status_code != 200 or mime != "application/json" or encoding != "identity":
                raise SearchProviderError
            data = bytearray()
            for chunk in response.iter_bytes():
                if monotonic() > deadline:
                    raise TimeoutError
                if len(data) + len(chunk) > self.max_response_bytes:
                    raise SearchProviderError
                data.extend(chunk)
        payload = json.loads(data.decode("utf-8"))
        if not isinstance(payload, dict):
            raise SearchProviderError
        # Reject key echoes even when the backend JSON-escaped individual characters.
        if headers:
            decoded = json.dumps(payload, ensure_ascii=False)
            if any(value.removeprefix("Bearer ") in decoded for value in headers.values()):
                raise SearchProviderError
        return payload


def _results(
    payload: object, source: str, limit: int, snippet: str, date: str,
) -> list[SearchResult]:
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        raise SearchProviderError
    results = []
    seen = set()
    for item in payload["results"]:
        if not isinstance(item, dict):
            raise SearchProviderError
        url = item.get("url")
        title = item.get("title", "")
        content = item.get(snippet) or ""
        published = item.get(date)
        if not isinstance(url, str) or not isinstance(title, str) or not isinstance(content, str):
            raise SearchProviderError
        if url in seen:
            continue
        seen.add(url)
        results.append(SearchResult(
            title, url, content, source, published if isinstance(published, str) else None,
        ))
        if len(results) >= limit:
            break
    return results


@dataclass(frozen=True)
class SearxngSearchProvider(_JsonProvider):
    base_url: str

    def __post_init__(self) -> None:
        url = urlsplit(self.base_url)
        if (
            url.scheme not in {"http", "https"} or not url.hostname or url.username is not None
            or url.query or url.fragment or "\\" in self.base_url
        ):
            raise ValueError("invalid SearXNG base URL")

    def search(self, query: str, *, max_results: int, timeout_s: float) -> list[SearchResult]:
        data = self._request(
            "GET", self.base_url.rstrip("/") + "/search", timeout_s,
            params={"format": "json", "q": query},
        )
        return _results(data, "searxng", max_results, "content", "publishedDate")


@dataclass(frozen=True)
class BraveSearchProvider(_JsonProvider):
    api_key_env: str = "BRAVE_API_KEY"

    def search(self, query: str, *, max_results: int, timeout_s: float) -> list[SearchResult]:
        data = self._request(
            "GET", "https://api.search.brave.com/res/v1/web/search", timeout_s,
            params={"q": query, "count": max_results},
            headers={"X-Subscription-Token": _key(self.api_key_env)},
        )
        return _results(data.get("web"), "brave", max_results, "description", "page_age")


@dataclass(frozen=True)
class TavilySearchProvider(_JsonProvider):
    api_key_env: str = "TAVILY_API_KEY"

    def search(self, query: str, *, max_results: int, timeout_s: float) -> list[SearchResult]:
        data = self._request(
            "POST", "https://api.tavily.com/search", timeout_s,
            headers={"Authorization": "Bearer " + _key(self.api_key_env)},
            body={"query": query, "max_results": max_results},
        )
        return _results(data, "tavily", max_results, "content", "published_date")


def build_search_provider_from_env() -> WebSearchProvider | None:
    """Prefer SEARXNG_BASE_URL, then BRAVE_API_KEY, then TAVILY_API_KEY.

    Set WEB_SEARCH_PROVIDER to pin one backend. Never fall back when pinned.
    """
    selected = (read_experiment_env("WEB_SEARCH_PROVIDER") or "").strip().lower()
    base = (read_experiment_env("SEARXNG_BASE_URL") or "").strip()
    if selected in {"", "searxng"} and base:
        return SearxngSearchProvider(base)
    if selected in {"", "brave"} and (read_experiment_env("BRAVE_API_KEY") or "").strip():
        return BraveSearchProvider()
    if selected in {"", "tavily"} and (read_experiment_env("TAVILY_API_KEY") or "").strip():
        return TavilySearchProvider()
    return None
