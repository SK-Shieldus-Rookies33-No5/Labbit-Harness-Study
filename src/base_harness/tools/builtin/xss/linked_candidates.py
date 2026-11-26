"""Select bounded, operator-approved GET leads from an observed HTML page.

This module only turns a complete seed page and the same-run XSS surface map
into possible follow-up inputs. The caller must still use the Harness policy
and HTTP tools to request a candidate; discovery is never a vulnerability
verdict or proof that a GET has no side effects.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from base_harness.redaction import is_sensitive_name
from base_harness.tools.urls import resolve_http_url

_PARAMETER = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,79}\Z")
_SIMPLE_VALUE = re.compile(r"[A-Za-z0-9_.-]{0,32}\Z")
_PRESERVABLE_VALUE = re.compile(r"[A-Za-z0-9_-]{1,32}\Z")
_SIDE_EFFECT_PATH = re.compile(
    r"delete|remove|logout|signout|update|save|create|submit|transfer|"
    r"withdraw|send|pay|edit|write|mutate|change",
    re.IGNORECASE,
)
_SIDE_EFFECT_PARAMETER = frozenset(
    {"action", "operation", "op", "method", "command", "cmd", "do"}
)
_MAX_HTML_CHARS = 128_000
_MAX_LINKS = 256
_MAX_QUERY_CHARS = 1024
_MAX_QUERY_PARAMETERS = 12
_MAX_CANDIDATES = 20


class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hrefs: list[str] = []
        self.base_href: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(reversed(attrs))  # HTML uses the first duplicate attribute.
        if tag == "base" and "href" in values and self.base_href is None:
            self.base_href = values["href"] or ""
            return
        if tag != "a" or len(self.hrefs) >= _MAX_LINKS:
            return
        href = values.get("href")
        if href:
            self.hrefs.append(href)


def _safe_pairs(url: str) -> list[tuple[str, str]] | None:
    parts = urlsplit(url)
    if not parts.query or len(parts.query) > _MAX_QUERY_CHARS:
        return None
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    if not pairs or len(pairs) > _MAX_QUERY_PARAMETERS:
        return None
    names: set[str] = set()
    for name, value in pairs:
        if (
            name in names
            or _PARAMETER.fullmatch(name) is None
            or is_sensitive_name(name)
            or name.lower() in _SIDE_EFFECT_PARAMETER
            or _SIMPLE_VALUE.fullmatch(value) is None
        ):
            return None
        names.add(name)
    return pairs


def select_linked_get_candidates(
    *,
    seed_url: str,
    seed_html: str,
    surface_candidates: list[dict[str, Any]],
    allowed_paths: tuple[str, ...] | list[str],
    limit: int = 8,
) -> list[dict[str, Any]]:
    """Return only exact-path approved, same-origin HTML link query candidates.

    `surface_candidates` must be from `xss_surface_map` over the same seed HTTP
    response. The function intersects that map with actual anchor links and
    retains one simple original value per selected parameter. Requiring that
    value allows a later marker/probe request to preserve an existing record ID.
    """
    if not isinstance(seed_html, str) or len(seed_html) > _MAX_HTML_CHARS:
        raise ValueError("seed HTML must be complete and at most 128000 characters")
    if type(limit) is not int or not 1 <= limit <= _MAX_CANDIDATES:
        raise ValueError("candidate limit must be between 1 and 20")
    seed = resolve_http_url(seed_url)
    if seed is None or urlsplit(seed).fragment:
        raise ValueError("seed URL must be an absolute HTTP(S) URL")
    seed_parts = urlsplit(seed)
    paths = set(allowed_paths)
    if not paths or any(
        not isinstance(path, str)
        or not path.startswith("/")
        or path.startswith("//")
        or "?" in path
        or "#" in path
        or "\\" in path
        or ".." in path
        for path in paths
    ):
        raise ValueError("allow exact, plain linked GET paths only")

    indexed: dict[tuple[str, str], dict[str, Any]] = {}
    for candidate in surface_candidates:
        if (
            candidate.get("method") != "GET"
            or candidate.get("location") != "query"
            or "html_link" not in candidate.get("observed_in", [])
            or candidate.get("requires_approval") is not False
        ):
            continue
        url = candidate.get("url")
        parameter = candidate.get("parameter")
        if not isinstance(url, str) or not isinstance(parameter, str):
            continue
        indexed[(url, parameter)] = candidate

    parser = _Links()
    parser.feed(seed_html)
    parser.close()
    base = seed if parser.base_href is None else resolve_http_url(parser.base_href, seed) or ""
    selected: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for raw_href in parser.hrefs:
        if "#" in raw_href or "\\" in raw_href:
            continue
        resolved = resolve_http_url(raw_href, base)
        if resolved is None:
            continue
        parts = urlsplit(resolved)
        if (
            (parts.scheme, parts.netloc) != (seed_parts.scheme, seed_parts.netloc)
            or parts.path not in paths
            or _SIDE_EFFECT_PATH.search(parts.path)
        ):
            continue
        pairs = _safe_pairs(resolved)
        if pairs is None:
            continue
        clean_url = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        normalized_url = urlunsplit(
            (parts.scheme, parts.netloc, parts.path, urlencode(pairs), "")
        )
        for parameter, original_value in pairs:
            if _PRESERVABLE_VALUE.fullmatch(original_value) is None:
                continue
            candidate = indexed.get((clean_url, parameter))
            key = (normalized_url, parameter)
            if candidate is None or key in seen:
                continue
            seen.add(key)
            selected.append(
                {
                    "url": normalized_url,
                    "parameter": parameter,
                    "original_value": original_value,
                    "surface_candidate_id": candidate.get("candidate_id"),
                    "evidence_call_ids": candidate.get("evidence_call_ids", []),
                    "operator_allowed_path": parts.path,
                }
            )
            if len(selected) >= limit:
                return selected
    return selected
