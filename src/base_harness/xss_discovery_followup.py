"""Validate a bounded XSS list-recovery lead against same-worker HTTP evidence."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qsl, unquote_plus, urljoin, urlsplit, urlunsplit

from base_harness.config import PolicyConfig
from base_harness.redaction import is_sensitive_name, mask_text
from base_harness.types import XssDiscoveryFollowup

_PARAMETER = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,79}\Z")
_SIMPLE_VALUE = re.compile(r"[A-Za-z0-9_.-]{0,32}\Z")
_PRESERVABLE_VALUE = re.compile(r"[A-Za-z0-9_-]{1,32}\Z")
_DETAIL_PATH = re.compile(r"(?:view|detail|read|show)(?:s)?(?:\.[a-z0-9]+)?/?\Z", re.I)
_DETAIL_ID_PARAMETER = re.compile(r"(?:^|[_-])(?:id|idx|seq|no|num|number)\Z|(?:Id|Idx|Seq|No)\Z")
_SEARCH_QUERY_NAMES = frozenset(
    {"keyword", "search", "searchterm", "search_term", "query", "q", "term"}
)
_SIDE_EFFECT_PATH = re.compile(
    r"delete|remove|logout|signout|update|save|create|submit|transfer|"
    r"withdraw|send|pay|edit|write|mutate|change",
    re.IGNORECASE,
)
_SIDE_EFFECT_PARAMETER = frozenset({"action", "operation", "op", "method", "command", "cmd", "do"})


class _Anchors(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hrefs: list[str] = []
        self.base_href: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(reversed(attrs))  # HTML keeps the first duplicate attribute.
        if tag == "base" and "href" in values and self.base_href is None:
            self.base_href = values["href"] or ""
        elif tag == "a" and len(self.hrefs) < 256 and values.get("href"):
            self.hrefs.append(values["href"])


def _same_origin(first: str, second: str) -> bool:
    try:
        a, b = urlsplit(first), urlsplit(second)
        return (
            a.scheme in {"http", "https"}
            and a.scheme == b.scheme
            and a.hostname is not None
            and a.hostname.lower() == (b.hostname or "").lower()
            and (a.port or (443 if a.scheme == "https" else 80))
            == (b.port or (443 if b.scheme == "https" else 80))
        )
    except ValueError:
        return False


def has_observed_detail_link(body: str, source_url: str) -> bool:
    """Recognize a usable record-detail lead, not any navigation query link."""
    parser = _Anchors()
    try:
        parser.feed(body)
        parser.close()
        source_path = urlsplit(source_url).path
        base = source_url
        if parser.base_href is not None:
            raw_base = parser.base_href
            base = (
                urljoin(source_url, raw_base)
                if not any(ord(char) < 33 or char == "\\" for char in raw_base)
                and not raw_base.startswith("///")
                else ""
            )
        for href in parser.hrefs:
            if any(ord(char) < 33 or char == "\\" for char in href) or "#" in href:
                continue
            target = urljoin(base, href)
            parts = urlsplit(target)
            if (
                not _same_origin(source_url, target)
                or parts.username is not None
                or parts.path == source_path
                or _SIDE_EFFECT_PATH.search(parts.path)
                or _DETAIL_PATH.search(parts.path) is None
                or not parts.query
                or len(parts.query) > 1024
                or parts.fragment
            ):
                continue
            pairs = parse_qsl(parts.query, keep_blank_values=True)
            if not 1 <= len(pairs) <= 12 or len({name for name, _ in pairs}) != len(pairs):
                continue
            if any(
                _PARAMETER.fullmatch(name) is None
                or is_sensitive_name(name)
                or name.lower() in _SIDE_EFFECT_PARAMETER
                or _SIMPLE_VALUE.fullmatch(value) is None
                for name, value in pairs
            ):
                continue
            if any(
                _DETAIL_ID_PARAMETER.search(name) is not None
                and _PRESERVABLE_VALUE.fullmatch(value) is not None
                for name, value in pairs
            ):
                return True
    except (ValueError, RecursionError):
        return False
    return False


def _clear_one_query_value(url: str, parameter: str) -> str | None:
    if not isinstance(url, str) or len(url) > 2048 or mask_text(url) != url:
        return None
    try:
        parts = urlsplit(url)
        if (
            parts.scheme not in {"http", "https"}
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or parts.fragment
            or not parts.query
            or len(parts.query) > 1024
            or "\\" in parts.path
            or ".." in parts.path
            or _SIDE_EFFECT_PATH.search(parts.path)
            or parameter.casefold() not in _SEARCH_QUERY_NAMES
            or any(ord(char) < 33 for char in url)
            or urlunsplit(parts) != url
        ):
            return None
        pieces = parts.query.split("&")
        fields = [piece.partition("=") for piece in pieces]
        names = [unquote_plus(key) for key, _, _ in fields]
        if (
            len(fields) > 12
            or len(set(names)) != len(names)
            or any(not _PARAMETER.fullmatch(name) or is_sensitive_name(name) for name in names)
            or any(name.lower() in _SIDE_EFFECT_PARAMETER for name in names)
            or any(_SIMPLE_VALUE.fullmatch(unquote_plus(value)) is None for _, _, value in fields)
            or names.count(parameter) != 1
        ):
            return None
        index = names.index(parameter)
        key, separator, value = fields[index]
        if separator != "=" or not value:
            return None
        pieces[index] = key + "="
        return urlunsplit(parts._replace(query="&".join(pieces)))
    except ValueError:
        return None


def extract_xss_discovery_followups(
    surface_maps: Sequence[tuple[str, dict[str, Any]]],
    masked_transactions: Mapping[str, Mapping[str, Any]],
    policy: PolicyConfig | None,
) -> tuple[XssDiscoveryFollowup, ...]:
    """Promote only same-worker, complete, in-scope neutral-search GET proposals.

    A Tool result supplies an action and a source call ID, not a URL or authority.
    The URL is reconstructed from the saved request and still needs ordinary
    HTTP permission, repeat-safety confirmation, and remaining request budget.
    """
    if policy is None:
        return ()
    found: dict[str, XssDiscoveryFollowup] = {}
    for map_call_id, document in surface_maps[:10]:
        input_ids = document.get("input_call_ids")
        actions = document.get("recovery_actions")
        if (
            not map_call_id
            or document.get("source_kind") != "same_run_saved_http"
            or not isinstance(input_ids, list)
            or not 1 <= len(input_ids) <= 10
            or any(
                not isinstance(item, str) or item not in masked_transactions for item in input_ids
            )
            or len(set(input_ids)) != len(input_ids)
            or not isinstance(actions, list)
            or len(actions) > 2
        ):
            continue
        for action in actions:
            if not isinstance(action, dict) or set(action) != {
                "action",
                "source_call_id",
                "parameter",
                "reason",
                "requires_repeat_safe_get",
            }:
                continue
            source_id = action["source_call_id"]
            parameter = action["parameter"]
            if (
                action["action"] != "clear_query_parameter"
                or action["reason"] != "no_distinct_html_link_input_observed"
                or action["requires_repeat_safe_get"] is not True
                or not isinstance(source_id, str)
                or source_id not in input_ids
                or not isinstance(parameter, str)
                or _PARAMETER.fullmatch(parameter) is None
            ):
                continue
            record = masked_transactions[source_id]
            request = record.get("request") or {}
            response = record.get("response") or {}
            body = response.get("body") or {}
            execution = record.get("execution") or {}
            source_url = request.get("url")
            if (
                request.get("method") != "GET"
                or not isinstance(source_url, str)
                or type(response.get("status")) is not int
                or not 200 <= response["status"] < 300
                or body.get("state") != "captured"
                or body.get("truncated") is not False
                or not isinstance(body.get("text"), str)
                or len(body["text"]) > 128_000
                or execution.get("error")
                or execution.get("timeout") is True
                or policy.url_scope_error("source", source_url) is not None
            ):
                continue
            headers = response.get("headers") or []
            if not any(
                isinstance(header, dict)
                and str(header.get("name", "")).lower() == "content-type"
                and "text/html" in str(header.get("value", "")).lower()
                for header in headers
            ):
                continue
            followup_url = _clear_one_query_value(source_url, parameter)
            if (
                followup_url is None
                or not _same_origin(source_url, followup_url)
                or policy.url_scope_error("followup", followup_url) is not None
                or has_observed_detail_link(body["text"], source_url)
            ):
                continue
            found.setdefault(
                followup_url,
                XssDiscoveryFollowup(
                    url=followup_url,
                    parameter=parameter,
                    source_call_id=source_id,
                ),
            )
            if len(found) >= 2:
                return tuple(found.values())
    return tuple(found.values())
