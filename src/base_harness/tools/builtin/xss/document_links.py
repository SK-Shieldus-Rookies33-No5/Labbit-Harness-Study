"""Passively ground same-origin document links shown by a rendered SPA.

This module only reads anchor snapshots and compares caller-supplied snapshots.
It never clicks a link, changes an input, or sends an HTTP request. The browser
runtime must enforce a zero-network window if it changes one local input to
observe how a link is built. A link remains a lead until its exact GET path and
query names have separate repeat-safe approval.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit, urlunsplit

from base_harness.redaction import is_sensitive_name, mask_text, mask_url

from .http_chain import _origin

_MAX_ANCHORS = 128
_MAX_ANCHORS_SCANNED = 512
_MAX_LINKS = 24
_MAX_HREF = 2048
_MAX_QUERY = 512
_MAX_QUERY_VALUE = 120
_SAFE_QUERY_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}\Z")
_SAFE_MARKER = re.compile(r"[A-Za-z0-9_-]{8,80}\Z")
_DIGEST = re.compile(r"[a-f0-9]{64}\Z")
_BAD_PERCENT = re.compile(r"%(?![a-fA-F0-9]{2})")
_OPAQUE_SEGMENT = re.compile(
    r"(?:[0-9]{8,}|[a-fA-F0-9]{16,}|[A-Za-z0-9_-]{24,}|"
    r"[a-fA-F0-9]{8}-(?:[a-fA-F0-9]{4}-){3}[a-fA-F0-9]{12})\Z"
)

# el.href resolves a relative DOM href against document.baseURI. Reading it
# does not follow the link. Keep the original DOM index for before/after joins.
_VISIBLE_ANCHORS_JS = """() => Array.from(document.querySelectorAll('a[href]'))
  .slice(0, 512).map((el, index) => ({
    index,
    href: el.href.slice(0, 2049),
    visible: el.getClientRects().length > 0 &&
      getComputedStyle(el).visibility === 'visible' &&
      getComputedStyle(el).display !== 'none' &&
      (!el.checkVisibility || el.checkVisibility({
        checkOpacity: true, checkVisibilityCSS: true
      })) &&
      !el.closest('[hidden],[aria-hidden="true"]')
  })).filter(row => row.visible).slice(0, 128)"""


@dataclass(frozen=True, slots=True)
class DocumentLink:
    """An observed anchor, with its exact href kept out of public projection."""

    anchor_index: int
    document_url: str
    query_keys: tuple[str, ...]
    href_sha256: str
    href: str = field(repr=False, compare=False)

    def public(self) -> dict[str, Any]:
        return {
            "anchor_index": self.anchor_index,
            "document_url": self.document_url,
            "query_keys": list(self.query_keys),
            "exact_href_sha256": self.href_sha256,
            "requires_repeat_safe_approval": True,
        }


@dataclass(frozen=True, slots=True)
class InputLinkChange:
    """One visible input changed exactly one query field on one anchor."""

    input_index: int
    input_signature: str
    anchor_index: int
    document_url: str
    query_keys: tuple[str, ...]
    changed_query_key: str
    before_href_sha256: str
    after_href_sha256: str
    before_href: str = field(repr=False, compare=False)
    after_href: str = field(repr=False, compare=False)

    def public(self) -> dict[str, Any]:
        return {
            "input_index": self.input_index,
            "input_signature": self.input_signature,
            "anchor_index": self.anchor_index,
            "document_url": self.document_url,
            "query_keys": list(self.query_keys),
            "changed_query_key": self.changed_query_key,
            "before_href_sha256": self.before_href_sha256,
            "after_href_sha256": self.after_href_sha256,
            "requires_repeat_safe_approval": True,
        }


def _safe_query_value(value: str) -> bool:
    """Permit ordinary Unicode labels while excluding controls and known secrets."""
    return (
        len(value) <= _MAX_QUERY_VALUE
        and "\ufffd" not in value
        and all(not unicodedata.category(char).startswith("C") for char in value)
        and mask_text(value) == value
    )


def _safe_document_href(display_url: str, href: object) -> tuple[str, tuple[str, ...]] | None:
    """Parse an exact, same-origin anchor URL without treating it as approval."""
    if (
        not isinstance(href, str) or not 1 <= len(href) <= _MAX_HREF
        or any(ord(char) <= 32 or ord(char) == 127 for char in href)
        or _BAD_PERCENT.search(href)
    ):
        return None
    try:
        page, link = urlsplit(display_url), urlsplit(href)
        if (
            _origin(display_url) is None or _origin(display_url) != _origin(href)
            or link.username is not None or link.password is not None
            or link.fragment or not link.path.startswith("/")
            or "\\" in href or ";" in href or "//" in link.path
            or "%" in link.path
            or len(link.query) > _MAX_QUERY or mask_url(href) != href
            or (link.path == (page.path or "/") and not link.query)
        ):
            return None
        decoded_path = unquote(link.path)
        if (
            "\\" in decoded_path or "//" in decoded_path or ";" in decoded_path
            or mask_text(decoded_path) != decoded_path
            or any(
                segment in {".", ".."} or is_sensitive_name(segment)
                or _OPAQUE_SEGMENT.fullmatch(segment) is not None
                for segment in decoded_path.split("/") if segment
            )
        ):
            return None
        pairs = parse_qsl(link.query, keep_blank_values=True, strict_parsing=True)
        if len(pairs) > 8 or len({name for name, _ in pairs}) != len(pairs):
            return None
        if any(
            _SAFE_QUERY_NAME.fullmatch(name) is None
            or is_sensitive_name(name)
            or not _safe_query_value(value)
            for name, value in pairs
        ):
            return None
        document_url = urlunsplit((link.scheme, link.netloc, link.path, "", ""))
        return document_url, tuple(name for name, _ in pairs)
    except ValueError:
        return None


def collect_visible_document_links(page: Any, display_url: str) -> tuple[DocumentLink, ...]:
    """Read a bounded DOM anchor snapshot; no click, fill, navigation or fetch."""
    rows = page.evaluate(_VISIBLE_ANCHORS_JS)
    if not isinstance(rows, list) or len(rows) > _MAX_ANCHORS:
        raise ValueError("invalid visible anchor snapshot")
    links: list[DocumentLink] = []
    seen: set[str] = set()
    for row in rows:
        if not isinstance(row, dict) or row.get("visible") is not True:
            continue
        index, href = row.get("index"), row.get("href")
        if type(index) is not int or not 0 <= index < _MAX_ANCHORS_SCANNED:
            continue
        parsed = _safe_document_href(display_url, href)
        if parsed is None or href in seen:
            continue
        seen.add(href)
        document_url, query_keys = parsed
        links.append(DocumentLink(
            anchor_index=index,
            document_url=document_url,
            query_keys=query_keys,
            href_sha256=hashlib.sha256(href.encode("utf-8")).hexdigest(),
            href=href,
        ))
        if len(links) == _MAX_LINKS:
            break
    return tuple(links)


def correlate_input_link_changes(
    before: tuple[DocumentLink, ...],
    after: tuple[DocumentLink, ...],
    *,
    input_index: int,
    input_signature: str,
    marker: str,
    network_requests_during_change: int,
    display_url_unchanged: bool,
) -> tuple[InputLinkChange, ...]:
    """Attribute one exact href query change to one locally edited input.

    The caller must snapshot before and after *one* benign input edit and count
    all browser requests in that interval. Any request or route change prevents
    correlation. The marker is never used in a network call by this module.
    """
    if (
        type(input_index) is not int or not 0 <= input_index < 24
        or not isinstance(input_signature, str)
        or _DIGEST.fullmatch(input_signature) is None
        or not isinstance(marker, str) or _SAFE_MARKER.fullmatch(marker) is None
        or type(network_requests_during_change) is not int
        or network_requests_during_change != 0
        or display_url_unchanged is not True
        or len(before) != len(after)
        or len(before) >= _MAX_LINKS
    ):
        return ()
    prior = {item.anchor_index: item for item in before}
    current_by_index = {item.anchor_index: item for item in after}
    if (
        len(prior) != len(before) or len(current_by_index) != len(after)
        or set(prior) != set(current_by_index)
        or sum(prior[index].href != current_by_index[index].href for index in prior) != 1
    ):
        return ()
    changes: list[InputLinkChange] = []
    for current in after:
        old = prior.get(current.anchor_index)
        if (
            old is None or old.href == current.href
            or old.document_url != current.document_url
        ):
            continue
        old_fields = dict(parse_qsl(urlsplit(old.href).query, keep_blank_values=True))
        new_fields = dict(parse_qsl(urlsplit(current.href).query, keep_blank_values=True))
        changed = [
            name for name in new_fields
            if new_fields[name] != old_fields.get(name) and new_fields[name] == marker
        ]
        if (
            len(changed) != 1
            or any(name not in new_fields for name in old_fields)
            or [name for name in new_fields if new_fields[name] != old_fields.get(name)]
            != changed
        ):
            continue
        changes.append(InputLinkChange(
            input_index=input_index,
            input_signature=input_signature,
            anchor_index=current.anchor_index,
            document_url=current.document_url,
            query_keys=current.query_keys,
            changed_query_key=changed[0],
            before_href_sha256=old.href_sha256,
            after_href_sha256=current.href_sha256,
            before_href=old.href,
            after_href=current.href,
        ))
        if len(changes) == _MAX_LINKS:
            break
    return tuple(changes)
