"""Project bounded, non-secret SPA link input leads from a trusted tool result."""

from __future__ import annotations

import json
import re
import unicodedata
from urllib.parse import urlsplit, urlunsplit

from base_harness.redaction import is_sensitive_name, mask_text, mask_url
from base_harness.types import EngineRunResult, ToolResult, ToolStatus, XssDocumentLinkLead

_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_QUERY_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}\Z")
_OPAQUE_SEGMENT = re.compile(
    r"(?:[0-9]{8,}|[a-fA-F0-9]{16,}|[A-Za-z0-9_-]{24,}|"
    r"[a-fA-F0-9]{8}-(?:[a-fA-F0-9]{4}-){3}[a-fA-F0-9]{12})\Z"
)
_MAX_CONTENT = 65_536
_MAX_LINKS = 24
_MAX_CHANGES = 64
_CALL_ID = re.compile(r"call_[0-9a-f]{32}\Z")
_INTENT_ID = re.compile(r"[A-Za-z0-9_.-]{1,100}\Z")
_WORKER_ID = re.compile(r"[0-9a-f]{32}\Z")


def _origin(value: object) -> tuple[str, str, int] | None:
    if not isinstance(value, str) or not 1 <= len(value) <= 2048:
        return None
    try:
        parts = urlsplit(value)
        if (
            parts.scheme not in {"http", "https"}
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
        ):
            return None
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return None
    return parts.scheme, parts.hostname.lower(), port


def _safe_document_url(value: object, display_url: str) -> bool:
    if not isinstance(value, str) or len(value) > 2048 or _origin(value) != _origin(display_url):
        return False
    try:
        parts = urlsplit(value)
    except ValueError:
        return False
    if (
        not parts.path.startswith("/")
        or parts.query or parts.fragment
        or urlunsplit(parts) != value
        or any(ord(char) <= 32 or ord(char) == 127 for char in value)
        or any(unicodedata.category(char).startswith("C") for char in value)
        or any(char in parts.path for char in ("%", "\\", ";"))
        or "//" in parts.path
        or mask_url(value) != value
        or mask_text(value) != value
    ):
        return False
    return not any(
        segment in {".", ".."}
        or len(segment) > 80
        or is_sensitive_name(segment)
        or _OPAQUE_SEGMENT.fullmatch(segment) is not None
        for segment in parts.path.split("/") if segment
    )


def _safe_key(value: object) -> bool:
    return (
        isinstance(value, str)
        and _QUERY_KEY.fullmatch(value) is not None
        and not is_sensitive_name(value)
        and mask_text(value) == value
    )


def project_document_link_input_leads(result: ToolResult) -> tuple[XssDocumentLinkLead, ...]:
    """Accept only a complete, internally consistent public SPA observation.

    The input is a code-owned tool result at the worker boundary. No raw href,
    query value, browser cookie, or model-authored final text is copied onward.
    """
    if (
        result.name != "xss_spa_inspect"
        or not result.ok
        or result.synthetic or result.truncated
        or not isinstance(result.content, str)
        or len(result.content) > _MAX_CONTENT
    ):
        return ()
    try:
        document = json.loads(result.content)
    except (TypeError, ValueError, RecursionError):
        return ()
    if not isinstance(document, dict):
        return ()
    display_url = document.get("display_url")
    links = document.get("document_links")
    changes = document.get("document_link_input_changes")
    if (
        document.get("surface_call_id") != result.call_id
        or document.get("surface_status") != "OBSERVED"
        or not isinstance(display_url, str)
        or _origin(display_url) is None
        or not isinstance(links, list) or len(links) > _MAX_LINKS
        or not isinstance(changes, list) or len(changes) > _MAX_CHANGES
        or not changes
    ):
        return ()

    baseline: dict[int, tuple[str, str]] = {}
    for link in links:
        if not isinstance(link, dict):
            return ()
        anchor = link.get("anchor_index")
        url = link.get("document_url")
        digest = link.get("exact_href_sha256")
        if (
            type(anchor) is not int or not 0 <= anchor < 512
            or anchor in baseline
            or not _safe_document_url(url, display_url)
            or not isinstance(digest, str) or _DIGEST.fullmatch(digest) is None
            or link.get("requires_repeat_safe_approval") is not True
        ):
            return ()
        baseline[anchor] = (url, digest)

    leads: list[XssDocumentLinkLead] = []
    seen: set[tuple[int, int, str]] = set()
    for change in changes:
        if not isinstance(change, dict):
            return ()
        anchor = change.get("anchor_index")
        input_index = change.get("input_index")
        url = change.get("document_url")
        key = change.get("changed_query_key")
        query_keys = change.get("query_keys")
        before = change.get("before_href_sha256")
        after = change.get("after_href_sha256")
        signature = change.get("input_signature")
        if (
            type(anchor) is not int or anchor not in baseline
            or type(input_index) is not int or not 0 <= input_index < 24
            or url != baseline[anchor][0]
            or before != baseline[anchor][1]
            or not isinstance(after, str) or _DIGEST.fullmatch(after) is None
            or before == after
            or not isinstance(signature, str) or _DIGEST.fullmatch(signature) is None
            or not _safe_key(key)
            or not isinstance(query_keys, list) or not 1 <= len(query_keys) <= 8
            or any(not _safe_key(item) for item in query_keys)
            or len(set(query_keys)) != len(query_keys)
            or key not in query_keys
            or change.get("requires_repeat_safe_approval") is not True
        ):
            return ()
        identity = (input_index, anchor, key)
        if identity in seen:
            return ()
        seen.add(identity)
        leads.append(XssDocumentLinkLead(
            surface_call_id=result.call_id,
            document_url=url,
            changed_query_key=key,
            input_index=input_index,
            requires_repeat_safe_approval=True,
        ))
    return tuple(leads)


def public_document_link_review_candidates(result: EngineRunResult) -> list[dict[str, object]]:
    """Publish only same-worker, safe projected leads outside Finding counts."""
    candidates: list[dict[str, object]] = []
    seen: set[tuple[str, str, int, str]] = set()
    for summary in result.state.summaries:
        if (
            not isinstance(summary.intent_id, str)
            or not isinstance(summary.worker_run_id, str)
            or _INTENT_ID.fullmatch(summary.intent_id) is None
            or _WORKER_ID.fullmatch(summary.worker_run_id) is None
        ):
            continue
        successful = {
            activity.call_id
            for activity in summary.tool_activities
            if activity.tool_name == "xss_spa_inspect"
            and activity.status is ToolStatus.OK
            and activity.call_id in summary.evidence_ids
        }
        for lead in summary.document_link_input_leads:
            if (
                not isinstance(lead, XssDocumentLinkLead)
                or _CALL_ID.fullmatch(lead.surface_call_id) is None
                or lead.surface_call_id not in successful
                or not _safe_document_url(lead.document_url, lead.document_url)
                or not _safe_key(lead.changed_query_key)
                or type(lead.input_index) is not int
                or not 0 <= lead.input_index < 24
                or lead.requires_repeat_safe_approval is not True
            ):
                continue
            identity = (
                summary.worker_run_id, lead.surface_call_id,
                lead.input_index, lead.changed_query_key,
            )
            if identity in seen:
                continue
            seen.add(identity)
            candidates.append({
                "status": "REVIEW",
                "reason_code": "XSS_DOCUMENT_LINK_INPUT_UNVERIFIED",
                "intent_id": summary.intent_id,
                "worker_run_id": summary.worker_run_id,
                "surface_call_id": lead.surface_call_id,
                "evidence_call_id": lead.surface_call_id,
                "document_url": lead.document_url,
                "changed_query_key": lead.changed_query_key,
                "input_index": lead.input_index,
                "requires_repeat_safe_approval": True,
            })
            if len(candidates) == 100:
                return candidates
    return candidates
