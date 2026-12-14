"""Project worker results and captured evidence into intent summaries."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from contextlib import suppress
from dataclasses import replace
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from base_harness.bola_coverage import observed_get_candidate_id, observed_post_candidate_id
from base_harness.config import PolicyConfig
from base_harness.discovery_release import LedgerRecord
from base_harness.redaction import is_sensitive_name, mask_text
from base_harness.tools.builtin.bola.candidates import record_candidates
from base_harness.tools.builtin.sqli import probe_urls
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    BolaApiCandidate,
    BolaHtmlDocument,
    BolaJsCapture,
    BolaPostVerification,
    BolaReadVerification,
    Discovery,
    E2EObservation,
    EventType,
    IntentExecutionSummary,
    IntentTask,
    InventoryApiEndpoint,
    LoginResult,
    RunResult,
    SqliChainRecord,
    SqliReviewRecord,
    ToolActivitySummary,
    ToolStatus,
    Verdict,
    XssDocumentLinkLead,
    XssInputCandidate,
    redact_event_data,
)

_XSS_INPUT_PARAMETER = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,79}\Z")
_XSS_INPUT_ID = re.compile(r"input_[a-f0-9]{16}\Z")


def _xss_candidate_origin(value: str) -> tuple[str, str, int] | None:
    """Return a strict HTTP origin; tool text is data, not a URL authorization."""
    if not isinstance(value, str) or len(value) > 2048 or value != value.strip():
        return None
    try:
        parts = urlsplit(value)
        if (
            parts.scheme not in {"http", "https"}
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or parts.query
            or parts.fragment
            or urlunsplit(parts) != value
            or any(ord(char) < 33 for char in value)
        ):
            return None
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return None
    return parts.scheme, parts.hostname.lower(), port


def _xss_source_origin(value: str) -> tuple[str, str, int] | None:
    try:
        parts = urlsplit(value)
        clean = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
    except ValueError:
        return None
    return _xss_candidate_origin(clean)


def _xss_source_record_usable(record: dict[str, Any]) -> bool:
    response = record.get("response") or {}
    body = response.get("body") or {}
    execution = record.get("execution") or {}
    status = response.get("status")
    return (
        type(status) is int
        and 200 <= status < 300
        and body.get("state") == "captured"
        and body.get("truncated") is False
        and not execution.get("error")
        and execution.get("timeout") is not True
    )


def _extract_xss_input_candidates(
    surface_maps: Sequence[tuple[str, dict[str, Any]]],
    masked_transactions: dict[str, dict[str, Any]],
    policy: PolicyConfig | None,
) -> tuple[XssInputCandidate, ...]:
    """Promote only compact, same-worker, in-scope input leads from a Tool result.

    `xss_surface_map` describes possible inputs. Its JSON is untrusted evidence,
    so every source call and URL is checked against captured HTTP and Policy Guard
    scope. Prior-worker call IDs are provenance only, never reusable HTTP evidence.
    """
    if policy is None:
        return ()
    found: dict[str, XssInputCandidate] = {}
    for map_call_id, document in surface_maps[:10]:
        input_ids = document.get("input_call_ids")
        rows = document.get("candidates")
        if (
            document.get("source_kind") != "same_run_saved_http"
            or not isinstance(input_ids, list)
            or not 1 <= len(input_ids) <= 10
            or any(
                not isinstance(item, str) or item not in masked_transactions for item in input_ids
            )
            or len(set(input_ids)) != len(input_ids)
            or not isinstance(rows, list)
            or len(rows) > 50
            or not map_call_id
        ):
            continue
        for row in rows:
            if len(found) >= 50:
                break
            if not isinstance(row, dict):
                continue
            candidate_id = row.get("candidate_id")
            method = row.get("method")
            url = row.get("url")
            location = row.get("location")
            parameter = row.get("parameter")
            evidence_ids = row.get("evidence_call_ids")
            requires_approval = row.get("requires_approval")
            priority = row.get("priority_score")
            if (
                not isinstance(candidate_id, str)
                or _XSS_INPUT_ID.fullmatch(candidate_id) is None
                or not isinstance(method, str)
                or method not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
                or not isinstance(url, str)
                or _xss_candidate_origin(url) is None
                or mask_text(url) != url
                or policy.url_scope_error("candidate", url) is not None
                or not isinstance(location, str)
                or location not in {"query", "form_body", "json_body"}
                or not isinstance(parameter, str)
                or _XSS_INPUT_PARAMETER.fullmatch(parameter) is None
                or is_sensitive_name(parameter)
                or mask_text(parameter) != parameter
                or type(requires_approval) is not bool
                or requires_approval != (method not in {"GET", "HEAD", "OPTIONS"})
                or type(priority) is not int
                or not -100 <= priority <= 1000
                or not isinstance(evidence_ids, list)
                or not evidence_ids
                or len(evidence_ids) > 10
                or any(not isinstance(item, str) or item not in input_ids for item in evidence_ids)
                or len(set(evidence_ids)) != len(evidence_ids)
            ):
                continue
            expected_id = (
                "input_"
                + hashlib.sha256(
                    "\x00".join((method, url, location, parameter)).encode("utf-8")
                ).hexdigest()[:16]
            )
            if candidate_id != expected_id:
                continue
            origin = _xss_candidate_origin(url)
            if any(
                not _xss_source_record_usable(masked_transactions[call_id])
                or _xss_source_origin(
                    str((masked_transactions[call_id].get("request") or {}).get("url", ""))
                )
                != origin
                for call_id in evidence_ids
            ):
                continue
            observed = row.get("observed_in", [])
            discovered = row.get("discovered_by", [])
            if (
                not isinstance(observed, list)
                or len(observed) > 10
                or any(
                    not isinstance(item, str)
                    or item
                    not in {"request", "html_form", "html_link", "inline_script", "script_response"}
                    for item in observed
                )
                or not isinstance(discovered, list)
                or len(discovered) > 10
                or any(
                    not isinstance(item, str) or item not in {"http_html", "static_js"}
                    for item in discovered
                )
            ):
                continue
            found.setdefault(
                candidate_id,
                XssInputCandidate(
                    candidate_id=candidate_id,
                    method=method,
                    url=url,
                    location=location,
                    parameter=parameter,
                    requires_approval=requires_approval,
                    evidence_call_ids=tuple(evidence_ids),
                    source_call_id=map_call_id,
                    priority_score=priority,
                    observed_in=tuple(observed),
                    discovered_by=tuple(discovered),
                    probe_permission_status=(
                        "exact_write_approval_required"
                        if requires_approval
                        else "repeat_safety_unassessed"
                    ),
                ),
            )
            if len(found) >= 50:
                break
    return tuple(found.values())


def _extract_bola_api_candidates(
    inventories: Sequence[tuple[str, dict[str, Any]]],
    masked_transactions: dict[str, dict[str, Any]],
    policy: PolicyConfig | None,
    intent: IntentTask,
    worker_run_id: str,
    eligible_normal_get_ids: frozenset[str] = frozenset(),
    eligible_discovery_get_ids: frozenset[str] = frozenset(),
) -> tuple[tuple[BolaApiCandidate, ...], int]:
    """Keep bounded API leads only when a saved capture backs inventory provenance."""
    if policy is None:
        return (), 0
    found: dict[str, BolaApiCandidate] = {}
    seen: set[str] = set()
    omitted = 0
    inventory_rows: list[tuple[str, dict[str, Any]]] = []
    for call_id, document in inventories[:10]:
        rows = document.get("endpoints")
        if not call_id or not isinstance(rows, list) or len(rows) > 500:
            continue
        inventory_rows.extend((call_id, row) for row in rows if isinstance(row, dict))
    # Keep the existing global cap while ensuring newly admitted POST leads cannot
    # crowd out previously covered GET routes, even across separate inventory calls.
    inventory_rows.sort(key=lambda item: item[1].get("method") != "GET")
    for transaction_id in sorted(eligible_normal_get_ids | eligible_discovery_get_ids):
        source_kind = (
            "approved_discovery_get"
            if transaction_id in eligible_discovery_get_ids else "observed_get"
        )
        record = masked_transactions.get(transaction_id)
        if not isinstance(record, dict):
            continue
        request = record.get("request") or {}
        response = record.get("response") or {}
        execution = record.get("execution") or {}
        url = request.get("url")
        request_sha = execution.get("prepared_request_sha256")
        if (
            request.get("method") != "GET"
            or not isinstance(url, str)
            or mask_text(url) != url
            or policy.url_scope_error("bola candidate", url) is not None
            or not isinstance(request_sha, str)
            or re.fullmatch(r"[0-9a-f]{64}", request_sha) is None
            or response.get("status") != 200
            or (response.get("body") or {}).get("state") != "captured"
            or (response.get("body") or {}).get("truncated") is not False
            or execution.get("error") is not None
        ):
            continue
        try:
            parts = urlsplit(url)
            identifiers = record_candidates(record)
            segments = [segment for segment in parts.path.split("/") if segment]
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
            continue
        if parts.fragment or not segments:
            continue
        for item in identifiers:
            selector = item.get("selector") or {}
            index = selector.get("path_index")
            if (
                item.get("source") != "request" or item.get("location") != "path"
                or not isinstance(index, int) or isinstance(index, bool)
                or index < 0 or index >= len(segments)
                or segments[index] != item.get("value")
            ):
                continue
            original = segments[index]
            if not original or mask_text(original) != original:
                continue
            template_segments = segments.copy()
            template_segments[index] = "{object}"
            template_path = "/" + "/".join(template_segments)
            if parts.path.endswith("/"):
                template_path += "/"
            template_url = urlunsplit(parts._replace(path=template_path))
            selector_json = json.dumps(selector, sort_keys=True)
            candidate_id = observed_get_candidate_id(
                template_url, transaction_id, request_sha, "path", selector_json, original,
            )
            if candidate_id in seen:
                continue
            seen.add(candidate_id)
            if len(found) >= 50:
                omitted += 1
                continue
            found[candidate_id] = BolaApiCandidate(
                candidate_id=candidate_id, method="GET", url=template_url,
                source_kind=source_kind, source_intent_id=intent.id,
                source_worker_run_id=worker_run_id, source_call_id=transaction_id,
                source_transaction_id=transaction_id, location="path",
                selector_json=selector_json, original_id=original,
                source_request_sha256=request_sha,
            )
    for call_id, row in inventory_rows:
        if row.get("method") not in {"GET", "POST"}:
            continue
        method = row["method"]
        url = row.get("url")
        try:
            path = urlsplit(url).path if isinstance(url, str) else ""
        except ValueError:
            continue
        segments = [segment for segment in path.split("/") if segment]
        object_parents = [
            segments[index - 1]
            for index, segment in enumerate(segments)
            if segment == "{object}" and index > 0
        ]
        if (
            not isinstance(url, str)
            or _xss_candidate_origin(url) is None
            or mask_text(url) != url
            or policy.url_scope_error("bola candidate", url) is not None
            or (method == "GET" and (
                re.search(r"/\{[A-Za-z_][A-Za-z0-9_]*\}(?:/|$)", path)
                is None or not object_parents
            ))
            or (method == "POST" and len(segments) < 2)
            or (method == "GET" and any(
                is_sensitive_name(parent)
                or parent.lower() in {
                    "auth", "login", "session", "sessions", "tokens", "credentials",
                    "passwords", "secrets", "keys",
                }
                for parent in object_parents
            ))
        ):
            continue
        for source in row.get("sources", [])[:10]:
            if not isinstance(source, dict) or source.get("kind") != "javascript":
                continue
            transaction_id = source.get("transaction_id")
            record = masked_transactions.get(transaction_id)
            if (
                not isinstance(transaction_id, str)
                or not isinstance(record, dict)
                or not _xss_source_record_usable(record)
                or _xss_source_origin(str((record.get("request") or {}).get("url", "")))
                != _xss_candidate_origin(url)
            ):
                continue
            headers = (record.get("response") or {}).get("headers") or []
            media_types = [
                str(header.get("value", "")).split(";", 1)[0].strip().lower()
                for header in headers
                if isinstance(header, dict)
                and str(header.get("name", "")).lower() == "content-type"
            ]
            if len(media_types) != 1 or media_types[0] not in {
                "application/javascript", "text/javascript", "application/x-javascript"
            }:
                continue
            candidate_id = "bola_" + hashlib.sha256(
                (method + "\x00" + url).encode("utf-8")
            ).hexdigest()[:16]
            if candidate_id not in seen:
                seen.add(candidate_id)
                if len(found) < 50:
                    found[candidate_id] = BolaApiCandidate(
                        candidate_id=candidate_id,
                        method=method,
                        url=url,
                        source_kind="javascript",
                        source_intent_id=intent.id,
                        source_worker_run_id=worker_run_id,
                        source_call_id=call_id,
                        source_transaction_id=transaction_id,
                    )
                else:
                    omitted += 1
            break
    for transaction_id, record in masked_transactions.items():
        request = record.get("request") or {}
        response = record.get("response") or {}
        execution = record.get("execution") or {}
        url = request.get("url")
        request_sha = execution.get("prepared_request_sha256")
        try:
            parts = urlsplit(url) if isinstance(url, str) else None
            safe_route = (
                parts is not None
                and not parts.fragment
                and _xss_candidate_origin(urlunsplit(parts._replace(query=""))) is not None
                and not any(is_sensitive_name(name) for name, _ in parse_qsl(parts.query))
            )
        except ValueError:
            safe_route = False
        if (
            request.get("method") != "POST"
            or not isinstance(url, str)
            or not safe_route
            or mask_text(url) != url
            or policy.url_scope_error("bola candidate", url) is not None
            or not isinstance(request_sha, str) or len(request_sha) != 64
            or not 200 <= response.get("status", 0) < 300
            or execution.get("error") is not None
            or execution.get("timeout") is not False
            or execution.get("redirects") != []
            or (request.get("body") or {}).get("truncated") is not False
        ):
            continue
        try:
            identifiers = record_candidates(record)
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
            continue
        for item in identifiers:
            if item.get("source") != "request" or item.get("location") not in {
                "path", "query", "form", "json", "graphql", "header"
            }:
                continue
            original = str(item.get("value", ""))
            if not original or mask_text(original) != original:
                continue
            selector_json = json.dumps(item["selector"], sort_keys=True)
            candidate_id = observed_post_candidate_id(
                url, transaction_id, request_sha, item["location"], selector_json, original
            )
            if candidate_id in seen:
                continue
            seen.add(candidate_id)
            if len(found) >= 50:
                omitted += 1
                continue
            found[candidate_id] = BolaApiCandidate(
                candidate_id=candidate_id, method="POST", url=url,
                source_kind="observed_post", source_intent_id=intent.id,
                source_worker_run_id=worker_run_id, source_call_id=transaction_id,
                source_transaction_id=transaction_id, location=item["location"],
                selector_json=selector_json, original_id=original,
                source_request_sha256=request_sha,
            )
    return tuple(found.values()), omitted


def _captured_js_url(record: dict[str, Any]) -> str | None:
    if not _xss_source_record_usable(record):
        return None
    response = record.get("response") or {}
    media_types = [
        str(header.get("value", "")).split(";", 1)[0].strip().lower()
        for header in response.get("headers") or []
        if isinstance(header, dict) and str(header.get("name", "")).lower() == "content-type"
    ]
    if len(media_types) != 1 or media_types[0] not in {
        "application/javascript", "text/javascript", "application/x-javascript"
    }:
        return None
    raw_url = (record.get("request") or {}).get("url")
    if not isinstance(raw_url, str):
        return None
    try:
        parts = urlsplit(raw_url)
        if parts.scheme not in {"http", "https"} or not parts.netloc:
            return None
        url = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    except ValueError:
        return None
    return url if mask_text(url) == url else None


def _captured_js_body_sha256(record: dict[str, Any]) -> str:
    """SHA-256 of the captured JavaScript body text the inventory reads, or "" (fail closed).

    The digest is always computed from the stored body text; a stored `sha256` is never
    trusted on its own. "" when the body is not `captured`, is not explicitly untruncated,
    has no non-empty text, cannot be UTF-8 encoded, or carries a stored digest that disagrees
    with the computed one. An empty digest never deduplicates: the capture stays bound to its
    own worker's inventory."""
    body = (record.get("response") or {}).get("body") or {}
    if not isinstance(body, dict) or body.get("state") != "captured":
        return ""
    if body.get("truncated") is not False:
        return ""
    text = body.get("text")
    if not isinstance(text, str) or not text:
        return ""
    try:
        computed = hashlib.sha256(text.encode("utf-8")).hexdigest()
    except UnicodeEncodeError:
        return ""
    if "sha256" in body and body["sha256"] != computed:
        return ""
    return computed


_HTML_DOCUMENT_LIMIT = 50
_URL_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*:")


class _RelativeReferences(HTMLParser):
    """Whether a document holds a reference that resolves against its own path."""

    def __init__(self) -> None:
        super().__init__()
        self.found = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "base":
            self.found = True  # a base element moves every relative reference
            return
        for name, value in attrs:
            if name not in {"src", "href", "action", "data", "formaction"} or not value:
                continue
            value = value.strip()
            if (
                value
                and not value.startswith(("/", "#"))
                and _URL_SCHEME.match(value) is None
            ):
                self.found = True


def _html_document(
    transaction_id: str, record: dict[str, Any], policy: PolicyConfig | None,
) -> BolaHtmlDocument | None | bool:
    """A captured target HTML document; False when it is one but cannot be published."""
    request = record.get("request") or {}
    response = record.get("response") or {}
    if request.get("method") != "GET" or not _xss_source_record_usable(record):
        return None
    if response.get("status") in {204, 205, 206}:
        return None
    media_types = [
        str(header.get("value", "")).split(";", 1)[0].strip().lower()
        for header in response.get("headers") or []
        if isinstance(header, dict) and str(header.get("name", "")).lower() == "content-type"
    ]
    if media_types != ["text/html"]:
        return None
    raw_url = request.get("url")
    if not isinstance(raw_url, str):
        return None
    try:
        parts = urlsplit(raw_url)
        if parts.scheme not in {"http", "https"} or not parts.netloc:
            return None
        url = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
    except ValueError:
        return None
    if policy is not None and policy.url_scope_error("html document", url) is not None:
        return None
    body = response.get("body") or {}
    text = body.get("text")
    if mask_text(url) != url or not isinstance(text, str):
        return False
    digest = body.get("sha256")
    if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
        digest = hashlib.sha256(text.encode()).hexdigest()
    parser = _RelativeReferences()
    try:
        parser.feed(text)
        relative = parser.found
    except (ValueError, RecursionError):
        relative = True
    return BolaHtmlDocument(transaction_id, url, digest, relative)


def _html_documents(
    transaction_ids: Sequence[str],
    masked_transactions: dict[str, dict[str, Any]],
    policy: PolicyConfig | None,
    proof_transaction_ids: frozenset[str] = frozenset(),
) -> tuple[tuple[BolaHtmlDocument, ...], int]:
    """Target HTML documents among the given captures, capped, with the omitted count.

    Repeated captures of one document (same URL, body and relative-reference flag) count once.
    A capture cited by a verifier call stays a document of its own: settlement exempts it by
    transaction ID only when its attempt is valid, so it must not stand in for, or be stood in
    for by, an ordinary capture of the same document.
    """
    documents: list[BolaHtmlDocument] = []
    omitted = 0
    seen: set[tuple[str, str, bool, str]] = set()
    for transaction_id in transaction_ids:
        document = _html_document(transaction_id, masked_transactions[transaction_id], policy)
        if document is None:
            continue
        if document is False:
            omitted += 1
            continue
        assert isinstance(document, BolaHtmlDocument)
        key = (
            document.url, document.body_sha256, document.relative_references,
            transaction_id if transaction_id in proof_transaction_ids else "",
        )
        if key in seen:
            continue
        if len(documents) >= _HTML_DOCUMENT_LIMIT:
            omitted += 1
            continue
        seen.add(key)
        documents.append(document)
    return tuple(documents), omitted


def _inventory_record_origin(record: dict[str, Any]) -> tuple[str, str, int] | None:
    return _xss_source_origin(str((record.get("request") or {}).get("url", "")))


_INVENTORY_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})
# Sources that declare a request rather than mention a path (JS request calls, API specs).
_INVENTORY_REQUEST_SOURCES = frozenset({"javascript", "js_bundle", "openapi"})
_INVENTORY_VISIT_SOURCES = frozenset({"observed_request", "http"})
_INVENTORY_PARAMETER = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,63}\Z")
_INVENTORY_ENDPOINT_LIMIT = 500
# api_inventory issues that mean it released no URL (capture or run-wide secret coverage).
_INVENTORY_WITHHELD_PREFIX = "endpoint candidates withheld"


def _api_shaped_path(path: str) -> bool:
    lowered = path.lower()
    return (
        lowered == "/api" or lowered.startswith("/api/") or "/api/" in lowered
        or "graphql" in lowered
    )


def _inventory_api_endpoints(
    api_inventories: Sequence[tuple[str, dict[str, Any]]],
    run_api_inventory_pages: Sequence[tuple[str, dict[str, Any]]],
    policy: PolicyConfig | None,
) -> tuple[InventoryApiEndpoint, ...]:
    """API routes the inventory tools released, for the live frontier (Iter64b).

    Fail closed: an inventory document that withheld its URLs (incomplete capture or run-wide
    secret coverage, or the run-wide withheld form) contributes nothing, even if it lists rows.
    A row is kept when its URL is at the document origin, unchanged by masking, inside the
    policy scope, and either API-shaped or declared as a request by JavaScript or a spec.
    The frontier normalizes every URL again (`frontier.normalize`) before it becomes a node.
    """
    found: dict[tuple[str, str], dict[str, Any]] = {}

    def keep(
        tool: str, origin: object, method: object, url: object, sources: set[str],
        parameters: Sequence[object], visited: bool,
    ) -> None:
        if not isinstance(method, str) or not isinstance(url, str) or not isinstance(origin, str):
            return
        origin_key = _xss_candidate_origin(origin)
        if origin_key is None or _xss_source_origin(url) != origin_key:
            return
        parts = urlsplit(url)
        if parts.query or parts.fragment or mask_text(url) != url:
            return
        if policy is not None and policy.url_scope_error("inventory endpoint", url) is not None:
            return
        method = method.upper()
        api_path = _api_shaped_path(parts.path)
        if method == "UNKNOWN":
            if not api_path:
                return
            method = ""  # resolved below: a concrete method of the same URL, else GET
        elif method not in _INVENTORY_HTTP_METHODS or (
            not api_path and not sources & _INVENTORY_REQUEST_SOURCES
        ):
            return
        item = found.setdefault((method, url), {
            "tool": tool, "params": set(), "visited": False,
        })
        item["params"].update(
            name for name in parameters
            if isinstance(name, str) and _INVENTORY_PARAMETER.match(name)
            and not is_sensitive_name(name) and mask_text(name) == name
        )
        item["visited"] |= visited

    for _call_id, document in api_inventories:
        issues = document.get("issues")
        rows = document.get("endpoints")
        if (
            not isinstance(issues, list) or not isinstance(rows, list) or len(rows) > 500
            or any(
                not isinstance(issue, str) or issue.startswith(_INVENTORY_WITHHELD_PREFIX)
                or "secret_coverage_incomplete" in issue
                for issue in issues
            )
        ):
            continue
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("sources"), list):
                continue
            sources = {
                str(source.get("kind")) for source in row["sources"] if isinstance(source, dict)
            }
            keep(
                "api_inventory", document.get("origin"), row.get("method"), row.get("url"),
                sources, (), bool(sources & _INVENTORY_VISIT_SOURCES),
            )
    for _call_id, document in run_api_inventory_pages:
        rows = document.get("endpoints")
        issues = document.get("issues")
        origin = document.get("origin")
        if (
            "withheld_reason" in document or not isinstance(rows, list)
            or not isinstance(origin, str) or not isinstance(issues, list)
            or any("secret_coverage_incomplete" in str(issue) for issue in issues)
        ):
            continue
        for row in rows:
            if (
                not isinstance(row, dict) or not isinstance(row.get("path"), str)
                or not row["path"].startswith("/") or row["path"].startswith("//")
                or not isinstance(row.get("sources"), list)
                or not isinstance(row.get("query_params"), list)
            ):
                continue
            keep(
                "run_api_inventory", origin, row.get("method"), origin + row["path"],
                {str(source) for source in row["sources"]}, row["query_params"],
                row.get("visited") is True,
            )
    concrete = {url for method, url in found if method}
    # An unknown-method mention of a URL with a concrete method adds nothing; otherwise GET.
    return tuple(
        InventoryApiEndpoint(
            method=method or "GET",
            url=url,
            source_tool=item["tool"],
            parameters=tuple(sorted(item["params"]))[:8],
            visited=item["visited"],
        )
        for (method, url), item in sorted(found.items(), key=lambda pair: (pair[0][1], pair[0][0]))
        if method or url not in concrete
    )[:_INVENTORY_ENDPOINT_LIMIT]


def _completed_js_inventories(
    inventories: Sequence[tuple[str, dict[str, Any]]],
    masked_transactions: dict[str, dict[str, Any]],
) -> tuple[str, ...]:
    completed: set[str] = set()
    for _call_id, document in inventories[:10]:
        ids = document.get("examined_transaction_ids")
        origin = _xss_candidate_origin(document.get("origin"))
        if (
            origin is None
            or document.get("analysis_status") != "completed"
            or document.get("truncated") is not False
            or document.get("issues") != []
            or not isinstance(ids, list)
            or len(ids) > 500
            or len(ids) != document.get("transactions_examined")
            or any(not isinstance(item, str) or item not in masked_transactions for item in ids)
            or len(set(ids)) != len(ids)
            or any(
                _inventory_record_origin(masked_transactions[item]) != origin
                for item in ids
            )
        ):
            continue
        for transaction_id in ids:
            if _captured_js_url(masked_transactions[transaction_id]):
                completed.add(transaction_id)
    return tuple(sorted(completed))


def _bola_read_verifications(
    records: Sequence[dict[str, Any]],
    masked_transactions: dict[str, dict[str, Any]],
) -> tuple[BolaReadVerification, ...]:
    from base_harness.coverage import (
        evidence_call_ids,
        transaction_context_ref,
        transaction_status,
    )
    from base_harness.tools.builtin.bola.case import CHAIN_EVALUATION_CODES

    calls: dict[str, dict[str, Any]] = {}
    results: set[str] = set()
    findings: dict[str, dict[str, Any]] = {}
    for record in records:
        data = record.get("data") or {}
        call_id = str(data.get("call_id", ""))
        if (
            record.get("event") == EventType.TOOL_CALL.value
            and data.get("name") == "bola_verify_case"
        ):
            args = data.get("arguments")
            if isinstance(args, dict):
                calls[call_id] = args
        elif (
            record.get("event") == EventType.TOOL_RESULT.value
            and data.get("name") == "bola_verify_case"
            and data.get("status") == ToolStatus.OK.value
            and data.get("synthetic") is not True
            and data.get("truncated") is False
        ):
            results.add(call_id)
        elif record.get("event") == EventType.FINDING.value:
            finding = data.get("finding") or {}
            if isinstance(finding, dict) and finding.get("check") == "bola":
                findings.setdefault(call_id, finding)

    def ledger_fields(call_id: str, ids: list[str]) -> dict[str, Any]:
        """Coverage ledger inputs from the verifier's own finding and the cited captures."""
        finding = findings[call_id]
        collection = finding.get("collection")
        marker = collection.get("chain_evaluation") if isinstance(collection, dict) else None
        return {
            "verdict": str(finding.get("verdict") or ""),
            "reason_code": str(finding.get("reason_code") or ""),
            "chain_evaluation": marker if marker in CHAIN_EVALUATION_CODES else "",
            # The operator policy review appends a reference that repeats the first capture.
            "evidence_call_ids": evidence_call_ids(finding.get("evidence")),
            "response_statuses": tuple(
                transaction_status(masked_transactions[item]) for item in ids
            ),
            "context_refs": tuple(
                transaction_context_ref(masked_transactions[item]) for item in ids
            ),
        }

    verified: list[BolaReadVerification] = []
    for call_id, args in calls.items():
        ids = args.get("transaction_ids")
        if (
            call_id not in results
            or call_id not in findings
            or args.get("operation") != "read"
            or not isinstance(ids, list)
            or len(ids) not in {3, 4}
            or any(not isinstance(item, str) or item not in masked_transactions for item in ids)
            or len(set(ids)) != len(ids)
        ):
            continue
        urls: list[str] = []
        for transaction_id in ids:
            request = (masked_transactions[transaction_id].get("request") or {})
            url = request.get("url")
            if request.get("method") != "GET" or not isinstance(url, str):
                break
            urls.append(url)
        if len(urls) == len(ids):
            case_id = args.get("case_id")
            if isinstance(case_id, str) and case_id:
                verified.append(BolaReadVerification(
                    call_id, tuple(ids), tuple(urls), case_id,
                    **ledger_fields(call_id, ids),
                ))
    return tuple(verified)


def _bola_post_verifications(
    records: Sequence[dict[str, Any]],
    masked_transactions: dict[str, dict[str, Any]],
) -> tuple[BolaPostVerification, ...]:
    calls: dict[str, dict[str, Any]] = {}
    results: set[str] = set()
    case_calls: dict[str, str] = {}
    case_results: dict[str, dict[str, Any]] = {}
    findings: dict[str, Verdict] = {}
    for record in records:
        data = record.get("data") or {}
        call_id = str(data.get("call_id", ""))
        if (
            record.get("event") == EventType.TOOL_CALL.value
            and data.get("name") == "bola_verify_case"
        ):
            args = data.get("arguments")
            if isinstance(args, dict):
                calls[call_id] = args
        elif (
            record.get("event") == EventType.TOOL_CALL.value
            and data.get("name") == "bola_observed_post_case"
        ):
            args = data.get("arguments") or {}
            if isinstance(args, dict) and isinstance(args.get("case_id"), str):
                case_calls[call_id] = args["case_id"]
        elif (
            record.get("event") == EventType.TOOL_RESULT.value
            and data.get("name") == "bola_verify_case"
            and data.get("status") == ToolStatus.OK.value
            and data.get("synthetic") is not True
            and data.get("truncated") is False
        ):
            results.add(call_id)
        elif (
            record.get("event") == EventType.TOOL_RESULT.value
            and data.get("name") == "bola_observed_post_case"
            and data.get("status") == ToolStatus.OK.value
            and data.get("synthetic") is not True
            and data.get("truncated") is False
        ):
            try:
                payload = json.loads(data.get("content", ""))
            except (TypeError, ValueError):
                continue
            if isinstance(payload, dict):
                case_results[call_id] = payload
        elif record.get("event") == EventType.FINDING.value:
            finding = data.get("finding") or {}
            if isinstance(finding, dict) and finding.get("check") == "bola":
                with suppress(ValueError):
                    findings[call_id] = Verdict(finding.get("verdict"))
    verified: list[BolaPostVerification] = []
    candidates = [
        (call_id, args.get("case_id"), args.get("source_transaction_id"),
         args.get("transaction_ids"), {})
        for call_id, args in calls.items()
        if call_id in results and args.get("operation") == "observed_post"
    ]
    candidates.extend(
        (call_id, payload.get("case_id"), payload.get("source_transaction_id"),
         payload.get("transaction_ids"), payload)
        for call_id, payload in case_results.items()
        if case_calls.get(call_id) == payload.get("case_id")
    )
    for call_id, case_id, source, ids, payload in candidates:
        verdict = findings.get(call_id)
        if (
            verdict not in {Verdict.PASS, Verdict.FAIL, Verdict.REVIEW}
            or (verdict is Verdict.REVIEW and not payload)
            or not isinstance(case_id, str) or not case_id
            or not isinstance(source, str) or not source
            or not isinstance(ids, list) or len(ids) not in {7, 8}
            or any(not isinstance(item, str) or item not in masked_transactions for item in ids)
            or len(set(ids)) != len(ids)
        ):
            continue
        cross = masked_transactions[ids[2]]
        final = masked_transactions[ids[-3]]
        identities = (masked_transactions[ids[-2]], masked_transactions[ids[-1]])
        restore = masked_transactions[ids[4]] if len(ids) == 8 else None
        source_record = masked_transactions.get(source)
        source_request = (source_record or {}).get("request") or {}
        source_execution = (source_record or {}).get("execution") or {}
        source_worker = (
            str(source_record.get("run_id", "")) if source_record else
            payload.get("source_worker_run_id")
        )
        source_sha = (
            source_execution.get("prepared_request_sha256") if source_record else
            payload.get("source_request_sha256")
        )
        source_url = source_request.get("url") if source_record else payload.get("source_url")
        if (
            (source_record is not None and source_request.get("method") != "POST")
            or (source_record is not None and payload and (
                payload.get("source_worker_run_id") != source_worker
                or payload.get("source_request_sha256") != source_sha
                or payload.get("source_url") != source_url
            ))
            or not isinstance(source_worker, str) or not source_worker
            or not isinstance(source_sha, str) or len(source_sha) != 64
            or not isinstance(source_url, str) or not source_url
            or (cross.get("request") or {}).get("method") != "POST"
            or (cross.get("execution") or {}).get("proxy_attested") is not True
            or any(
                (masked_transactions[tx_id].get("request") or {}).get("method") != "GET"
                for tx_id in (ids[0], ids[1], ids[3])
            )
            or (final.get("request") or {}).get("method") != "GET"
            or any((item.get("request") or {}).get("method") != "GET" for item in identities)
            or (restore is not None and (
                (restore.get("request") or {}).get("method") != "POST"
                or (restore.get("execution") or {}).get("proxy_attested") is not True
            ))
            or (payload and (
                payload.get("status") != verdict.value
                or (verdict is not Verdict.REVIEW and (
                    payload.get("manual_recovery_required") is not False
                    or payload.get("final_state_confirmed") is not True
                ))
            ))
        ):
            continue
        verified.append(BolaPostVerification(
            call_id, case_id, source, ids[2], tuple(ids), verdict,
            source_worker, source_sha, source_url,
            payload.get("final_state_confirmed") is True if payload else True,
        ))
    return tuple(verified)


_MAX_WORKER_DISCOVERIES = 50


def _discovery_in_scope(kind: str, value: str, policy: PolicyConfig | None) -> bool | None:
    """Scope of a host or URL discovery under the run policy; None when it is not judged."""
    if policy is None or kind not in {"host", "url"}:
        return None
    urls = (value,) if kind == "url" else (f"https://{value}/", f"http://{value}/")
    return any(policy.url_scope_error("discovery", url) is None for url in urls)


def _worker_discoveries(
    *,
    intent_id: str,
    worker_run_id: str,
    admitted: Sequence[LedgerRecord],
    policy: PolicyConfig | None,
) -> tuple[Discovery, ...]:
    """The records the run's ledger admitted for this worker, in call order (Iter43 3.3).

    The stored value and note are the submitted text and the ID is the one the reply named:
    nothing is rebuilt from display records. Only `in_scope` is computed here.
    """
    return tuple(
        Discovery(
            discovery_id=record.discovery_id,
            kind=record.kind,
            value=record.value,
            source_intent_id=intent_id,
            source_worker_run_id=worker_run_id,
            source_call_id=record.source_call_id,
            note=record.note,
            in_scope=_discovery_in_scope(record.kind, record.value, policy),
        )
        for record in admitted[:_MAX_WORKER_DISCOVERIES]
    )



def _sqli_attestation_records(
    store: TransactionStore, worker_run_id: str, result: RunResult
) -> tuple[tuple[SqliChainRecord, ...], tuple[SqliReviewRecord, ...]]:
    """Chain and review records, one per loop attestation, from the unmasked captures."""
    from base_harness.coverage import transaction_status

    chains: list[SqliChainRecord] = []
    for execution in result.verified_sqli_executions:
        if not 0 <= execution.finding_index < len(result.findings):
            continue
        finding = result.findings[execution.finding_index]
        raw = [store.get(worker_run_id, tx_id) for tx_id in execution.evidence_call_ids]
        if not raw or any(record is None for record in raw):
            continue
        first_url = str((raw[0].get("request") or {}).get("url", ""))
        try:
            parts = urlsplit(first_url)
        except ValueError:
            continue
        requests = [record.get("request") or {} for record in raw]
        try:
            expected: list[str] | None = probe_urls(first_url, execution.parameter)
        except ValueError:
            expected = None
        chain_exact = (
            expected is not None
            and [str(r.get("url", "")) for r in requests] == expected
            and all(r.get("method") == "GET" for r in requests)
            and all(not (r.get("body") or {}).get("text") for r in requests)
            and all(r.get("headers") == requests[0].get("headers") for r in requests)
        )
        bodies_complete = all(
            isinstance(record.get("response"), dict)
            and (record["response"].get("body") or {}).get("truncated") is False
            for record in raw
        )
        chains.append(SqliChainRecord(
            verifier_call_id=execution.verifier_call_id,
            parameter=execution.parameter,
            origin=f"{parts.scheme}://{parts.netloc}",
            path=parts.path,
            transaction_ids=tuple(execution.evidence_call_ids),
            request_sha256=tuple(
                str((record.get("execution") or {}).get("prepared_request_sha256") or "")
                for record in raw
            ),
            response_statuses=tuple(transaction_status(record) for record in raw),
            chain_exact=chain_exact,
            bodies_complete=bodies_complete,
            verdict=str(finding.verdict.value),
            reason_code=finding.reason_code,
        ))
    reviews: list[SqliReviewRecord] = []
    for attestation in result.attested_sqli_reviews:
        if not attestation.evidence_call_ids:
            continue
        first = store.get(worker_run_id, attestation.evidence_call_ids[0])
        if first is None:
            continue
        try:
            parts = urlsplit(str((first.get("request") or {}).get("url", "")))
        except ValueError:
            continue
        if not parts.scheme or not parts.netloc:
            continue
        reviews.append(SqliReviewRecord(
            verifier_call_id=attestation.verifier_call_id,
            parameter=attestation.parameter,
            origin=f"{parts.scheme}://{parts.netloc}",
            path=parts.path,
            reason_code=attestation.reason_code,
            transaction_ids=tuple(attestation.evidence_call_ids),
        ))
    return tuple(chains), tuple(reviews)


def _summarize_worker(
    *,
    intent: IntentTask,
    worker_run_id: str,
    round_index: int,
    result: RunResult,
    records: list[dict[str, Any]],
    masked_transactions: dict[str, dict[str, Any]],
    eligible_normal_get_ids: frozenset[str] = frozenset(),
    eligible_discovery_get_ids: frozenset[str] = frozenset(),
    surface_maps: Sequence[tuple[str, dict[str, Any]]] = (),
    document_link_input_leads: Sequence[XssDocumentLinkLead] = (),
    api_inventories: Sequence[tuple[str, dict[str, Any]]] = (),
    api_inventory_failures: Sequence[tuple[str, frozenset[str]]] = (),
    api_inventory_attempts: Sequence[tuple[str, int]] = (),
    api_inventory_omitted_count: int = 0,
    run_api_inventory_pages: Sequence[tuple[str, dict[str, Any]]] = (),
    e2e_observations: Sequence[E2EObservation] = (),
    candidate_policy: PolicyConfig | None = None,
    login_results: Sequence[LoginResult] = (),
    sqli_chain_records: tuple[SqliChainRecord, ...] = (),
    sqli_review_records: tuple[SqliReviewRecord, ...] = (),
    admitted_discoveries: Sequence[LedgerRecord] = (),
) -> IntentExecutionSummary:
    call_targets: dict[str, str] = {}
    finding_calls: set[str] = set()
    record_calls: set[str] = set()
    for rec in records:
        if rec["event"] == EventType.TOOL_CALL.value:
            data = rec["data"]
            args = data.get("arguments") or {}
            target = ""
            if data.get("name") == "record_discovery":
                record_calls.add(str(data.get("call_id", "")))
            if isinstance(args, dict):
                for key in ("url", "path", "target"):
                    val = args.get(key)
                    if isinstance(val, str) and val.strip():
                        target = val.strip()
                        break
            call_targets[str(data.get("call_id", ""))] = target
        elif rec["event"] == EventType.FINDING.value:
            finding_calls.add(str(rec["data"].get("call_id", "")))

    activities: list[ToolActivitySummary] = []
    evidence_ids: list[str] = []
    discovered_assets: list[str] = []
    seen_assets: set[str] = set()

    def add_asset(value: str) -> None:
        if value and value not in seen_assets:
            seen_assets.add(value)
            discovered_assets.append(value)

    for rec in records:
        if rec["event"] != EventType.TOOL_RESULT.value:
            continue
        data = rec["data"]
        call_id = str(data.get("call_id", ""))
        status = ToolStatus(str(data.get("status", ToolStatus.ERROR.value)))
        target = call_targets.get(call_id, "")
        raw_content = str(data.get("preview", data.get("content", "")))
        activities.append(
            ToolActivitySummary(
                call_id=call_id,
                tool_name=str(data.get("name", "")),
                status=status,
                target=target,
                preview=str(redact_event_data(raw_content, max_str_chars=300)),
            )
        )
        if (
            status is ToolStatus.OK and call_id not in finding_calls
            and call_id not in record_calls and not data.get("synthetic")
        ):
            # A record call is not an observation (Iter43 4.4), matching the loop.
            evidence_ids.append(call_id)
            prefix = f"{call_id}.http."
            for tx_id, tx in masked_transactions.items():
                if (
                    tx_id.startswith(prefix)
                    and (tx.get("execution") or {}).get("session_binding") == "sandbox"
                ):
                    evidence_ids.append(tx_id)
            if target:
                add_asset(target)

    for tx in masked_transactions.values():
        # A record with a producer_call_id was generated by a tool on the worker's behalf (a
        # sqlmap HAR import, an oracle, stored-flow or param_discover probe): its URL carries
        # the tool's payload, not a surface the worker found. The calling tool's own target
        # is already counted from its arguments above.
        if tx.get("producer_call_id"):
            continue
        req_url = (tx.get("request") or {}).get("url")
        if isinstance(req_url, str) and req_url.strip():
            add_asset(req_url.strip())

    for finding in result.findings:
        if finding.target.strip():
            add_asset(finding.target.strip())

    discoveries = _worker_discoveries(
        intent_id=intent.id,
        worker_run_id=worker_run_id,
        admitted=admitted_discoveries,
        policy=candidate_policy,
    )

    candidates = _extract_xss_input_candidates(surface_maps, masked_transactions, candidate_policy)
    bola_candidates, bola_candidate_omitted_count = _extract_bola_api_candidates(
        api_inventories, masked_transactions, candidate_policy, intent, worker_run_id,
        eligible_normal_get_ids,
        eligible_discovery_get_ids,
    )
    observed_js_captures = tuple(
        BolaJsCapture(transaction_id, url, _captured_js_body_sha256(tx))
        for transaction_id, tx in sorted(masked_transactions.items())
        if (url := _captured_js_url(tx))
    )
    completed_js_inventories = _completed_js_inventories(
        api_inventories, masked_transactions
    )
    completed_script_urls = tuple(sorted({
        url for transaction_id in completed_js_inventories
        if isinstance(
            url := (masked_transactions[transaction_id].get("request") or {}).get("url"),
            str,
        )
        and _inventory_record_origin(masked_transactions[transaction_id]) is not None
        and mask_text(url) == url
    }))
    bola_inventory_secret_blocked = any(
        "endpoint candidates withheld because run-wide secret coverage is incomplete"
        in document.get("issues", ())
        for _call_id, document in api_inventories
        if isinstance(document.get("issues"), list)
    )
    attempts = list(api_inventory_attempts) or [
        *(("document", index) for index in range(len(api_inventories))),
        *(("failure", index) for index in range(len(api_inventory_failures))),
    ]
    complete_attempts: list[tuple[int, str, frozenset[str]]] = []
    partial_attempts: list[tuple[int, str, frozenset[str]]] = []
    pending_attempts: dict[int, tuple[str, ...]] = {}
    inventoried_ids: dict[str, None] = {}
    for order, (kind, index) in enumerate(attempts):
        if kind == "failure":
            origin, scope = api_inventory_failures[index]
            failure_origin = _xss_candidate_origin(origin)
            partial_attempts.append((
                order, origin, frozenset(
                    item for item in scope
                    if item in masked_transactions
                    and _inventory_record_origin(masked_transactions[item]) == failure_origin
                )
            ))
            continue
        _call_id, document = api_inventories[index]
        ids = document.get("examined_transaction_ids")
        origin = str(document.get("origin", ""))
        origin_key = _xss_candidate_origin(origin)
        valid_ids = (
            origin_key is not None
            and isinstance(ids, list)
            and len(ids) <= 500
            and len(ids) == document.get("transactions_examined")
            and all(isinstance(item, str) and item in masked_transactions for item in ids)
            and len(set(ids)) == len(ids)
            and all(
                _inventory_record_origin(masked_transactions[item]) == origin_key
                for item in ids
            )
        )
        scope = frozenset(ids) if valid_ids else frozenset()
        if valid_ids:
            inventoried_ids.update(dict.fromkeys(ids))
        if (
            valid_ids
            and document.get("analysis_status") == "completed"
            and document.get("truncated") is False
            and document.get("issues") == []
        ):
            complete_attempts.append((order, origin, scope))
        else:
            partial_attempts.append((order, origin, scope))
            fetches = document.get("next_fetches")
            if (
                valid_ids and scope
                and document.get("analysis_status") == "partial"
                and document.get("truncated") is False
                and document.get("issues") == []
                and isinstance(fetches, list) and 0 < len(fetches) <= 50
                and all(
                    isinstance(fetch, dict)
                    and fetch.get("method") == "GET"
                    and fetch.get("reason") == "referenced JavaScript not yet captured"
                    and isinstance(fetch.get("url"), str)
                    and _xss_source_origin(fetch["url"]) == origin_key
                    and not urlsplit(fetch["url"]).fragment
                    and mask_text(fetch["url"]) == fetch["url"]
                    for fetch in fetches
                )
            ):
                pending_attempts[order] = tuple(fetch["url"] for fetch in fetches)
    unresolved_attempts = [
        (order, pending_attempts.get(order))
        for order, origin, scope in partial_attempts
        if not scope or not any(
            later_order > order and later_origin == origin and scope <= later_scope
            for later_order, later_origin, later_scope in complete_attempts
        )
    ]
    bola_inventory_partial_count = api_inventory_omitted_count + len(unresolved_attempts)
    pending_fetches = tuple(
        fetches for _order, fetches in unresolved_attempts if fetches is not None
    )
    # Discovery ran only if a complete inventory read at least one successful response.
    inventory_examined_ok_count = sum(
        any(_xss_source_record_usable(masked_transactions[item]) for item in scope)
        for _order, _origin, scope in complete_attempts
    )
    bola_read_verifications = _bola_read_verifications(records, masked_transactions)
    bola_post_verifications = _bola_post_verifications(records, masked_transactions)
    proof_transaction_ids = frozenset(
        item
        for verification in (*bola_read_verifications, *bola_post_verifications)
        for item in verification.transaction_ids
    )
    observed_html, observed_html_omitted = _html_documents(
        tuple(masked_transactions), masked_transactions, candidate_policy, proof_transaction_ids
    )
    inventoried_html, inventoried_html_omitted = _html_documents(
        tuple(inventoried_ids), masked_transactions, candidate_policy
    )
    candidates = tuple(
        replace(
            item,
            source_intent_id=intent.id,
            source_worker_run_id=worker_run_id,
        )
        for item in candidates
    )

    # A budget stop describes why the worker stopped, not whether the work it
    # completed before stopping produced evidence.  The engine performs the
    # authoritative, cross-round novelty check when it records this summary.
    from base_harness.types import merge_e2e_observations

    merged_e2e_observations = merge_e2e_observations((), e2e_observations, limit=50)
    progressed = (
        bool(result.findings)
        or bool(masked_transactions)
        or bool(discovered_assets)
        or bool(discoveries)
        or bool(merged_e2e_observations)
        or any(act.status is ToolStatus.OK for act in activities)
        or bool(result.final_text.strip())
    )
    return IntentExecutionSummary(
        intent_id=intent.id,
        worker_run_id=worker_run_id,
        round_index=round_index,
        intent=intent.intent,
        target=intent.target,
        stop_reason=result.stop_reason,
        final_text=result.final_text,
        steps=result.steps,
        tool_calls=result.tool_calls,
        tool_activities=tuple(activities),
        findings=result.findings,
        evidence_ids=tuple(evidence_ids),
        transaction_ids=tuple(masked_transactions.keys()),
        discovered_assets=tuple(discovered_assets),
        discovered_input_candidates=candidates,
        document_link_input_leads=tuple(
            lead for lead in document_link_input_leads
            if lead.surface_call_id in evidence_ids
            and any(
                activity.call_id == lead.surface_call_id
                and activity.tool_name == "xss_spa_inspect"
                and activity.status is ToolStatus.OK
                for activity in activities
            )
        )[:50],
        discovered_bola_candidates=bola_candidates,
        observed_js_captures=observed_js_captures,
        completed_js_inventories=completed_js_inventories,
        bola_read_verifications=bola_read_verifications,
        bola_post_verifications=bola_post_verifications,
        bola_candidate_omitted_count=bola_candidate_omitted_count,
        bola_inventory_secret_blocked=bola_inventory_secret_blocked,
        bola_inventory_partial_count=bola_inventory_partial_count,
        bola_inventory_pending_fetches=pending_fetches,
        bola_completed_script_urls=completed_script_urls,
        e2e_observations=merged_e2e_observations,
        bola_inventory_examined_ok_count=inventory_examined_ok_count,
        observed_html_documents=observed_html,
        observed_html_omitted_count=observed_html_omitted,
        inventoried_html_documents=inventoried_html,
        inventoried_html_omitted_count=inventoried_html_omitted,
        login_results=tuple(login_results)[:50],
        discoveries=discoveries,
        discovered_api_endpoints=_inventory_api_endpoints(
            api_inventories, run_api_inventory_pages, candidate_policy
        ),
        error=result.error,
        progressed=progressed,
        sqli_chain_records=sqli_chain_records,
        sqli_review_records=sqli_review_records,
    )
