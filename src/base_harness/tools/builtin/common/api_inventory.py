"""Build a bounded, provenance-aware API inventory from captured run traffic."""

from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from typing import Any
from urllib.parse import unquote, urlsplit, urlunsplit

from base_harness.prompts import load_prompt
from base_harness.redaction import harvest_record_secrets, mask_url
from base_harness.tools.transactions import TransactionStore
from base_harness.tools.urls import resolve_http_url
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from .endpoints import _candidates, _origin

_JS_TYPES = {"application/javascript", "text/javascript", "application/x-javascript"}
_CONTENT_TYPES = _JS_TYPES | {"text/html", "application/json", "application/vnd.oai.openapi+json"}
_JS_LITERAL = re.compile(
    r"(?P<quote>['\"`])(?:(?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) )?"
    r"(?P<path>/[A-Za-z0-9_./{}%-]{1,250})(?P=quote)"
)
_STATIC_SUFFIX = re.compile(r"\.(?:js|css|map|png|jpe?g|svg|ico|woff2?|ttf|webp|gif)$", re.I)
_MAX_BODY_CHARS = 1_000_000


class _Scripts(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.urls: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "script":
            src = dict(attrs).get("src")
            if src:
                self.urls.append(src)


def _safe_endpoint(raw: str, base: str, origin: str, secrets: set[str]) -> str | None:
    resolved = resolve_http_url(raw, base)
    if not resolved or urlsplit(resolved)[:2] != urlsplit(origin)[:2]:
        return None
    parts = urlsplit(resolved)
    path_url = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    decoded = unquote(parts.path)
    if (
        mask_url(path_url) != path_url
        or re.search(r"[\x00-\x1f\x7f]", decoded)
        or re.search(r"%(?:2f|25|3f|23|(?![0-9a-f]{2}))", parts.path, re.I)
        or any(segment in {".", ".."} for segment in decoded.split("/"))
        or any(secret and secret in decoded for secret in secrets)
    ):
        return None
    return path_url


def _js_candidates(body: str) -> list[tuple[str, str, str]]:
    found = []
    for match in _JS_LITERAL.finditer(body):
        path = match.group("path")
        if path.startswith("//") or _STATIC_SUFFIX.search(path):
            continue
        # A template expression denotes a route family, not a confirmed concrete endpoint.
        if "${" in path:
            path = path.split("${", 1)[0].rstrip("/")
        if len(path) > 1:
            found.append((match.group("method") or "UNKNOWN", path, "javascript"))
    return found


def api_inventory_tool(store: TransactionStore) -> ToolSpec:
    """Inspect local captures and bounded earlier-worker captures without sending requests."""

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        origin = _origin(args["origin"])
        if origin is None:
            return ToolOutput("Expected a bare HTTP(S) origin", is_error=True)
        max_transactions = args.get("max_transactions", 200)
        max_results = args.get("max_results", 300)
        records: list[tuple[str, dict[str, Any]]] = []
        issues: list[str] = []
        local_count = 0
        for transaction_id in store.ids(context.run_id):
            if transaction_id in context.evidence_ids:
                local_count += 1
                if len(records) < max_transactions:
                    record = store.get(context.run_id, transaction_id)
                    if record is not None:
                        records.append((transaction_id, record))

        binding = store.get_worker_binding(context.run_id)
        sink = store.durable_sink
        prior_count = 0
        capture_incomplete = local_count > max_transactions
        if binding is not None and sink is not None:
            try:
                total_count = sink.count(run_id=binding[0])
                current_count = sink.count(run_id=binding[0], worker_run_id=context.run_id)
                reference_count = sink.count(run_id=binding[0], source="reference")
                current_reference_count = sink.count(
                    run_id=binding[0], worker_run_id=context.run_id, source="reference"
                )
                prior_count = (
                    total_count - current_count - reference_count + current_reference_count
                )
                # Search is ordered and bounded. Read-only references enforce the bound scope.
                entries = (
                    sink.search(run_id=binding[0], limit=max_transactions)
                    if len(records) < max_transactions else ()
                )
                prior_seen_count = 0
                seen = {item[0] for item in records}
                for entry in entries:
                    if len(records) >= max_transactions:
                        break
                    if entry.worker_run_id == context.run_id or entry.source == "reference":
                        continue
                    prior_seen_count += 1
                    if entry.transaction_id in seen:
                        issues.append("duplicate transaction ID in prior workers")
                        capture_incomplete = True
                        continue
                    record, error = store.resolve_reference(
                        context.run_id, entry.transaction_id, entry.worker_run_id
                    )
                    if record is None:
                        issues.append("earlier capture unavailable in current scope")
                        capture_incomplete = True
                        continue
                    seen.add(entry.transaction_id)
                    records.append((entry.transaction_id, record))
                if prior_seen_count < prior_count:
                    capture_incomplete = True
            except (OSError, RuntimeError, ValueError):
                issues.append("earlier-run traffic lookup failed")
                capture_incomplete = True

        if local_count + prior_count > max_transactions:
            capture_incomplete = True
        if capture_incomplete:
            # An omitted capture may contain a credential used in an earlier candidate path.
            # Keep count/status metadata, but do not release any endpoint or fetch URL.
            records = []
            issues.append("endpoint candidates withheld because capture coverage is incomplete")

        endpoints: dict[tuple[str, str], dict[str, Any]] = {}
        source_counts: dict[str, int] = {}
        observed_urls: set[str] = set()
        script_urls: set[str] = set()
        try:
            secrets = set(harvest_record_secrets((record for _, record in records), min_length=4))
        except (ValueError, TypeError, RecursionError):
            return ToolOutput("capture could not be redacted", is_error=True)
        for transaction_id, record in records:
            request = record.get("request") or {}
            response = record.get("response") or {}
            document_url = resolve_http_url(request.get("url", ""))
            if not document_url or urlsplit(document_url)[:2] != urlsplit(origin)[:2]:
                continue
            def add(
                method: str,
                raw: str,
                source: str,
                *,
                status: int | None = None,
                _document_url: str = document_url,
                _secrets: set[str] = secrets,
                _transaction_id: str = transaction_id,
            ) -> None:
                base = _document_url if source == "html" else origin + "/"
                url = _safe_endpoint(raw, base, origin, _secrets)
                if url is None:
                    return
                if source == "observed_request":
                    observed_urls.add(url)
                    if url == origin + "/" or _STATIC_SUFFIX.search(urlsplit(url).path):
                        return
                key = (method, url)
                item = endpoints.setdefault(
                    key,
                    {"method": method, "url": url, "sources": [], "observed_statuses": []},
                )
                provenance = {"kind": source, "transaction_id": _transaction_id}
                if provenance not in item["sources"]:
                    item["sources"].append(provenance)
                if status is not None and status not in item["observed_statuses"]:
                    item["observed_statuses"].append(status)
                source_counts[source] = source_counts.get(source, 0) + 1

            status = response.get("status")
            method = request.get("method")
            if isinstance(method, str) and isinstance(status, int):
                add(method.upper(), document_url, "observed_request", status=status)

            body = response.get("body") or {}
            execution = record.get("execution") or {}
            if not isinstance(status, int) or not 200 <= status < 300 or status in {204, 205}:
                continue
            if (
                status == 206
                or execution.get("error")
                or execution.get("timeout")
                or execution.get("redirects")
                or body.get("state") != "captured"
                or body.get("truncated") is not False
                or not isinstance(body.get("text"), str)
                or len(body["text"]) > _MAX_BODY_CHARS
            ):
                issues.append("successful response unavailable or incomplete")
                continue
            types = [
                str(h.get("value", "")).split(";", 1)[0].strip().lower()
                for h in response.get("headers", [])
                if isinstance(h, dict) and str(h.get("name", "")).lower() == "content-type"
            ]
            if len(types) != 1 or types[0] not in _CONTENT_TYPES:
                issues.append("successful response has unsupported or ambiguous media type")
                continue
            try:
                if types[0] == "text/html":
                    parser = _Scripts()
                    parser.feed(body["text"])
                    for src in parser.urls:
                        script = _safe_endpoint(src, document_url, origin, secrets)
                        if script and urlsplit(script).path.endswith(".js"):
                            script_urls.add(script)
                candidates = (
                    _js_candidates(body["text"])
                    if types[0] in _JS_TYPES
                    else _candidates(body["text"], types[0])
                )
            except (ValueError, RecursionError):
                issues.append("captured document could not be parsed")
                continue
            for candidate_method, raw, source in candidates:
                add(candidate_method, raw, source)

        ordered = sorted(endpoints.values(), key=lambda item: (item["url"], item["method"]))
        truncated = (
            len(ordered) > max_results
            or capture_incomplete
        )
        output = {
            "origin": origin,
            "endpoints": ordered[:max_results],
            "transactions_examined": len(records),
            "source_counts": source_counts,
            "next_fetches": [
                {"method": "GET", "url": url, "reason": "referenced JavaScript not yet captured"}
                for url in sorted(script_urls - observed_urls)[:50]
            ],
            "truncated": truncated,
            "analysis_status": (
                "partial" if truncated or issues or script_urls - observed_urls else "completed"
            ),
            "issues": sorted(set(issues)),
            "completeness": "not_guaranteed",
            "limitations": [
                "Only HTTP traffic and documents captured in this run were examined.",
                "Unvisited authenticated flows, undisclosed server routes, and unprovided "
                "API specifications may be missing.",
                "JavaScript strings and declared paths are candidates until requested "
                "and verified.",
            ],
        }
        return ToolOutput(json.dumps(output, ensure_ascii=False))

    return ToolSpec(
        name="api_inventory",
        description=load_prompt("tools/api_inventory/description.md"),
        parameters={
            "type": "object",
            "properties": {
                "origin": {"type": "string", "format": "uri"},
                "max_transactions": {"type": "integer", "minimum": 1, "maximum": 500},
                "max_results": {"type": "integer", "minimum": 1, "maximum": 500},
            },
            "required": ["origin"],
            "additionalProperties": False,
        },
        handler=handler,
        url_params=("origin",),
    )
