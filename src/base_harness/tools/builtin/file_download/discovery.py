"""Find complete download URL candidates in observed, same-origin responses."""

from __future__ import annotations

import json
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlsplit

from base_harness.prompts import load_prompt
from base_harness.redaction import harvest_record_secrets, is_sensitive_name
from base_harness.tools.transactions import TransactionStore
from base_harness.tools.urls import resolve_http_url
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from .surface import validate_download_url

_MAX_BODY_CHARS = 1_000_000
_URL_KEYS = frozenset({"url", "href", "link", "downloadurl", "downloadlink", "fileurl", "filelink"})


class _Anchors(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[tuple[str, bool]] = []
        self.has_base = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if tag == "base" and values.get("href"):
            self.has_base = True
        if tag == "a" and values.get("href"):
            self.links.append((values["href"], "download" in values))


def _json_links(value: Any) -> list[str]:
    links: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, child in node.items():
                if is_sensitive_name(key):
                    continue
                if key.lower().replace("_", "") in _URL_KEYS and isinstance(child, str):
                    links.append(child)
                else:
                    walk(child)
        elif isinstance(node, list):
            for child in node:
                walk(child)

    walk(value)
    return links


def file_download_discover_urls_tool(store: TransactionStore) -> ToolSpec:
    """Read stored response links; never make a network request or synthesize URLs."""

    def discover(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        ids = arguments.get("transaction_ids")
        origin = resolve_http_url(arguments.get("origin", ""))
        if (
            set(arguments) - {"transaction_ids", "origin", "max_results"}
            or not isinstance(ids, list)
            or not 1 <= len(ids) <= 50
            or any(not isinstance(cid, str) or cid not in context.evidence_ids for cid in ids)
            or len(ids) != len(set(ids))
            or origin is None
            or urlsplit(origin).path != "/"
            or urlsplit(origin).query
            or "?" in arguments.get("origin", "")
            or "#" in arguments.get("origin", "")
        ):
            return ToolOutput("Use same-run HTTP IDs and a bare HTTP(S) origin", is_error=True)
        limit = arguments.get("max_results", 50)
        if type(limit) is not int or not 1 <= limit <= 100:
            return ToolOutput("max_results must be 1..100", is_error=True)

        results: list[dict[str, Any]] = []
        issues: list[dict[str, str]] = []
        seen: set[str] = set()
        truncated = False
        for cid in ids:
            record = store.get(context.run_id, cid)
            if record is None or record.get("run_id") != context.run_id:
                return ToolOutput("Unknown same-run HTTP transaction", is_error=True)
            request_url = resolve_http_url((record.get("request") or {}).get("url", ""))
            response = record.get("response") or {}
            body = response.get("body") or {}
            execution = record.get("execution") or {}
            if (
                not request_url
                or urlsplit(request_url)[:2] != urlsplit(origin)[:2]
                or not isinstance(response.get("status"), int)
                or not 200 <= response["status"] < 300
                or response["status"] in {204, 205, 206}
                or execution.get("error")
                or execution.get("timeout")
                or execution.get("redirects")
                or body.get("state") != "captured"
                or body.get("truncated") is not False
                or not isinstance(body.get("text"), str)
                or len(body["text"]) > _MAX_BODY_CHARS
            ):
                issues.append({"transaction_id": cid, "reason": "response_unavailable"})
                continue
            headers = response.get("headers") or []
            media = [
                h.get("value") for h in headers
                if isinstance(h, dict) and str(h.get("name", "")).lower() == "content-type"
            ]
            if len(media) != 1 or not isinstance(media[0], str):
                issues.append({"transaction_id": cid, "reason": "media_type_unavailable"})
                continue
            media_type = media[0].partition(";")[0].strip().lower()
            raw_links: list[tuple[str, str, bool]] = []
            try:
                if media_type == "text/html":
                    parser = _Anchors()
                    parser.feed(body["text"])
                    parser.close()
                    if parser.has_base:
                        raise ValueError("ambiguous base")
                    raw_links = [(link, "html_anchor", download) for link, download in parser.links]
                elif media_type == "application/json":
                    raw_links = [
                        (link, "json_link", False)
                        for link in _json_links(json.loads(body["text"]))
                    ]
                else:
                    issues.append({"transaction_id": cid, "reason": "unsupported_media_type"})
                    continue
                secrets = harvest_record_secrets([record], min_length=4)
            except (ValueError, RecursionError):
                issues.append({"transaction_id": cid, "reason": "cannot_interpret_response"})
                continue
            for raw, source, download_hint in raw_links:
                if not raw or raw.startswith(("#", "javascript:", "data:")):
                    continue
                url = resolve_http_url(raw, request_url)
                if not url or urlsplit(url)[:2] != urlsplit(origin)[:2]:
                    continue
                try:
                    validate_download_url(url)
                except ValueError:
                    continue
                if any(secret in url for secret in secrets):
                    continue
                if url in seen:
                    continue
                if len(results) == limit:
                    truncated = True
                    break
                seen.add(url)
                results.append({
                    "url": url,
                    "source_transaction_id": cid,
                    "source": source,
                    "download_attribute": download_hint,
                    "confirmed_download": False,
                })
            if truncated:
                break
        return ToolOutput(json.dumps({
            "origin": origin.rstrip("/"), "candidates": results, "truncated": truncated,
            "issues": issues,
        }, ensure_ascii=False))

    return ToolSpec(
        name="file_download_discover_urls",
        description=load_prompt("tools/file_download_discover_urls/description.md"),
        parameters={
            "type": "object",
            "properties": {
                "transaction_ids": {
                    "type": "array", "items": {"type": "string"},
                    "minItems": 1, "maxItems": 50, "uniqueItems": True,
                },
                "origin": {"type": "string", "format": "uri"},
                "max_results": {"type": "integer", "minimum": 1, "maximum": 100},
            },
            "required": ["transaction_ids", "origin"],
            "additionalProperties": False,
        },
        handler=discover,
        url_params=("origin",),
    )
