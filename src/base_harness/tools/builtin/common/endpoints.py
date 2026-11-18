"""저장된 응답에서 같은 출처의 엔드포인트 후보를 추출한다."""

from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from typing import Any
from urllib.parse import unquote, urlsplit, urlunsplit

from base_harness.prompts import load_prompt
from base_harness.redaction import harvest_record_secrets, is_sensitive_name
from base_harness.tools.builtin.common.urls import resolve_http_url
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}
_MAX_BODY_CHARS = 1_000_000


class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.items: list[tuple[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(reversed(attrs))
        if tag == "base" and "href" in values:
            raise ValueError("document declares a base URL")
        if tag == "a" and values.get("href"):
            self.items.append(("GET", values["href"]))
        elif tag == "form" and values.get("action"):
            method = (values.get("method") or "GET").upper()
            if method in {"GET", "POST"}:
                self.items.append((method, values["action"]))


def _candidates(body: str, content_type: str) -> list[tuple[str, str, str]]:
    found: list[tuple[str, str, str]] = []
    if content_type == "text/html":
        parser = _Links()
        parser.feed(body)
        parser.close()
        found.extend((method, path, "html") for method, path in parser.items)
    if content_type not in {"application/json", "application/vnd.oai.openapi+json"}:
        return found
    document = json.loads(body)
    if not isinstance(document, dict):
        return found
    paths = document.get("paths")
    if "openapi" in document or "swagger" in document:
        if (
            not isinstance(paths, dict)
            or not (
                str(document.get("openapi", "")).startswith("3.")
                or document.get("swagger") == "2.0"
            )
            or any(k in document for k in ("servers", "host", "basePath", "schemes"))
        ):
            raise ValueError("unsupported API description")
        for path, operations in paths.items():
            if (
                not path.startswith("/")
                or path.startswith("//")
                or not isinstance(operations, dict)
                or "servers" in operations
            ):
                continue
            for method in operations:
                if (
                    method in _HTTP_METHODS
                    and isinstance(operations[method], dict)
                    and not {"servers", "schemes"}.intersection(operations[method])
                ):
                    found.append((method.upper(), path, "openapi"))

        return found

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                if is_sensitive_name(key):
                    continue
                if (
                    key in {"url", "href"}
                    and isinstance(child, str)
                    and child.startswith(("/", "http://", "https://"))
                ):
                    found.append(("UNKNOWN", child, "json"))
                else:
                    walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    walk(document)
    return found


def _origin(raw: str) -> str | None:
    url = resolve_http_url(raw)
    if not url or "?" in raw or "#" in raw or urlsplit(raw).path not in {"", "/"}:
        return None
    return url.rstrip("/")


def discover_endpoints_tool(store: TransactionStore) -> ToolSpec:
    """같은 실행에서 수집된 응답만 분석한다."""

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        ids = arguments["transaction_ids"]
        origin = _origin(arguments["origin"])
        if origin is None:
            return ToolOutput("Expected a bare HTTP(S) origin", is_error=True)
        limit = arguments.get("max_results", 200)
        found: list[dict[str, str]] = []
        seen: set[tuple[str, str]] = set()
        issues: list[str] = []
        records = []
        secrets = set()
        for call_id in ids:
            if call_id not in context.evidence_ids:
                return ToolOutput("Use successful HTTP calls from this run only", is_error=True)
            record = store.get(context.run_id, call_id)
            if record is None:
                return ToolOutput("HTTP transaction not found in this run", is_error=True)
            document_url = resolve_http_url((record.get("request") or {}).get("url", ""))
            if not document_url or urlsplit(document_url)[:2] != urlsplit(origin)[:2]:
                issues.append(f"{call_id}: source origin mismatch")
                continue
            response = record.get("response") or {}
            body = response.get("body") or {}
            execution = record.get("execution") or {}
            if (
                not isinstance(response.get("status"), int)
                or not 200 <= response["status"] < 300
                or response["status"] in {204, 205, 206}
                or str((record.get("request") or {}).get("method", "")).upper() == "HEAD"
                or execution.get("redirects")
                or execution.get("error")
                or execution.get("timeout")
                or body.get("state") != "captured"
                or body.get("truncated") is not False
                or not isinstance(body.get("text"), str)
                or len(body["text"]) > _MAX_BODY_CHARS
            ):
                issues.append(f"{call_id}: response unavailable or incomplete")
                continue
            headers = response.get("headers") or []
            if any(
                str(h.get("name", "")).lower() == "content-range"
                for h in headers
                if isinstance(h, dict)
            ):
                issues.append(f"{call_id}: partial response")
                continue
            types = [
                h.get("value")
                for h in headers
                if isinstance(h, dict) and str(h.get("name", "")).lower() == "content-type"
            ]
            if len(types) != 1 or not isinstance(types[0], str):
                issues.append(f"{call_id}: missing or ambiguous media type")
                continue
            content_type = types[0].partition(";")[0].strip().lower()
            if content_type not in {
                "text/html",
                "application/json",
                "application/vnd.oai.openapi+json",
            }:
                issues.append(f"{call_id}: unsupported media type")
                continue
            try:
                secrets.update(harvest_record_secrets([record], min_length=4))
            except (ValueError, RecursionError):
                issues.append(f"{call_id}: cannot interpret response")
                continue
            records.append((call_id, document_url, body["text"], content_type))

        truncated = False
        for call_id, document_url, text, content_type in records:
            try:
                candidates = _candidates(text, content_type)
            except (ValueError, RecursionError):
                issues.append(f"{call_id}: cannot interpret response")
                continue
            for method, raw, source in candidates:
                resolved = resolve_http_url(raw, document_url if source == "html" else origin + "/")
                if not resolved or urlsplit(resolved)[:2] != urlsplit(origin)[:2]:
                    continue
                parts = urlsplit(resolved)
                path = unquote(parts.path)
                if (
                    re.search(r"[\x00-\x1f\x7f]", path)
                    or re.search(r"%(?:2f|25|3f|23|(?![0-9a-f]{2}))", parts.path, re.I)
                    or any(segment in {".", ".."} for segment in path.split("/"))
                    or any(s in path for s in secrets)
                ):
                    continue
                url = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
                if (method, url) in seen:
                    continue
                if len(found) == limit:
                    truncated = True
                    break
                seen.add((method, url))
                found.append(
                    {
                        "method": method,
                        "url": url,
                        "source_transaction_id": call_id,
                        "source": source,
                    }
                )
        return ToolOutput(
            json.dumps(
                {
                    "origin": origin,
                    "endpoints": found,
                    "truncated": truncated,
                    "analysis_status": "partial" if issues else "completed",
                    "issues": issues,
                },
                ensure_ascii=False,
            )
        )

    return ToolSpec(
        name="discover_endpoints",
        description=load_prompt("tools/discover_endpoints/description.md"),
        parameters={
            "type": "object",
            "properties": {
                "transaction_ids": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1},
                    "minItems": 1,
                    "maxItems": 200,
                    "uniqueItems": True,
                },
                "origin": {"type": "string", "format": "uri"},
                "max_results": {"type": "integer", "minimum": 1, "maximum": 500},
            },
            "required": ["transaction_ids", "origin"],
            "additionalProperties": False,
        },
        handler=handler,
        url_params=("origin",),
    )
