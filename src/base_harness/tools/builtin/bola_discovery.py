"""관찰된 HTTP 증거에서 BOLA 후보 Endpoint·객체 식별자를 찾고 재현 요청을 만든다."""

from __future__ import annotations

import copy
import hashlib
import json
import re
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urljoin, urlsplit, urlunsplit

from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.transactions import PointerError, TransactionStore, resolve_pointer
from base_harness.types import ToolContext, ToolOutput, ToolSpec

READ_METHODS = {"GET", "HEAD", "OPTIONS"}
SECRET_HEADERS = {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key"}
FORBIDDEN_HEADERS = SECRET_HEADERS | {"host", "content-length", "connection", "transfer-encoding"}
ID_KEY = re.compile(
    r"(^id$|(^|[_-])(id|uuid|key|ref|reference|number)$|"
    r"account|user|customer|owner|profile|order|invoice|document|file|item|resource|object|"
    r"transaction|payment|card|ticket|attachment|download|upload|media|avatar|image|"
    r"blob|export|report|inquiry|message)",
    re.IGNORECASE,
)
UUID = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z",
    re.I,
)
OPAQUE = re.compile(r"(?:[0-9]{1,20}|[0-9a-f]{8,}|[A-Za-z0-9_-]{12,})\Z")
ROUTE_WORDS = {
    "new",
    "create",
    "edit",
    "search",
    "list",
    "all",
    "me",
    "current",
    "download",
    "upload",
}
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}
CONTENT_DISPOSITION_FILENAME = re.compile(
    r"filename\*\s*=\s*(?:UTF-8'')?([^;]+)|filename\s*=\s*\"?([^\";]+)", re.I
)


class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.items: list[tuple[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if tag == "a" and values.get("href"):
            self.items.append(("GET", values["href"]))
        elif tag == "form" and values.get("action"):
            self.items.append(((values.get("method") or "GET").upper(), values["action"]))


def bola_discovery_tools(
    store: TransactionStore,
    auth_store: AuthContextStore | None = None,
    *,
    allow_inventory_registration: bool = False,
) -> list[ToolSpec]:
    def discover(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        records, error = _records(store, context, args["transaction_ids"])
        if error:
            return ToolOutput(error, is_error=True)
        origin = args["origin"].rstrip("/")
        limit = args.get("max_results", 200)
        found: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        for record in records:
            response = record.get("response")
            if not response:
                continue
            body = response["body"]["text"]
            content_type = _header(response, "content-type")
            for method, raw, source in _response_endpoints(body, content_type):
                url = _same_origin_url(origin, raw)
                key = method, url
                if not url or key in seen:
                    continue
                seen.add(key)
                found.append(
                    {
                        "method": method,
                        "url": url,
                        "source_transaction_id": record["transaction_id"],
                        "source": source,
                    }
                )
                if len(found) >= limit:
                    break
        return ToolOutput(
            json.dumps(
                {
                    "origin": origin,
                    "endpoints": found,
                    "truncated": len(found) >= limit,
                    "instructions": (
                        "These are same-origin candidates extracted from observed evidence, not "
                        "authorization findings. Request only endpoints allowed by policy."
                    ),
                },
                ensure_ascii=False,
            )
        )

    def find_candidates(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        records, error = _records(store, context, args["transaction_ids"])
        if error:
            return ToolOutput(error, is_error=True)
        limit = args.get("max_results", 200)
        candidates: list[dict[str, Any]] = []
        seen: set[tuple[str, str, str, str]] = set()
        for record in records:
            for item in _record_candidates(record):
                key = (
                    record["transaction_id"],
                    item["location"],
                    json.dumps(item["selector"], sort_keys=True),
                    str(item["value"]),
                )
                if key in seen:
                    continue
                seen.add(key)
                raw = json.dumps([*key], ensure_ascii=False)
                item.update(
                    candidate_id=hashlib.sha256(raw.encode()).hexdigest()[:16],
                    transaction_id=record["transaction_id"],
                )
                candidates.append(item)
                if len(candidates) >= limit:
                    break
        return ToolOutput(
            json.dumps(
                {
                    "candidates": candidates,
                    "truncated": len(candidates) >= limit,
                    "instructions": (
                        "Request-side path/query/json/header/graphql candidates can be replayed. "
                        "Response-only candidates are leads that need a matching request location. "
                        "Never mutate tokens, cookies, passwords, or unrelated fields."
                    ),
                },
                ensure_ascii=False,
            )
        )

    def replay(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        record = store.get(context.run_id, args["base_transaction_id"])
        if record is None or args["base_transaction_id"] not in context.evidence_ids:
            return ToolOutput("Use a successful HTTP transaction from this run", is_error=True)
        try:
            planned = _replay(record, args)
        except (ValueError, PointerError, KeyError, IndexError) as exc:
            return ToolOutput(f"cannot build BOLA replay: {exc}", is_error=True)
        return ToolOutput(
            json.dumps(
                {
                    **planned,
                    "instructions": (
                        "Execute this one-field mutation with the returned HTTP tool. The HTTP "
                        "tool re-applies URL scope, approval, timeout and response limits. "
                        "Preserve "
                        "the resulting transaction id for bola_verify_case."
                    ),
                },
                ensure_ascii=False,
            )
        )

    def register_inventory(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        if auth_store is None:
            return ToolOutput("auth contexts are not configured", is_error=True)
        records, error = _records(store, context, args["transaction_ids"])
        if error:
            return ToolOutput(error, is_error=True)
        context_id = args["auth_context_id"]
        values: set[str] = set()
        for record in records:
            request = record.get("request", {})
            response = record.get("response")
            if request.get("auth_context_id") != context_id:
                return ToolOutput(
                    "Every inventory response must use the declared auth context", is_error=True
                )
            if not response or not 200 <= response.get("status", 0) < 300:
                return ToolOutput(
                    "Inventory requires successful authenticated responses", is_error=True
                )
            values.update(
                str(item["value"])
                for item in record_candidates(record)
                if item["source"] == "response" and item["value"] not in {"", None}
            )
        if not values:
            return ToolOutput("No object identifiers found in inventory responses", is_error=True)
        try:
            auth_store.declare_owned_objects(
                context_id, values, assume_no_delegation=True
            )
        except AuthContextError as exc:
            return ToolOutput(str(exc), is_error=True)
        return ToolOutput(
            json.dumps(
                {
                    "auth_context_id": context_id,
                    "owned_object_ids": sorted(values),
                    "count": len(values),
                    "instructions": (
                        "Use only object IDs observed in this authenticated private collection. "
                        "Recollect baselines in the same worker that performs BOLA verification."
                    ),
                },
                ensure_ascii=False,
            )
        )

    tx_ids = {
        "type": "array",
        "minItems": 1,
        "maxItems": 200,
        "uniqueItems": True,
        "items": {"type": "string"},
    }
    limits = {"type": "integer", "minimum": 1, "maximum": 500, "default": 200}
    tools = [
        ToolSpec(
            "discover_endpoints",
            "Extract same-origin endpoint candidates from observed HTML, JSON and OpenAPI "
            "responses. It sends no request.",
            {
                "type": "object",
                "properties": {
                    "transaction_ids": tx_ids,
                    "origin": {"type": "string"},
                    "max_results": limits,
                },
                "required": ["transaction_ids", "origin"],
                "additionalProperties": False,
            },
            discover,
            url_params=("origin",),
        ),
        ToolSpec(
            "bola_find_candidates",
            "Find possible object identifiers in observed request paths, query parameters, JSON "
            "bodies, GraphQL variables, non-secret headers and response JSON. It sends no request.",
            {
                "type": "object",
                "properties": {"transaction_ids": tx_ids, "max_results": limits},
                "required": ["transaction_ids"],
                "additionalProperties": False,
            },
            find_candidates,
        ),
        ToolSpec(
            "bola_replay_plan",
            "Create an http_request/http_send call by changing exactly one observed object "
            "identifier. Raw credentials are stripped and replaced by auth_context_id.",
            {
                "type": "object",
                "properties": {
                    "base_transaction_id": {"type": "string"},
                    "auth_context_id": {"type": "string", "minLength": 1},
                    "location": {
                        "type": "string",
                        "enum": ["path", "query", "form", "json", "header", "graphql"],
                    },
                    "name": {"type": "string"},
                    "pointer": {"type": "string"},
                    "path_index": {"type": "integer", "minimum": 0},
                    "occurrence": {"type": "integer", "minimum": 0, "default": 0},
                    "original_value": {},
                    "replacement": {},
                },
                "required": [
                    "base_transaction_id",
                    "auth_context_id",
                    "location",
                    "original_value",
                    "replacement",
                ],
                "additionalProperties": False,
            },
            replay,
        ),
    ]
    if allow_inventory_registration:
        tools.append(
            ToolSpec(
                "bola_register_inventory",
                "Register object identifiers from successful, authenticated private collection "
                "responses as owned by one pre-registered auth context. Use only when the "
                "operator has confirmed those collections contain that principal's private "
                "objects.",
                {
                    "type": "object",
                    "properties": {
                        "auth_context_id": {"type": "string", "minLength": 1},
                        "transaction_ids": tx_ids,
                    },
                    "required": ["auth_context_id", "transaction_ids"],
                    "additionalProperties": False,
                },
                register_inventory,
            )
        )
    return tools


def _records(
    store: TransactionStore, context: ToolContext, transaction_ids: list[str]
) -> tuple[list[dict], str]:
    records = [store.get(context.run_id, item) for item in transaction_ids]
    if any(
        item not in context.evidence_ids or record is None
        for item, record in zip(transaction_ids, records, strict=True)
    ):
        return [], "Use successful HTTP transactions from this run only"
    return records, ""


def _response_endpoints(body: str, content_type: str) -> list[tuple[str, str, str]]:
    found: list[tuple[str, str, str]] = []
    if "html" in content_type or body.lstrip().startswith("<"):
        parser = _Links()
        parser.feed(body)
        found.extend((method, url, "html") for method, url in parser.items)
    try:
        document = json.loads(body)
    except (json.JSONDecodeError, TypeError):
        return found
    if isinstance(document, dict) and isinstance(document.get("paths"), dict):
        for path, operations in document["paths"].items():
            if not isinstance(operations, dict):
                continue
            for method in operations:
                if method.lower() in HTTP_METHODS:
                    found.append((method.upper(), path, "openapi"))
    for value in _walk_values(document):
        if isinstance(value, str) and (value.startswith("/") or value.startswith("http")):
            found.append(("GET", value, "json"))
    return found


def _same_origin_url(origin: str, raw: str) -> str:
    try:
        joined = urljoin(origin + "/", raw)
        left, right = urlsplit(origin), urlsplit(joined)
    except ValueError:
        return ""
    if right.scheme not in {"http", "https"} or (left.scheme, left.netloc) != (
        right.scheme,
        right.netloc,
    ):
        return ""
    return urlunsplit(right._replace(fragment=""))


def _record_candidates(record: dict) -> list[dict[str, Any]]:
    request = record["request"]
    found: list[dict[str, Any]] = []
    parts = urlsplit(request["url"])
    segments = [segment for segment in parts.path.split("/") if segment]
    for index, value in enumerate(segments):
        parent = segments[index - 1] if index else ""
        parent_marks_object = parent and _id_key(parent) and not _route_word(value)
        if _id_value(value) or parent_marks_object:
            found.append(
                _candidate(
                    "path",
                    {"path_index": index},
                    value,
                    "high" if parent and _id_key(parent) else "medium",
                    "request",
                )
            )
    occurrences: dict[str, int] = {}
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        occurrence = occurrences.get(name, 0)
        occurrences[name] = occurrence + 1
        if _id_key(name) or _id_value(value):
            found.append(
                _candidate(
                    "query",
                    {"name": name, "occurrence": occurrence},
                    value,
                    "high" if _id_key(name) else "medium",
                    "request",
                )
            )
    for header in request.get("headers", []):
        name, value = header["name"], header["value"]
        if name.lower() not in FORBIDDEN_HEADERS and _id_key(name):
            found.append(_candidate("header", {"name": name}, value, "medium", "request"))
    body = request.get("body", {}).get("text", "")
    try:
        document = json.loads(body)
    except (json.JSONDecodeError, TypeError):
        document = None
    if document is not None:
        for pointer, key, value in _walk(document):
            if key and _id_key(key) and _scalar(value) and not _secret_key(key):
                location = "graphql" if pointer.startswith("/variables/") else "json"
                found.append(_candidate(location, {"pointer": pointer}, value, "high", "request"))
    elif isinstance(body, str) and body:
        occurrences: dict[str, int] = {}
        for name, value in parse_qsl(body, keep_blank_values=True):
            occurrence = occurrences.get(name, 0)
            occurrences[name] = occurrence + 1
            if _id_key(name) or _id_value(value):
                found.append(
                    _candidate(
                        "form",
                        {"name": name, "occurrence": occurrence},
                        value,
                        "high" if _id_key(name) else "medium",
                        "request",
                    )
                )
    response = record.get("response")
    if response:
        for header in response.get("headers", []):
            if header["name"].lower() != "content-disposition":
                continue
            match = CONTENT_DISPOSITION_FILENAME.search(header["value"])
            if match:
                filename = unquote((match.group(1) or match.group(2)).strip().strip('"'))
                if filename:
                    found.append(
                        _candidate(
                            "response_header",
                            {
                                "name": "content-disposition",
                                "parameter": "filename",
                            },
                            filename,
                            "lead",
                            "response",
                        )
                    )
        try:
            document = json.loads(response["body"]["text"])
        except (json.JSONDecodeError, TypeError):
            document = None
        if document is not None:
            for pointer, key, value in _walk(document):
                if key and _id_key(key) and _scalar(value) and not _secret_key(key):
                    found.append(
                        _candidate("response_json", {"pointer": pointer}, value, "lead", "response")
                    )
    return found


def record_candidates(record: dict) -> list[dict[str, Any]]:
    """Worker가 관찰 요청을 분류할 때 사용하는 자격증명 제외 후보 목록."""
    return _record_candidates(record)


def _candidate(
    location: str, selector: dict[str, Any], value: Any, confidence: str, source: str
) -> dict[str, Any]:
    return {
        "location": location,
        "selector": selector,
        "value": value,
        "confidence": confidence,
        "source": source,
    }


def _replay(record: dict, args: dict[str, Any]) -> dict[str, Any]:
    request = record["request"]
    method, url = request["method"], request["url"]
    headers = {
        item["name"]: item["value"]
        for item in request.get("headers", [])
        if item["name"].lower() not in FORBIDDEN_HEADERS
    }
    body = request.get("body", {}).get("text", "")
    original, replacement = args["original_value"], args["replacement"]
    location = args["location"]
    if location == "path":
        parts = urlsplit(url)
        segments = [segment for segment in parts.path.split("/") if segment]
        index = args.get("path_index")
        if index is None or index >= len(segments):
            raise ValueError("path location requires a valid path_index")
        if segments[index] != str(original):
            raise ValueError("original path value does not match stored request")
        segments[index] = str(replacement)
        prefix = "/" if parts.path.startswith("/") else ""
        suffix = "/" if parts.path.endswith("/") and segments else ""
        url = urlunsplit(parts._replace(path=prefix + "/".join(segments) + suffix))
    elif location in {"query", "form"}:
        name = args.get("name")
        occurrence = args.get("occurrence", 0)
        pairs = parse_qsl(
            urlsplit(url).query if location == "query" else body,
            keep_blank_values=True,
        )
        matches = [index for index, item in enumerate(pairs) if item[0] == name]
        if not name or occurrence >= len(matches):
            raise ValueError(f"{location} location requires an existing name and occurrence")
        index = matches[occurrence]
        if pairs[index][1] != str(original):
            raise ValueError(f"original {location} value does not match stored request")
        pairs[index] = (name, str(replacement))
        if location == "query":
            parts = urlsplit(url)
            url = urlunsplit(parts._replace(query=urlencode(pairs)))
        else:
            body = urlencode(pairs)
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    elif location == "header":
        name = args.get("name", "")
        actual = next((key for key in headers if key.lower() == name.lower()), "")
        if not actual or actual.lower() in FORBIDDEN_HEADERS:
            raise ValueError("header location requires an existing non-secret header")
        if headers[actual] != str(original):
            raise ValueError("original header value does not match stored request")
        headers[actual] = str(replacement)
    else:
        pointer = args.get("pointer", "")
        if location == "graphql" and not pointer.startswith("/variables/"):
            raise ValueError("GraphQL pointer must start with /variables/")
        try:
            document = json.loads(body)
        except json.JSONDecodeError as exc:
            raise ValueError("stored request body is not JSON") from exc
        if resolve_pointer(document, pointer) != original:
            raise ValueError("original JSON value does not match stored request")
        document = copy.deepcopy(document)
        _replace_pointer(document, pointer, replacement)
        body = json.dumps(document, ensure_ascii=False, separators=(",", ":"))
        headers.setdefault("Content-Type", "application/json")
    tool = "http_request" if method in READ_METHODS else "http_send"
    tool_args: dict[str, Any] = {
        "url": url,
        "auth_context_id": args["auth_context_id"],
    }
    if method != "GET":
        tool_args["method"] = method
    if headers:
        tool_args["headers"] = headers
    if tool == "http_send":
        tool_args["body"] = body
    return {
        "tool": tool,
        "arguments": tool_args,
        "mutation": {
            "location": location,
            "original_value": original,
            "replacement": replacement,
        },
    }


def _replace_pointer(document: Any, pointer: str, replacement: Any) -> None:
    if not pointer.startswith("/"):
        raise PointerError("pointer must select one child value")
    tokens = [item.replace("~1", "/").replace("~0", "~") for item in pointer[1:].split("/")]
    parent = document
    for token in tokens[:-1]:
        if isinstance(parent, dict):
            parent = parent[token]
        elif isinstance(parent, list) and token.isdecimal():
            parent = parent[int(token)]
        else:
            raise PointerError(f"no value at {pointer!r}")
    last = tokens[-1]
    if isinstance(parent, dict) and last in parent:
        parent[last] = replacement
    elif isinstance(parent, list) and last.isdecimal() and int(last) < len(parent):
        parent[int(last)] = replacement
    else:
        raise PointerError(f"no value at {pointer!r}")


def _walk(document: Any, pointer: str = "", key: str = "") -> list[tuple[str, str, Any]]:
    found = [(pointer or "", key, document)]
    if isinstance(document, dict):
        for child_key, value in document.items():
            token = str(child_key).replace("~", "~0").replace("/", "~1")
            found.extend(_walk(value, f"{pointer}/{token}", str(child_key)))
    elif isinstance(document, list):
        for index, value in enumerate(document):
            found.extend(_walk(value, f"{pointer}/{index}", str(index)))
    return found


def _walk_values(document: Any) -> list[Any]:
    return [value for _, _, value in _walk(document)]


def _id_key(name: str) -> bool:
    return bool(ID_KEY.search(name)) and not _secret_key(name)


def _secret_key(name: str) -> bool:
    lowered = name.lower()
    return any(part in lowered for part in ("token", "secret", "password", "cookie", "session"))


def _id_value(value: str) -> bool:
    if UUID.fullmatch(value) or value.isdecimal():
        return True
    if re.fullmatch(r"[0-9a-f]{8,}", value, re.I):
        return True
    return bool(OPAQUE.fullmatch(value) and any(character.isdigit() for character in value))


def _route_word(value: str) -> bool:
    lowered = value.lower()
    return lowered in ROUTE_WORDS or lowered.startswith(":") or "{" in lowered


def _scalar(value: Any) -> bool:
    return isinstance(value, (str, int)) and not isinstance(value, bool)


def _header(response: dict, name: str) -> str:
    values = [item["value"] for item in response.get("headers", []) if item["name"].lower() == name]
    return ", ".join(values).lower()
