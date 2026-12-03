"""Build a one-identifier replay using a successful stored HTTP capture."""

from __future__ import annotations

import json
import re
from copy import deepcopy
from typing import Any
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit

from base_harness.prompts import load_prompt
from base_harness.redaction import harvest_record_secrets, is_sensitive_name, mask_text
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.transactions import (
    REFERENCE_KEY,
    PointerError,
    TransactionStore,
    resolve_pointer,
)
from base_harness.tools.urls import resolve_http_url
from base_harness.types import CompactionPolicy, ToolContext, ToolOutput, ToolSpec

from .candidates import FORBIDDEN_HEADERS, record_candidates

_READ = {"GET", "HEAD", "OPTIONS"}
_WRITE = {"POST", "PUT", "PATCH", "DELETE"}


def bola_replay_plan_tool(store: TransactionStore, auth_store: AuthContextStore) -> ToolSpec:
    def replay(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        record = store.get(context.run_id, args["base_transaction_id"])
        if (
            args["base_transaction_id"] not in context.evidence_ids
            or record is None
            or record.get("run_id") != context.run_id
            or record.get("transaction_id") != args["base_transaction_id"]
            or REFERENCE_KEY in record
            or store.normal_preview_source_status(context.run_id, args["base_transaction_id"])
            is False
        ):
            return ToolOutput("Use a successful local HTTP capture from this run", is_error=True)
        try:
            url = record["request"]["url"]
            registered_origin = auth_store.metadata(args["auth_context_id"])["origin"]
            parts = urlsplit(resolve_http_url(url) or "")
            if f"{parts.scheme}://{parts.netloc}" != registered_origin:
                raise ValueError("auth context origin differs from the stored request")
            planned = _replay(
                record,
                args,
                store.raw_request_body(context.run_id, args["base_transaction_id"]),
            )
        except (
            AuthContextError,
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
            IndexError,
            PointerError,
            RecursionError,
        ):
            return ToolOutput("Cannot build a safe BOLA replay from this capture", is_error=True)
        return ToolOutput(json.dumps(planned, ensure_ascii=False))

    return ToolSpec(
        name="bola_replay_plan",
        description=load_prompt("tools/bola_replay_plan/description.md"),
        parameters={
            "type": "object",
            "properties": {
                "base_transaction_id": {"type": "string", "minLength": 1},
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
        handler=replay,
        compaction=CompactionPolicy(
            mode="structured",
            preserve_paths=(
                "/tool",
                "/arguments",
                "/mutation",
            ),
        ),
    )


def _replace_pointer(document: Any, pointer: str, replacement: Any) -> None:
    if not pointer.startswith("/"):
        raise ValueError("pointer must select one child")
    tokens = [token.replace("~1", "/").replace("~0", "~") for token in pointer[1:].split("/")]
    parent = (
        resolve_pointer(document, "/" + "/".join(pointer[1:].split("/")[:-1]))
        if len(tokens) > 1
        else document
    )
    key = tokens[-1]
    if isinstance(parent, dict) and key in parent:
        parent[key] = replacement
    elif isinstance(parent, list) and key.isdecimal() and int(key) < len(parent):
        parent[int(key)] = replacement
    else:
        raise ValueError("pointer does not select a child")


def _json_scalar_span(raw: str, pointer: str) -> tuple[int, int]:
    """Locate the selected scalar in the original JSON, retaining all other bytes."""
    if not pointer.startswith("/"):
        raise ValueError("pointer must select one child")
    target = tuple(p.replace("~1", "/").replace("~0", "~") for p in pointer[1:].split("/"))
    decoder = json.JSONDecoder()
    found: list[tuple[int, int]] = []

    def white(pos: int) -> int:
        while pos < len(raw) and raw[pos] in " \t\r\n":
            pos += 1
        return pos

    def walk(pos: int, path: tuple[str, ...]) -> int:
        pos = white(pos)
        if pos >= len(raw):
            raise ValueError("incomplete JSON")
        start = pos
        if raw[pos] == "{":
            pos = white(pos + 1)
            if pos < len(raw) and raw[pos] == "}":
                return pos + 1
            while True:
                key, pos = decoder.raw_decode(raw, pos)
                if not isinstance(key, str):
                    raise ValueError("invalid JSON key")
                pos = white(pos)
                if raw[pos] != ":":
                    raise ValueError("invalid JSON object")
                pos = white(walk(pos + 1, (*path, key)))
                if raw[pos] == "}":
                    return pos + 1
                if raw[pos] != ",":
                    raise ValueError("invalid JSON object")
                pos = white(pos + 1)
        if raw[pos] == "[":
            pos = white(pos + 1)
            if pos < len(raw) and raw[pos] == "]":
                return pos + 1
            index = 0
            while True:
                pos = white(walk(pos, (*path, str(index))))
                if raw[pos] == "]":
                    return pos + 1
                if raw[pos] != ",":
                    raise ValueError("invalid JSON array")
                pos = white(pos + 1)
                index += 1
        value, end = decoder.raw_decode(raw, pos)
        if path == target:
            if type(value) not in {str, int}:
                raise ValueError("selected JSON value is not an identifier scalar")
            found.append((start, end))
        return end

    if white(walk(0, ())) != len(raw) or len(found) != 1:
        raise ValueError("JSON selector does not identify one scalar")
    return found[0]


def _has_sensitive_value(value: Any) -> bool:
    if isinstance(value, dict):
        return any(is_sensitive_name(str(k)) or _has_sensitive_value(v) for k, v in value.items())
    if isinstance(value, list):
        return any(_has_sensitive_value(v) for v in value)
    return False


def _unique_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _parse_body(body: str, headers: dict[str, str]) -> Any | None:
    if not body:
        return None
    if mask_text(body) != body:
        raise ValueError("credential-like body cannot be exposed as a call argument")
    media_type = next(
        (
            value.split(";", 1)[0].strip().lower()
            for name, value in headers.items()
            if name.lower() == "content-type"
        ),
        "",
    )
    if (
        body.lstrip().startswith(("{", "["))
        or media_type == "application/json"
        or media_type.endswith("+json")
    ):
        document = json.loads(body, object_pairs_hook=_unique_object_pairs)
        if not isinstance(document, (dict, list)):
            raise ValueError("JSON body must be an object or array")
        if _has_sensitive_value(document):
            raise ValueError("sensitive body cannot be exposed as a call argument")
        return document
    if media_type not in {"", "application/x-www-form-urlencoded"}:
        raise ValueError("unstructured body cannot be exposed as a call argument")
    pairs = parse_qsl(body, keep_blank_values=True, strict_parsing=True)
    if not pairs or any(
        is_sensitive_name(name)
        or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.\[\]-]*", name)
        or mask_text(value) != value
        for name, value in pairs
    ):
        raise ValueError("unsafe form body")
    return None


def _replace_form_value(
    raw: str, name: str, occurrence: int, original: Any, replacement: Any
) -> str:
    """Change one encoded pair without normalizing unrelated pairs or separators."""
    pieces = raw.split("&")
    seen = 0
    for index, piece in enumerate(pieces):
        decoded = parse_qsl(piece, keep_blank_values=True)
        if len(decoded) != 1 or decoded[0][0] != name:
            continue
        if seen == occurrence:
            if decoded[0][1] != str(original):
                raise ValueError("parameter mismatch")
            encoded_name, separator, _ = piece.partition("=")
            pieces[index] = encoded_name + (separator or "=") + quote(str(replacement), safe="")
            return "&".join(pieces)
        seen += 1
    raise ValueError("parameter occurrence missing")


def _replay(
    record: dict[str, Any], args: dict[str, Any], raw_request_body: bytes | None = None
) -> dict[str, Any]:
    request, response, execution = record["request"], record["response"], record["execution"]
    if (
        not isinstance(response, dict)
        or type(response.get("status")) is not int
        or not 200 <= response["status"] < 300
        or response["status"] == 206
        or execution.get("error")
        or execution.get("timeout")
        or execution.get("redirects")
        or response.get("body", {}).get("truncated") is not False
        or request.get("body", {}).get("truncated") is not False
        or request.get("body", {}).get("state") not in {"captured", "not_applicable"}
        or any(h["name"].lower() == "content-range" for h in response.get("headers", []))
    ):
        raise ValueError("incomplete capture")
    method, url = request["method"], request["url"]
    if method not in _READ | _WRITE or not resolve_http_url(url):
        raise ValueError("invalid request")
    body = request.get("body", {}).get("text", "")
    if not isinstance(body, str):
        raise ValueError("invalid body")
    if method in _WRITE and (raw_request_body is None or raw_request_body != body.encode("utf-8")):
        raise ValueError("original request bytes are unavailable or not UTF-8")
    headers: dict[str, str] = {}
    seen_headers: set[str] = set()
    for header in request.get("headers", []):
        name, value = header["name"], header["value"]
        if not isinstance(name, str) or not isinstance(value, str):
            raise ValueError("invalid header")
        if name.lower() not in FORBIDDEN_HEADERS and not is_sensitive_name(name):
            if name.lower() in seen_headers:
                raise ValueError("duplicate non-secret request header")
            seen_headers.add(name.lower())
            headers[name] = value
    parts = urlsplit(url)
    if any(is_sensitive_name(name) for name, _ in parse_qsl(parts.query, keep_blank_values=True)):
        raise ValueError("sensitive query cannot be exposed as a call argument")
    if method in _READ and (body or args["location"] in {"form", "json", "graphql"}):
        raise ValueError("read-only HTTP calls cannot replay a request body")
    document = _parse_body(body, headers)
    location = args["location"]
    original, replacement = args["original_value"], args["replacement"]
    if (
        original == replacement
        or not isinstance(replacement, (str, int))
        or isinstance(replacement, bool)
    ):
        raise ValueError("replacement must change one scalar identifier")
    selector = (
        {"path_index": args.get("path_index")}
        if location == "path"
        else {"name": args.get("name"), "occurrence": args.get("occurrence", 0)}
        if location in {"query", "form"}
        else {"name": args.get("name")}
        if location == "header"
        else {"pointer": args.get("pointer")}
    )
    if not any(
        item["source"] == "request"
        and item["location"] == location
        and item["selector"] == selector
        and item["value"] == original
        for item in record_candidates(record)
    ):
        raise ValueError("selected identifier was not observed as a safe request candidate")
    if location == "path":
        segments = parts.path.split("/")
        nonempty = [i for i, segment in enumerate(segments) if segment]
        index = args["path_index"]
        if (
            type(index) is not int
            or index >= len(nonempty)
            or segments[nonempty[index]] != str(original)
        ):
            raise ValueError("path mismatch")
        segments[nonempty[index]] = quote(str(replacement), safe="")
        url = urlunsplit(parts._replace(path="/".join(segments)))
    elif location in {"query", "form"}:
        occurrence = args.get("occurrence", 0)
        if type(occurrence) is not int or occurrence < 0:
            raise ValueError("parameter occurrence missing")
        if location == "query":
            url = urlunsplit(
                parts._replace(
                    query=_replace_form_value(
                        parts.query, args["name"], occurrence, original, replacement
                    )
                )
            )
        else:
            body = _replace_form_value(body, args["name"], occurrence, original, replacement)
    elif location == "header":
        actual = next((name for name in headers if name.lower() == args["name"].lower()), None)
        if actual is None or headers[actual] != str(original):
            raise ValueError("header mismatch")
        headers[actual] = str(replacement)
    else:
        pointer = args["pointer"]
        if document is None or (location == "graphql" and not pointer.startswith("/variables/")):
            raise ValueError("JSON pointer mismatch")
        if resolve_pointer(document, pointer) != original:
            raise ValueError("JSON value mismatch")
        if type(replacement) is not type(original):
            raise ValueError("JSON identifier type must be preserved")
        updated = deepcopy(document)
        _replace_pointer(updated, pointer, replacement)
        start, end = _json_scalar_span(body, pointer)
        body = body[:start] + json.dumps(replacement, ensure_ascii=False) + body[end:]
        if json.loads(body, object_pairs_hook=_unique_object_pairs) != updated:
            raise ValueError("JSON replacement changed more than the selected scalar")
    tool = "http_request" if method in _READ else "http_send"
    call: dict[str, Any] = {"url": url, "auth_context_id": args["auth_context_id"]}
    if method != "GET":
        call["method"] = method
    if headers:
        call["headers"] = headers
    if tool == "http_send":
        call["body"] = body
    serialized = json.dumps(call, ensure_ascii=False)
    if any(secret in serialized for secret in harvest_record_secrets([record], min_length=1)):
        raise ValueError("credential would appear in call arguments")
    return {
        "tool": tool,
        "arguments": call,
        "mutation": {"location": location, "selector": selector},
    }
