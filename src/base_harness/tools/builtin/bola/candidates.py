"""저장된 HTTP 기록에서 객체 식별자 후보를 찾는다."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterator
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from base_harness.prompts import load_prompt
from base_harness.redaction import harvest_record_secrets, is_sensitive_name
from base_harness.tools.transactions import TransactionStore
from base_harness.tools.urls import resolve_http_url
from base_harness.types import ToolContext, ToolOutput, ToolSpec

SECRET_HEADERS = {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key"}
FORBIDDEN_HEADERS = SECRET_HEADERS | {"host", "content-length", "connection", "transfer-encoding"}
ID_KEY = re.compile(
    r"(^id$|(^|[_-])(id|uuid|key|ref|reference|number)$|"
    r"account|user|customer|owner|profile|order|invoice|document|file|item|resource|object|"
    r"transaction|payment|card|ticket|attachment|download|upload|media|avatar|image|"
    r"blob|export|report|inquir|message)",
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
    "transactions",
    "me",
    "current",
    "download",
    "upload",
}
CONTENT_DISPOSITION_FILENAME = re.compile(
    r"filename\*\s*=\s*(?:UTF-8'')?([^;]+)|filename\s*=\s*\"?([^\";]+)", re.I
)


def bola_find_candidates_tool(store: TransactionStore) -> ToolSpec:
    def find_candidates(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        if not set(args) <= {"transaction_ids", "max_results"} or "transaction_ids" not in args:
            return ToolOutput(
                "Expected transaction IDs and an optional result limit", is_error=True
            )
        records, error = _records(store, context, args["transaction_ids"])
        if error:
            return ToolOutput(error, is_error=True)
        limit = args.get("max_results", 200)
        candidates: list[dict[str, Any]] = []
        seen: set[tuple[str, str, str, str]] = set()
        issues = []
        prepared = []
        secrets = set()
        for record in records:
            try:
                secrets.update(harvest_record_secrets([record], min_length=4))
                for _ in _record_candidates(record, secrets):
                    pass
            except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
                issues.append(f"{record['transaction_id']}: incomplete or invalid evidence")
                continue
            prepared.append(record)
        truncated = False
        for record in prepared:
            for item in _record_candidates(record, secrets):
                if _contains_secret(item, secrets):
                    continue
                key = (
                    record["transaction_id"],
                    item["location"],
                    json.dumps(item["selector"], sort_keys=True),
                    str(item["value"]),
                )
                if key in seen:
                    continue
                if len(candidates) == limit:
                    truncated = True
                    break
                seen.add(key)
                raw = json.dumps([*key], ensure_ascii=False)
                item.update(
                    candidate_id=hashlib.sha256(
                        raw.encode("utf-8", "backslashreplace")
                    ).hexdigest()[:16],
                    transaction_id=record["transaction_id"],
                )
                candidates.append(item)
            if truncated:
                break
        return ToolOutput(
            json.dumps(
                {
                    "candidates": candidates,
                    "truncated": truncated,
                    "analysis_status": "partial" if issues else "completed",
                    "issues": issues,
                    "instructions": (
                        "Candidates describe observations in stored traffic. "
                        "Response-only candidates are leads that need a matching request location. "
                        "Never mutate tokens, cookies, passwords, or unrelated fields."
                    ),
                },
                ensure_ascii=False,
            )
        )

    return ToolSpec(
        name="bola_find_candidates",
        description=load_prompt("tools/bola_find_candidates/description.md"),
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
                "max_results": {"type": "integer", "minimum": 1, "maximum": 500},
            },
            "required": ["transaction_ids"],
            "additionalProperties": False,
        },
        handler=find_candidates,
    )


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


def _contains_secret(item: dict, secrets: set[str]) -> bool:
    for field in (item["value"], *item["selector"].values()):
        text = unquote(str(field))
        if (
            len(text) > 256
            or re.search(
                r"[\x00-\x1f\x7f@]|\b(?:Bearer|Basic)\s+|\beyJ[\w-]+\.[\w-]+\.", text, re.I
            )
            or re.fullmatch(r"(?:[0-9][ -]?){13,19}", text)
            or text in secrets
            or any(len(secret) >= 4 and secret in text for secret in secrets)
        ):
            return True
    return False


def _record_candidates(record: dict, secrets: set[str]) -> Iterator[dict[str, Any]]:
    response = record.get("response") or {}
    execution = record.get("execution") or {}
    if (
        type(response.get("status")) is not int
        or not 200 <= response["status"] < 300
        or response["status"] == 206
        or execution.get("timeout")
        or execution.get("error")
        or execution.get("redirects")
        or any(h["name"].lower() == "content-range" for h in response.get("headers", []))
    ):
        raise ValueError("incomplete response")
    for section in (record["request"], response):
        body = section.get("body", {})
        if (
            body.get("truncated", False) is not False
            or body.get("state", "captured") not in {"captured", "not_applicable"}
            or (body.get("state") == "not_applicable" and body.get("text"))
            or not isinstance(body.get("text", ""), str)
            or len(body.get("text", "")) > 1_000_000
        ):
            raise ValueError("incomplete body")
    if (
        not isinstance(response.get("body", {}).get("text"), str)
        or response["body"].get("state") == "not_applicable"
    ):
        raise ValueError("missing response body")
    request = record["request"]
    if not resolve_http_url(request["url"]):
        raise ValueError("invalid request URL")
    parts = urlsplit(request["url"])
    segments = [segment for segment in parts.path.split("/") if segment]
    for index, value in enumerate(segments):
        parent = segments[index - 1] if index else ""
        if _secret_key(unquote(parent)):
            secrets.add(unquote(value))
            continue
        if _secret_key(unquote(value)):
            continue
        parent_marks_object = parent and _id_key(parent) and not _route_word(value)
        if _id_value(value) or parent_marks_object:
            yield (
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
        if _secret_key(name):
            secrets.add(value)
            continue
        if _id_key(name) or _id_value(value):
            yield (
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
        if not isinstance(name, str) or not isinstance(value, str):
            raise ValueError("invalid header")
        if _secret_key(name):
            secrets.add(value)
            continue
        if name.lower() not in FORBIDDEN_HEADERS and _id_key(name):
            yield (_candidate("header", {"name": name}, value, "medium", "request"))
    body = request.get("body", {}).get("text", "")
    try:
        document = json.loads(body)
    except json.JSONDecodeError:
        if body.lstrip().startswith(("{", "[")) or "json" in _header(request, "content-type"):
            raise
        document = None
    if document is not None:
        for pointer, key, value in _walk(document, secrets):
            if key and _id_key(key) and _scalar(value) and not _secret_key(key):
                location = "graphql" if pointer.startswith("/variables/") else "json"
                yield (_candidate(location, {"pointer": pointer}, value, "high", "request"))
    elif (
        body
        and _header(request, "content-type").partition(";")[0].strip()
        in {"", "application/x-www-form-urlencoded"}
        and "=" in body
    ):
        occurrences: dict[str, int] = {}
        for name, value in parse_qsl(body, keep_blank_values=True):
            occurrence = occurrences.get(name, 0)
            occurrences[name] = occurrence + 1
            if _secret_key(name):
                secrets.add(value)
                continue
            if _id_key(name) or _id_value(value):
                yield (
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
                    yield (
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
        except json.JSONDecodeError:
            if "json" in _header(response, "content-type") or response["body"][
                "text"
            ].lstrip().startswith(("{", "[")):
                raise
            document = None
        if document is not None:
            for pointer, key, value in _walk(document, secrets):
                if key and _id_key(key) and _scalar(value) and not _secret_key(key):
                    yield (
                        _candidate("response_json", {"pointer": pointer}, value, "lead", "response")
                    )


def record_candidates(record: dict) -> list[dict[str, Any]]:
    """Worker가 관찰 요청을 분류할 때 사용하는 자격증명 제외 후보 목록."""
    try:
        secrets = set(harvest_record_secrets([record], min_length=4))
        items = list(_record_candidates(record, secrets))
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return []
    return [item for item in items if not _contains_secret(item, secrets)]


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


def _walk(
    document: Any, secrets: set[str], pointer: str = "", key: str = "", private: bool = False
):
    if isinstance(document, dict):
        for name, value in document.items():
            token = name.replace("~", "~0").replace("/", "~1")
            yield from _walk(
                value, secrets, f"{pointer}/{token}", name, private or _secret_key(name)
            )
    elif isinstance(document, list):
        for index, value in enumerate(document):
            yield from _walk(value, secrets, f"{pointer}/{index}", private=private)
    elif private:
        if _scalar(document):
            secrets.add(str(document))
    else:
        yield pointer, key, document


def _id_key(name: str) -> bool:
    return bool(ID_KEY.search(name)) and not _secret_key(name)


def _secret_key(name: str) -> bool:
    lowered = name.lower()
    return (
        is_sensitive_name(name)
        or lowered in {"key", "pin", "pwd", "otp", "sig", "ssn", "cvv", "cvc"}
        or any(
            part in lowered
            for part in (
                "token",
                "secret",
                "password",
                "cookie",
                "session",
                "signature",
                "passphrase",
                "cardnumber",
                "card_number",
                "email",
                "socialsecurity",
                "authorization",
            )
        )
    )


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
