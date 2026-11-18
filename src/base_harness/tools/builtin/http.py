"""HTTP 수집·추출·비교 도구.

요청을 보내는 도구(`http_request`, `http_send`)는 원본을 트랜잭션 저장소에 남기고 모델에는
요약만 준다. 저장된 응답은 `http_extract`와 `http_compare`로 다시 요청 없이 조회한다.
리다이렉트는 따라가지 않는다(허용 호스트 우회 방지).
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import httpx

from base_harness.config import ToolLimits
from base_harness.protocols import HttpProxy
from base_harness.redaction import mask_header_value, mask_text
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.transactions import (
    REFERENCE_KEY,
    SCHEMA_VERSION,
    TIMING_DEFINITION,
    PointerError,
    Record,
    TransactionStore,
    resolve_pointer,
)
from base_harness.types import ToolContext, ToolOutput, ToolSpec

READ_METHODS = ("GET", "HEAD", "OPTIONS")  # day2 6.3: 자동 전송 기본 허용 메서드
WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
PREVIEW_CHARS = 4000
MAX_SLICE_CHARS = 8000
MAX_PATTERN_CHARS = 300
MAX_MATCHES = 20
MAX_DIFFS = 50

_HEADERS_SCHEMA = {"type": "object", "additionalProperties": {"type": "string"}}
_AUTH_SCHEMA = {
    "type": "string",
    "minLength": 1,
    "description": "In-memory auth context reference. Never pass a raw token or cookie.",
}
_ID_SCHEMA = {
    "type": "string",
    "description": (
        "transaction_id of an HTTP call of this worker or of an earlier worker/round of the "
        "same run (read-only reference; no request is sent)"
    ),
}
_SOURCE_SCHEMA = {
    "type": "string",
    "description": (
        "worker_run_id that captured the transaction; needed only when the same "
        "transaction_id was captured by several earlier workers (the error lists them)"
    ),
}
_INTERNAL_HEADER_NAMES = frozenset(
    {
        "x-harness-run-id",
        "x-harness-intent-id",
        "x-harness-worker-run-id",
        "x-harness-transaction-id",
        "x-harness-call-id",
    }
)

ProxySource = str | HttpProxy | Callable[[], str | HttpProxy | None]


def http_tools(
    store: TransactionStore,
    limits: ToolLimits,
    *,
    auth_store: AuthContextStore | None = None,
    transport: httpx.BaseTransport | None = None,
    proxy: ProxySource | None = None,
) -> list[ToolSpec]:
    """같은 저장소를 공유하는 HTTP 도구 네 개를 만든다. `transport`는 테스트용이다."""
    return [
        _request_tool(store, limits, transport, proxy, auth_store=auth_store),
        _send_tool(store, limits, transport, proxy, auth_store=auth_store),
        _extract_tool(store),
        _compare_tool(store),
    ]


# --------------------------------------------------------------------------- 전송


def _request_tool(
    store: TransactionStore,
    limits: ToolLimits,
    transport: httpx.BaseTransport | None,
    proxy: ProxySource | None = None,
    *,
    auth_store: AuthContextStore | None = None,
) -> ToolSpec:
    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        duplicate = _duplicate_transaction(store, context)
        if duplicate is not None:
            return duplicate
        record = _exchange(
            arguments, None, context, limits, transport,
            auth_store=auth_store, store=store, proxy=proxy,
        )
        store.add(context.run_id, record)
        return ToolOutput(_summary(record), is_error=record["response"] is None)

    return ToolSpec(
        name="http_request",
        description=(
            "Send a read-only HTTP request (GET, HEAD or OPTIONS) to an allowed target and "
            "store the full exchange as a transaction. Redirects are not followed. Returns a "
            "summary; use http_extract to read stored details. Credential header values "
            "(e.g. Set-Cookie, Authorization) are shown as [masked]."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "method": {"type": "string", "enum": list(READ_METHODS), "default": "GET"},
                "headers": _HEADERS_SCHEMA,
                "auth_context_id": _AUTH_SCHEMA,
            },
            "required": ["url"],
            "additionalProperties": False,
        },
        handler=handler,
        url_params=("url",),
    )


def _send_tool(
    store: TransactionStore,
    limits: ToolLimits,
    transport: httpx.BaseTransport | None,
    proxy: ProxySource | None = None,
    *,
    auth_store: AuthContextStore | None = None,
) -> ToolSpec:
    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        duplicate = _duplicate_transaction(store, context)
        if duplicate is not None:
            return duplicate
        record = _exchange(
            arguments,
            arguments.get("body", ""),
            context,
            limits,
            transport,
            auth_store=auth_store,
            store=store,
            proxy=proxy,
        )
        store.add(context.run_id, record)
        text = _summary(record)
        if record["execution"]["timeout"]:
            # day2 6.3: 처리 여부가 불명확한 상태 변경 요청은 재시도하지 않는다.
            text += (
                "\noutcome indeterminate: the server may have processed this request. "
                "Do not retry; verify server state with a read-only request."
            )
        return ToolOutput(text, is_error=record["response"] is None)

    return ToolSpec(
        name="http_send",
        description=(
            "Send a state-changing HTTP request (POST, PUT, PATCH or DELETE). Blocked unless "
            "an approval record exists for this exact method and URL."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "method": {"type": "string", "enum": list(WRITE_METHODS)},
                "headers": _HEADERS_SCHEMA,
                "body": {"type": "string", "default": ""},
                "auth_context_id": _AUTH_SCHEMA,
            },
            "required": ["url", "method"],
            "additionalProperties": False,
        },
        handler=handler,
        mutating=True,
        url_params=("url",),
    )


def _duplicate_transaction(store: TransactionStore, context: ToolContext) -> ToolOutput | None:
    """동일 실행의 call_id 재사용으로 원본이 덮어써지는 것을 전송 전에 막는다."""
    if (
        store.get(context.run_id, context.call_id) is None
        and store.get_reference(context.run_id, context.call_id) is None
    ):
        return None
    return ToolOutput(
        f"duplicate transaction_id in this run: {context.call_id}; use a unique tool call id",
        is_error=True,
    )


def _exchange(
    arguments: dict[str, Any],
    body: str | None,
    context: ToolContext,
    limits: ToolLimits,
    transport: httpx.BaseTransport | None,
    *,
    auth_store: AuthContextStore | None = None,
    store: TransactionStore | None = None,
    proxy: ProxySource | None = None,
) -> Record:
    """요청 1건을 보내고 결과(실패 포함)를 트랜잭션 레코드로 만든다."""
    method = arguments.get("method", "GET")
    url = arguments["url"]
    headers = dict(arguments.get("headers", {}))
    auth_context_id = arguments.get("auth_context_id", "")
    proxy_url = (proxy() if callable(proxy) else proxy) if transport is None else None
    proxy_instance = proxy_url if isinstance(proxy_url, HttpProxy) else None
    if proxy_instance is not None:
        proxy_url = proxy_instance.proxy_url
    wire_headers = dict(headers)
    if proxy_url:
        wire_headers = {
            k: v
            for k, v in wire_headers.items()
            if k.lower() not in _INTERNAL_HEADER_NAMES
            and not k.lower().startswith("x-base-harness-")
        }
        binding = store.get_worker_binding(context.run_id) if store is not None else None
        if binding is not None:
            corr_run_id, corr_intent_id = binding
            corr_worker_run_id = context.run_id
        else:
            corr_run_id = context.run_id
            corr_intent_id = ""
            corr_worker_run_id = context.run_id
        wire_headers["X-Harness-Run-Id"] = corr_run_id
        if corr_intent_id:
            wire_headers["X-Harness-Intent-Id"] = corr_intent_id
        wire_headers["X-Harness-Worker-Run-Id"] = corr_worker_run_id
        wire_headers["X-Harness-Transaction-Id"] = context.call_id

    record: Record = {
        "schema_version": SCHEMA_VERSION,
        "transaction_id": context.call_id,
        "run_id": context.run_id,
        "request": {
            "method": method,
            "url": url,
            "headers": _pairs(headers.items()),
            "query": _query(url),
            "body": {"state": "not_applicable", "text": "", "truncated": False}
            if body is None
            else {"state": "captured", "text": body, "truncated": False},
            "auth_context_id": auth_context_id,
        },
        "response": None,
        "timing": {"duration_ms": 0, "definition": TIMING_DEFINITION},
        "execution": {
            "sent_at": datetime.now(UTC).isoformat(),
            "redirects": [],
            "error": None,
            "timeout": False,
        },
    }
    started = time.monotonic()
    client_kwargs: dict[str, Any] = {
        "transport": transport,
        "follow_redirects": False,
        "timeout": context.timeout_s,
    }
    if proxy_url:
        client_kwargs["proxy"] = proxy_url
        if proxy_instance is not None:
            client_kwargs["verify"] = proxy_instance.client_ssl_context()
        client_kwargs["trust_env"] = False
    try:
        if auth_context_id:
            if auth_store is None:
                raise AuthContextError("auth contexts are not configured for this harness")
            headers = auth_store.inject(auth_context_id, url, headers)
            wire_headers.update(
                {
                    name: value
                    for name, value in headers.items()
                    if not proxy_url
                    or (
                        name.lower() not in _INTERNAL_HEADER_NAMES
                        and not name.lower().startswith("x-base-harness-")
                    )
                }
            )
        with (
            httpx.Client(**client_kwargs) as client,
            client.stream(method, url, headers=wire_headers, content=body) as response,
        ):
            filtered_req_headers = [
                (name, value)
                for name, value in response.request.headers.items()
                if name.lower() not in _INTERNAL_HEADER_NAMES
                and not name.lower().startswith("x-base-harness-")
            ]
            record["request"]["headers"] = _pairs(filtered_req_headers)
            raw, truncated = _read_capped(response, limits.max_response_bytes)
            record["response"] = {
                "status": response.status_code,
                "reason": response.reason_phrase,
                "http_version": response.http_version,
                "headers": _pairs(response.headers.multi_items()),
                "body": {
                    "state": "captured",
                    "text": raw.decode(response.charset_encoding or "utf-8", errors="replace"),
                    "bytes": len(raw),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "truncated": truncated,
                },
            }
            if auth_context_id:
                auth_store.update_cookies(auth_context_id, url, response)
    except AuthContextError as exc:
        record["execution"]["error"] = f"AuthContextError: {exc}"
    except httpx.TimeoutException as exc:
        record["execution"].update(timeout=True, error=f"{type(exc).__name__}: {exc}")
    except httpx.HTTPError as exc:
        record["execution"]["error"] = f"{type(exc).__name__}: {exc}"
    record["timing"]["duration_ms"] = int((time.monotonic() - started) * 1000)
    return record


def _read_capped(response: httpx.Response, limit: int) -> tuple[bytes, bool]:
    chunks: list[bytes] = []
    size = 0
    for chunk in response.iter_bytes():
        chunks.append(chunk)
        size += len(chunk)
        if size > limit:
            return b"".join(chunks)[:limit], True
    return b"".join(chunks), False


def _pairs(items: Any) -> list[dict[str, str]]:
    return [{"name": str(name), "value": str(value)} for name, value in items]


def _query(url: str) -> list[dict[str, Any]]:
    seen: dict[str, int] = {}
    query = []
    for name, value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
        query.append({"name": name, "value": value, "occurrence": seen.get(name, 0)})
        seen[name] = seen.get(name, 0) + 1
    return query


def _summary(record: Record) -> str:
    request, response = record["request"], record["response"]
    lines = [
        f"transaction_id: {record['transaction_id']}",
        f"{request['method']} {request['url']}",
    ]
    if response is None:
        lines.append(f"request failed: {record['execution']['error']}")
        return "\n".join(lines)
    body = response["body"]
    lines.append(
        f"{response['http_version']} {response['status']} {response['reason']} "
        f"({record['timing']['duration_ms']} ms)"
    )
    lines.extend(_header_lines(response))
    lines.extend(["", body["text"][:PREVIEW_CHARS]])
    notes = [f"body: {body['bytes']} bytes"]
    if body["truncated"]:
        notes.append("capture truncated at the size limit")
    if len(body["text"]) > PREVIEW_CHARS:
        notes.append("preview shortened; use http_extract with this transaction_id for the rest")
    lines.append(f"[{'; '.join(notes)}]")
    return "\n".join(lines)


def _header_lines(response: Record) -> list[str]:
    """모델에 보여 줄 응답 헤더. 자격 증명 헤더 값은 가리고 원본은 저장소에만 남긴다."""
    return [f"{h['name']}: {mask_header_value(h['name'], h['value'])}" for h in response["headers"]]


# --------------------------------------------------------------------------- 추출


def _extract_tool(store: TransactionStore) -> ToolSpec:
    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        record, error = _stored_record(
            store,
            context.run_id,
            arguments["transaction_id"],
            arguments.get("source_worker_run_id"),
        )
        if record is None:
            return ToolOutput(error, is_error=True)
        label = _reference_label(record)
        try:
            text = _extract(record["response"], arguments)
        except (PointerError, ValueError, re.error) as exc:
            return ToolOutput(f"{label}extract failed: {exc}", is_error=True)
        return ToolOutput(f"{label}{text}")

    return ToolSpec(
        name="http_extract",
        description=(
            "Read part of a stored HTTP response without sending a request. part: status | "
            "headers | header (needs name) | body (offset, length) | json (needs pointer, an "
            "RFC 6901 JSON Pointer into the JSON body) | regex (needs pattern). The "
            "transaction_id may be one of this worker's calls or a transaction captured by an "
            "earlier worker/round of this run: it is then returned as a labeled read-only "
            "reference (no request is sent; use source_worker_run_id only if the id is "
            "ambiguous). Use this instead of refetching earlier responses."
        ),
        parameters={
            "type": "object",
            "properties": {
                "transaction_id": _ID_SCHEMA,
                "source_worker_run_id": _SOURCE_SCHEMA,
                "part": {
                    "type": "string",
                    "enum": ["status", "headers", "header", "body", "json", "regex"],
                },
                "name": {"type": "string"},
                "pointer": {"type": "string"},
                "pattern": {"type": "string", "maxLength": MAX_PATTERN_CHARS},
                "offset": {"type": "integer", "minimum": 0, "default": 0},
                "length": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_SLICE_CHARS,
                    "default": PREVIEW_CHARS,
                },
            },
            "required": ["transaction_id", "part"],
            "additionalProperties": False,
        },
        handler=handler,
    )


def _stored_record(
    store: TransactionStore,
    run_id: str,
    transaction_id: str,
    source_worker_run_id: str | None = None,
) -> tuple[Record | None, str]:
    """워커 로컬 → (미스 시) 같은 실행의 이전 워커 참조 순으로 응답이 있는 레코드를 찾는다.

    선택자(`source_worker_run_id`)가 있으면 로컬을 건너뛰지 않되, 로컬 hit는 로컬이 우선한다.
    """
    record = store.get(run_id, transaction_id)
    if record is None:
        record, error = store.resolve_reference(run_id, transaction_id, source_worker_run_id)
        if record is None:
            local = ", ".join(store.ids(run_id)) or "none"
            return None, f"{error}; stored: {local}"
    if record["response"] is None:
        return None, f"transaction {transaction_id} has no response: {record['execution']['error']}"
    return record, ""


def _reference_label(record: Record) -> str:
    """참조 레코드이면 신규 요청이 아님을 밝히는 머리말(아니면 빈 문자열)."""
    ref = record.get(REFERENCE_KEY)
    if not isinstance(ref, dict):
        return ""
    return (
        "[read-only reference to an earlier capture; NO HTTP request was sent: "
        f"source_worker_run_id={mask_text(str(ref['source_worker_run_id']))} "
        f"intent_id={mask_text(str(ref['source_intent_id']))} "
        f"transaction_id={mask_text(str(ref['source_transaction_id']))}]\n"
    )


def _extract(response: Record, arguments: dict[str, Any]) -> str:
    part = arguments["part"]
    text = response["body"]["text"]
    if part == "status":
        return f"{response['status']} {response['reason']}"
    if part == "headers":
        return "\n".join(_header_lines(response))
    if part == "header":
        name = _required(arguments, "name").lower()
        values = [
            mask_header_value(h["name"], h["value"])
            for h in response["headers"]
            if h["name"].lower() == name
        ]
        return "\n".join(values) if values else f"header {name!r} is absent"
    if part == "body":
        offset = arguments.get("offset", 0)
        chunk = text[offset : offset + arguments.get("length", PREVIEW_CHARS)]
        return f"[chars {offset}-{offset + len(chunk)} of {len(text)}]\n{chunk}"
    if part == "json":
        try:
            document = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"response body is not JSON: {exc.msg}") from exc
        value = resolve_pointer(document, _required(arguments, "pointer"))
        return json.dumps(value, ensure_ascii=False)[:MAX_SLICE_CHARS]
    matches = list(re.finditer(_required(arguments, "pattern"), text))
    if not matches:
        return "no match"
    lines = [f"{len(matches)} match(es), showing up to {MAX_MATCHES}"]
    lines.extend(f"@{m.start()}: {m.group(0)[:300]}" for m in matches[:MAX_MATCHES])
    return "\n".join(lines)


def _required(arguments: dict[str, Any], key: str) -> str:
    if key not in arguments:
        raise ValueError(f"part={arguments['part']} requires '{key}'")
    return arguments[key]


# --------------------------------------------------------------------------- 비교


def _compare_tool(store: TransactionStore) -> ToolSpec:
    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        baseline_rec, error = _stored_record(
            store,
            context.run_id,
            arguments["baseline_id"],
            arguments.get("baseline_source_worker_run_id"),
        )
        if baseline_rec is None:
            return ToolOutput(error, is_error=True)
        test_rec, error = _stored_record(
            store,
            context.run_id,
            arguments["test_id"],
            arguments.get("test_source_worker_run_id"),
        )
        if test_rec is None:
            return ToolOutput(error, is_error=True)
        baseline, test = baseline_rec["response"], test_rec["response"]
        timing = [baseline_rec["timing"]["duration_ms"], test_rec["timing"]["duration_ms"]]
        labels = [f"baseline: {label}" for label in (_reference_label(baseline_rec),) if label] + [
            f"test: {label}" for label in (_reference_label(test_rec),) if label
        ]
        prefix = "".join(labels)
        return ToolOutput(prefix + _compare(baseline, test, timing))

    return ToolSpec(
        name="http_compare",
        description=(
            "Compare two stored HTTP responses (baseline vs test): status, headers, body size "
            "and content. A difference is an observation, not proof of a vulnerability. "
            "Either id may be an earlier worker's transaction of this run (labeled read-only "
            "reference; no request is sent)."
        ),
        parameters={
            "type": "object",
            "properties": {
                "baseline_id": _ID_SCHEMA,
                "test_id": _ID_SCHEMA,
                "baseline_source_worker_run_id": _SOURCE_SCHEMA,
                "test_source_worker_run_id": _SOURCE_SCHEMA,
            },
            "required": ["baseline_id", "test_id"],
            "additionalProperties": False,
        },
        handler=handler,
    )


def _compare(baseline: Record, test: Record, timing: list[int]) -> str:
    lines = [
        _line("status", baseline["status"], test["status"]),
        _line("body_bytes", baseline["body"]["bytes"], test["body"]["bytes"]),
        f"duration_ms: baseline={timing[0]} test={timing[1]} (single samples; not a timing test)",
    ]
    base_headers, test_headers = _header_map(baseline), _header_map(test)
    for name in sorted(base_headers.keys() | test_headers.keys()):
        if base_headers.get(name) != test_headers.get(name):
            left, right = _shown_values(name, base_headers), _shown_values(name, test_headers)
            note = " (masked values differ)" if left == right else ""
            lines.append(f"header {name}: baseline={left!r} test={right!r}{note}")
    base_text, test_text = baseline["body"]["text"], test["body"]["text"]
    if base_text == test_text:
        lines.append("body: identical")
        return "\n".join(lines)
    try:
        diffs = list(_json_diff(json.loads(base_text), json.loads(test_text), ""))
    except json.JSONDecodeError:
        lines.append("body: differs (not both JSON; use http_extract to inspect)")
        return "\n".join(lines)
    lines.append(f"body: JSON differs at {len(diffs)} location(s), showing up to {MAX_DIFFS}")
    lines.extend(diffs[:MAX_DIFFS])
    return "\n".join(lines)


def _line(label: str, baseline: Any, test: Any) -> str:
    verdict = "same" if baseline == test else "DIFFERENT"
    return f"{label}: baseline={baseline} test={test} ({verdict})"


def _header_map(response: Record) -> dict[str, list[str]]:
    headers: dict[str, list[str]] = {}
    for header in response["headers"]:
        headers.setdefault(header["name"].lower(), []).append(header["value"])
    return headers


def _shown_values(name: str, headers: dict[str, list[str]]) -> list[str] | None:
    values = headers.get(name)
    return None if values is None else [mask_header_value(name, value) for value in values]


def _json_diff(baseline: Any, test: Any, pointer: str) -> Any:
    """값이 다른 위치를 JSON Pointer로 나열한다. 배열 순서는 정렬하지 않는다(day2 7.2)."""
    if isinstance(baseline, dict) and isinstance(test, dict):
        for key in sorted(baseline.keys() | test.keys()):
            child = f"{pointer}/{key.replace('~', '~0').replace('/', '~1')}"
            if key not in baseline:
                yield f"{child}: only in test"
            elif key not in test:
                yield f"{child}: only in baseline"
            else:
                yield from _json_diff(baseline[key], test[key], child)
    elif isinstance(baseline, list) and isinstance(test, list) and len(baseline) == len(test):
        for index, (left, right) in enumerate(zip(baseline, test, strict=True)):
            yield from _json_diff(left, right, f"{pointer}/{index}")
    elif baseline != test:
        left = json.dumps(baseline, ensure_ascii=False)[:120]
        right = json.dumps(test, ensure_ascii=False)[:120]
        yield f"{pointer or '/'}: baseline={left} test={right}"
