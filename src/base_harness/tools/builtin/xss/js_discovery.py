"""저장된 JavaScript와 HTML script에서 입력 후보를 읽기 전용으로 찾는다.

이는 정적 휴리스틱이다. URL/파라미터의 존재는 XSS 데이터 흐름이나 실행 증거가 아니다.
"""

from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from typing import Any
from urllib.parse import unquote, urlsplit

from base_harness.prompts import load_prompt
from base_harness.redaction import harvest_record_secrets, is_sensitive_name
from base_harness.tools.builtin.xss.discovery import (
    _SAFE_PARAMETER,
    _SENSITIVE,
    _header,
    _resolve,
)
from base_harness.tools.builtin.xss.discovery import (
    _target as _split_target,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

# Match the default HTTP capture limit so a production-sized bundle is not silently cut.
_MAX_BODY_CHARS = 1_000_000
_MAX_CANDIDATES = 50
_MAX_SCRIPT_REFS = 32
_MAX_INLINE_SCRIPTS = 16
_JS_TYPES = {
    "application/javascript",
    "text/javascript",
    "application/x-javascript",
    "application/ecmascript",
    "text/ecmascript",
}
_JS_LITERAL = r"(?P<quote>['\"`])(?P<literal>[^'\"`\r\n]{1,2048})(?P=quote)"
_FETCH = re.compile(r"\bfetch\s*\(\s*" + _JS_LITERAL)
_XHR = re.compile(
    r"\b\.open\s*\(\s*(?P<method_quote>['\"])(?P<method>GET|POST|PUT|PATCH|DELETE)"
    r"(?P=method_quote)\s*,\s*" + _JS_LITERAL,
    re.I,
)
_SEARCH_PARAMS_ASSIGN = re.compile(
    r"\b(?:const|let|var)\s+(?P<variable>[A-Za-z_$][\w$]{0,79})\s*=\s*"
    r"new\s+URLSearchParams\s*\(\s*(?:window\.|document\.)?location\.search\s*\)"
)
_DIRECT_SEARCH_GET = re.compile(
    r"\bnew\s+URLSearchParams\s*\(\s*(?:window\.|document\.)?location\.search\s*\)"
    r"\s*\.get\s*\(\s*(['\"])([A-Za-z_][A-Za-z0-9_.\-\[\]]{0,79})\1\s*\)"
)


def _same_origin_url(raw: str, base: str) -> str | None:
    resolved = _resolve(raw, base)
    base_resolved = _resolve(base)
    if resolved is None or base_resolved is None:
        return None
    if urlsplit(resolved)[:2] != urlsplit(base_resolved)[:2]:
        return None
    return resolved


def _target(raw: str, base: str) -> tuple[str, list[str]] | None:
    resolved = _same_origin_url(raw, base)
    return _split_target(resolved) if resolved else None


def _without_comments(script: str) -> str:
    """문자열은 보존하면서 JS 주석을 공백으로 바꿔 단순 오탐을 줄인다."""
    result: list[str] = []
    i = 0
    quote = ""
    while i < len(script):
        char = script[i]
        next_char = script[i + 1] if i + 1 < len(script) else ""
        if quote:
            result.append(char)
            if char == "\\" and next_char:
                result.append(next_char)
                i += 2
                continue
            if char == quote:
                quote = ""
        elif char in {'"', "'", "`"}:
            quote = char
            result.append(char)
        elif char == "/" and next_char == "/":
            end = script.find("\n", i)
            if end == -1:
                result.extend(" " * (len(script) - i))
                break
            result.extend(" " * (end - i))
            i = end
            continue
        elif char == "/" and next_char == "*":
            end = script.find("*/", i + 2)
            if end == -1:
                result.extend(" " * (len(script) - i))
                break
            result.extend(" " * (end + 2 - i))
            i = end + 2
            continue
        else:
            result.append(char)
        i += 1
    return "".join(result)


class _Scripts(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.inline: list[str] = []
        self.refs: list[str] = []
        self.changed_base = False
        self.refs_capped = False
        self.inline_capped = False
        self._current: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(reversed(attrs))
        if (
            tag == "base"
            and "href" in values
            and _resolve(values["href"] or "", self.base_url) != self.base_url
        ):
            self.changed_base = True
        if tag != "script":
            return
        script_type = (values.get("type") or "").split(";", 1)[0].lower().strip()
        if script_type not in {"", "module", *_JS_TYPES}:
            return
        src = values.get("src")
        if "src" in values:
            target = _same_origin_url(src, self.base_url) if src else None
            if target:
                if len(self.refs) < _MAX_SCRIPT_REFS:
                    self.refs.append(target)
                else:
                    self.refs_capped = True
        elif len(self.inline) < _MAX_INLINE_SCRIPTS:
            self._current = []
        else:
            self.inline_capped = True

    def handle_data(self, data: str) -> None:
        if self._current is not None:
            self._current.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self._current is not None:
            self.inline.append("".join(self._current))
            self._current = None


def _js_candidates(
    script: str, base_url: str, document_url: str | None
) -> list[tuple[str, str, str, str]]:
    """정적 literal에서 확인 가능한 query 이름만 추출한다."""
    script = _without_comments(script)
    found: list[tuple[str, str, str, str]] = []

    # fetch()의 options나 XMLHttpRequest의 동적 변형은 안전하게 UNKNOWN으로 둔다.
    for match in _FETCH.finditer(script):
        literal = match.group("literal")
        if "${" in literal:
            continue
        if document_url is None and not literal.startswith(("/", "http://", "https://")):
            continue
        target = _target(literal, document_url or base_url)
        if target:
            found.extend(("UNKNOWN", target[0], "query", name) for name in target[1])
    for match in _XHR.finditer(script):
        literal = match.group("literal")
        if "${" in literal:
            continue
        if document_url is None and not literal.startswith(("/", "http://", "https://")):
            continue
        target = _target(literal, document_url or base_url)
        if target:
            found.extend(
                (match.group("method").upper(), target[0], "query", name) for name in target[1]
            )

    page = _target(document_url, document_url) if document_url is not None else None
    if page:
        for match in _DIRECT_SEARCH_GET.finditer(script):
            found.append(("GET", page[0], "query", match.group(2)))
        for assignment in _SEARCH_PARAMS_ASSIGN.finditer(script):
            variable = re.escape(assignment.group("variable"))
            getter = re.compile(
                rf"\b{variable}\s*\.get\s*\(\s*(['\"])([A-Za-z_]"
                rf"[A-Za-z0-9_.\-\[\]]{{0,79}})\1\s*\)"
            )
            for match in getter.finditer(script, assignment.end()):
                found.append(("GET", page[0], "query", match.group(2)))
    return found


def xss_js_discover_inputs_tool(
    store: TransactionStore, *, candidate_limit: int = _MAX_CANDIDATES
) -> ToolSpec:
    """같은 실행의 저장된 HTML/JS에서 입력 후보만 추출한다."""
    if type(candidate_limit) is not int or not 1 <= candidate_limit <= 500:
        raise ValueError("candidate_limit must be between 1 and 500")

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        ids: list[str] = arguments["response_call_ids"]
        if any(call_id not in context.evidence_ids for call_id in ids):
            return ToolOutput("Use successful HTTP calls from this run only", is_error=True)
        records = [(call_id, store.get(context.run_id, call_id)) for call_id in ids]
        if any(record is None for _, record in records):
            return ToolOutput("HTTP transaction not found in this run", is_error=True)

        candidates: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        script_refs: dict[str, list[str]] = {}
        script_pages: dict[str, list[tuple[str, str]]] = {}
        scripts: list[tuple[str, str, str, str]] = []
        issues: list[str] = []
        skipped_sensitive = 0
        secrets: set[str] = set()
        refs_capped = False
        records_by_method = {}
        for call_id, record in records:
            assert record is not None
            response = record.get("response") or {}
            execution = record.get("execution") or {}
            body = response.get("body") or {}
            if (
                not isinstance(response.get("status"), int)
                or not 200 <= response["status"] < 300
                or execution.get("error")
                or execution.get("timeout")
                or body.get("state") != "captured"
                or body.get("truncated") is not False
                or not isinstance(body.get("text"), str)
            ):
                issues.append(f"{call_id}: response body unavailable or incomplete")
                continue
            media_type = _header(record, "response", "content-type")
            if media_type not in {"text/html", *_JS_TYPES}:
                issues.append(f"{call_id}: unsupported media type")
                continue
            base_url = _resolve((record.get("request") or {}).get("url", ""))
            if base_url is None:
                issues.append(f"{call_id}: invalid source URL")
                continue
            try:
                secrets.update(harvest_record_secrets([record], min_length=4))
            except (ValueError, RecursionError):
                issues.append(f"{call_id}: cannot inspect stored fields")
                continue
            content = body["text"]
            if len(content) > _MAX_BODY_CHARS:
                issues.append(f"{call_id}: analysis capped")
                if media_type == "text/html":
                    continue
                content = content[:_MAX_BODY_CHARS]
            if media_type == "text/html":
                parser = _Scripts(base_url)
                try:
                    parser.feed(content)
                    parser.close()
                except ValueError:
                    issues.append(f"{call_id}: HTML parse failed")
                    continue
                if parser.changed_base:
                    issues.append(f"{call_id}: document base changed")
                    continue
                scripts.extend(
                    (call_id, script, base_url, "inline_script") for script in parser.inline
                )
                if parser.refs_capped:
                    refs_capped = True
                    issues.append(f"{call_id}: script references capped")
                if parser.inline_capped:
                    issues.append(f"{call_id}: inline scripts capped")
                for url in parser.refs:
                    display_url = _split_target(url)[0]
                    script_refs.setdefault(display_url, [])
                    if call_id not in script_refs[display_url]:
                        script_refs[display_url].append(call_id)
                    script_pages.setdefault(url, [])
                    if (base_url, call_id) not in script_pages[url]:
                        script_pages[url].append((base_url, call_id))
            else:
                records_by_method[call_id] = (record.get("request") or {}).get("method")
                scripts.append((call_id, content, base_url, "script_response"))
        for call_id, script, base_url, source in scripts:
            if len(script) > _MAX_BODY_CHARS:
                issues.append(f"{call_id}: inline script analysis capped")
                script = script[:_MAX_BODY_CHARS]
            if source == "inline_script":
                document_contexts: list[tuple[str | None, str | None]] = [(base_url, None)]
            else:
                script_target = base_url if records_by_method.get(call_id) == "GET" else None
                document_contexts = (
                    script_pages.get(script_target, [(None, None)])
                    if script_target
                    else [(None, None)]
                )
            for document_url, page_call_id in document_contexts:
                for method, url, location, name in _js_candidates(script, base_url, document_url):
                    if (
                        not _SAFE_PARAMETER.fullmatch(name)
                        or _SENSITIVE.search(name)
                        or is_sensitive_name(name)
                        or any(secret in name or secret in unquote(url) for secret in secrets)
                    ):
                        skipped_sensitive += 1
                        continue
                    key = (method, url, location, name)
                    item = candidates.setdefault(
                        key,
                        {
                            "method": method,
                            "url": url,
                            "location": location,
                            "parameter": name,
                            "observed_in": [],
                            "evidence_call_ids": [],
                            "requires_approval": method not in {"GET", "HEAD", "OPTIONS"},
                        },
                    )
                    if source not in item["observed_in"]:
                        item["observed_in"].append(source)
                    if call_id not in item["evidence_call_ids"]:
                        item["evidence_call_ids"].append(call_id)
                    if page_call_id and page_call_id not in item["evidence_call_ids"]:
                        item["evidence_call_ids"].append(page_call_id)

        all_candidates = list(candidates.values())
        refs = [
            {"url": url, "evidence_call_ids": call_ids}
            for url, call_ids in script_refs.items()
            if not any(secret in unquote(url) for secret in secrets)
        ]
        return ToolOutput(
            json.dumps(
                {
                    "source_kind": "stored_http_transactions",
                    "analysis_status": "partial" if issues else "completed",
                    "input_call_ids": ids,
                    "candidate_count": len(all_candidates),
                    "candidates": all_candidates[:candidate_limit],
                    "candidate_list_capped": len(all_candidates) > candidate_limit,
                    "script_references": refs[:_MAX_SCRIPT_REFS],
                    "script_references_capped": refs_capped or len(refs) > _MAX_SCRIPT_REFS,
                    "skipped_sensitive_inputs": skipped_sensitive,
                    "issues": issues,
                    "xss_verdict": "REVIEW",
                    "interpretation": (
                        "Static JS input leads only; no source-to-sink or execution proof"
                    ),
                },
                ensure_ascii=False,
            )
        )

    return ToolSpec(
        name="xss_js_discover_inputs",
        description=load_prompt("tools/xss_js_discover_inputs/description.md"),
        parameters={
            "type": "object",
            "properties": {
                "response_call_ids": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1},
                    "minItems": 1,
                    "maxItems": 10,
                    "uniqueItems": True,
                }
            },
            "required": ["response_call_ids"],
            "additionalProperties": False,
        },
        handler=handler,
    )
