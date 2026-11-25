"""저장된 HTML 응답에서 무해한 마커의 반사 위치만 분류한다.

이 Tool은 요청을 보내거나 payload를 만들지 않는다. HTML 문맥은 후보 정보이며
실제 DOM 및 스크립트 실행 판정으로 사용하지 않는다.
"""

from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from typing import Any

from base_harness.prompts import load_prompt
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

_SAFE_NAME = re.compile(r"[a-zA-Z0-9:-]{1,40}\Z")
_MIME_PART = r"[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,126}"
_MEDIA_TYPE = re.compile(rf"{_MIME_PART}/{_MIME_PART}")
_VOID = frozenset(
    [
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    ]
)
_TAG_PREFIX = re.compile(r"<[^\s/>]+")
_RAW_ATTRIBUTE = re.compile(
    r"""\s+([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?"""
)
_MAX_GROUPS = 20


def _name(value: str) -> str:
    return value if _SAFE_NAME.fullmatch(value) else "other"


class _ReflectionParser(HTMLParser):
    def __init__(self, marker: str) -> None:
        super().__init__(convert_charrefs=False)
        self.marker = marker
        self.stack: list[str] = []
        self.open_counts: dict[str, int] = {}
        self.normalization_uncertain = False
        self.groups: dict[tuple[str, str, str], int] = {}

    def _record(self, value: str | None, kind: str, tag: str = "", attribute: str = "") -> None:
        if value is None:
            return
        count = value.count(self.marker)
        if count:
            key = (kind, _name(tag) if tag else "", _name(attribute) if attribute else "")
            self.groups[key] = self.groups.get(key, 0) + count

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_startendtag(tag, attrs)
        if tag not in _VOID:
            self.stack.append(tag)
            self.open_counts[tag] = self.open_counts.get(tag, 0) + 1

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        # HTMLParser decodes attribute values even with convert_charrefs=False.
        raw_tag = self.get_starttag_text()
        if "&" in raw_tag and any(value and self.marker in value for _, value in attrs):
            prefix = _TAG_PREFIX.match(raw_tag)
            pos = prefix.end() if prefix else 0
            for attribute, value in attrs:
                match = _RAW_ATTRIBUTE.match(raw_tag, pos)
                if not match or match[1].lower() != attribute:
                    self.normalization_uncertain = True
                    break
                raw_value = match[2] or match[3] or match[4] or ""
                if raw_value.count(self.marker) != (value or "").count(self.marker):
                    self.normalization_uncertain = True
                    break
                pos = match.end()
            if raw_tag[pos:].strip() not in {">", "/>"}:
                self.normalization_uncertain = True
        for attribute, value in attrs:
            self._record(value, "attribute_value", tag, attribute)

    def handle_endtag(self, tag: str) -> None:
        if tag in self.open_counts:
            while self.stack:
                popped = self.stack.pop()
                self.open_counts[popped] -= 1
                if not self.open_counts[popped]:
                    del self.open_counts[popped]
                if popped == tag:
                    break

    def handle_data(self, data: str) -> None:
        raw_tag = ""
        if "script" in self.open_counts:
            kind = "script_text"
        elif "style" in self.open_counts:
            kind = "style_text"
        elif "textarea" in self.open_counts or "title" in self.open_counts:
            kind = "raw_text"
            raw_tag = next(
                (tag for tag in reversed(self.stack) if tag in {"textarea", "title"}), ""
            )
        else:
            kind = "html_text"
        self._record(data, kind, raw_tag)

    def handle_comment(self, data: str) -> None:
        self._record(data, "comment")


def _media_type(response: dict[str, Any]) -> str:
    for item in response.get("headers") or []:
        if item.get("name", "").lower() == "content-type":
            value = item.get("value")
            if not isinstance(value, str):
                return ""
            media_type = value.split(";", 1)[0].strip(" \t")
            return media_type.lower() if _MEDIA_TYPE.fullmatch(media_type) else ""
    return ""


def xss_reflection_context_tool(store: TransactionStore) -> ToolSpec:
    """성공한 동일 실행 HTTP 응답에서 HTML 반사 문맥을 반환하는 ToolSpec."""

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        call_id = arguments["response_call_id"]
        marker = arguments["marker"]
        if call_id not in context.evidence_ids:
            return ToolOutput("Use a successful HTTP call from this run only", is_error=True)
        record = store.get(context.run_id, call_id)
        if record is None:
            return ToolOutput("HTTP response not found in this run", is_error=True)

        response = record.get("response") or {}
        body = response.get("body") or {}
        media_type = _media_type(response)
        status = "analyzed"
        reason = "HTML_RESPONSE_ANALYZED"
        contexts: list[dict[str, Any]] = []
        raw_occurrences = 0
        classified_occurrences = 0
        group_count = 0
        if (
            not isinstance(response.get("status"), int)
            or not 200 <= response["status"] < 300
            or body.get("state") != "captured"
            or body.get("truncated") is not False
            or not isinstance(body.get("text"), str)
            or (record.get("execution") or {}).get("error")
            or (record.get("execution") or {}).get("timeout")
        ):
            status, reason = "incomplete", "HTTP_RESPONSE_INCOMPLETE"
        elif media_type != "text/html":
            status, reason = "unsupported", "NOT_HTML_RESPONSE"
        else:
            html = body["text"]
            raw_occurrences = html.count(marker)
            parser = _ReflectionParser(marker)
            try:
                parser.feed(html)
                parser.close()
            except ValueError:
                status, reason = "incomplete", "HTML_PARSE_FAILED"
            else:
                classified_occurrences = sum(parser.groups.values())
                group_count = len(parser.groups)
                contexts = [
                    {"context": kind, "tag": tag, "attribute": attribute, "count": count}
                    for (kind, tag, attribute), count in list(parser.groups.items())[:_MAX_GROUPS]
                ]
                if parser.normalization_uncertain or classified_occurrences > raw_occurrences:
                    status, reason = "ambiguous", "PARSER_NORMALIZATION_MISMATCH"
                    contexts = []
                elif raw_occurrences == 0:
                    status, reason = "not_reflected", "MARKER_NOT_IN_HTML"
                elif classified_occurrences == 0:
                    status, reason = "unclassified", "MARKER_CONTEXT_UNCLASSIFIED"
                elif classified_occurrences < raw_occurrences:
                    status, reason = "partial", "SOME_CONTEXTS_UNCLASSIFIED"

        return ToolOutput(
            json.dumps(
                {
                    "source_kind": "stored_http_transaction",
                    "response_call_id": call_id,
                    "analysis_status": status,
                    "reason_code": reason,
                    "media_type": media_type,
                    "raw_occurrences": raw_occurrences,
                    "classified_occurrences": classified_occurrences,
                    "unclassified_occurrences": max(raw_occurrences - classified_occurrences, 0),
                    "contexts": contexts,
                    "context_groups_limited": group_count > _MAX_GROUPS,
                    "xss_verdict": "REVIEW",
                    "interpretation": (
                        "Reflection context only; no browser execution or safe rendering verdict"
                    ),
                },
                ensure_ascii=False,
            )
        )

    return ToolSpec(
        name="xss_reflection_context",
        description=load_prompt("tools/xss_reflection_context/verdict.md"),
        parameters={
            "type": "object",
            "properties": {
                "response_call_id": {"type": "string", "minLength": 1},
                "marker": {
                    "type": "string",
                    "pattern": "^[A-Za-z0-9_-]{8,80}$",
                    "description": "Unique harmless ASCII marker observed in the stored response",
                },
            },
            "required": ["response_call_id", "marker"],
            "additionalProperties": False,
        },
        handler=handler,
    )
