"""Classify a benign reflection calibration without retaining response text.

This is a selection hint, never a vulnerability verdict.  A server may decode
or transform an input again in another context, so encoded characters do not
prove that a surface is safe.  The caller supplies a complete same-run HTML
response for the exact calibration input returned by ``make_calibration``.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

_MARKER = re.compile(r"[A-Za-z0-9_-]{8,80}\Z")
_CHARACTERS: tuple[tuple[str, str], ...] = (
    ("lt", "<"),
    ("gt", ">"),
    ("double_quote", '"'),
    ("single_quote", "'"),
    ("ampersand", "&"),
    ("slash", "/"),
    ("space", " "),
    ("tab", "\t"),
    ("equals", "="),
    ("backtick", "`"),
)
_CASE_SAMPLE = "mIxEd"
_MAX_RESPONSE_CHARS = 2_000_000
_MAX_REFLECTIONS = 4
_MAX_TRANSFORM_CHARS = 32
_PROBE_ID = re.compile(r"__xss_probe_[A-Za-z0-9_]{12,48}\b")


def _anchor(marker: str, index: int) -> str:
    return f"{marker}Q{index:02d}Q"


def make_calibration(marker: str) -> str:
    """Build one inert, uniquely delimited input for an already scoped GET."""
    if not isinstance(marker, str) or _MARKER.fullmatch(marker) is None:
        raise ValueError("invalid calibration marker")
    fields = [value for _, value in _CHARACTERS] + [_CASE_SAMPLE]
    return "".join(_anchor(marker, index) + value for index, value in enumerate(fields)) + _anchor(
        marker, len(fields)
    )


def _classify(observed: str, expected: str) -> str:
    if observed == expected:
        return "preserved"
    if not observed:
        return "removed"
    if expected == _CASE_SAMPLE:
        if observed == expected.lower():
            return "lowercased"
        if observed == expected.upper():
            return "uppercased"
        return "changed"
    if html.unescape(observed) == expected:
        return "html_entity"
    if html.unescape(html.unescape(observed)) == expected:
        return "double_html_entity"
    if unquote(observed) == expected:
        return "percent_encoded"
    codepoint = ord(expected)
    if observed.lower() in {f"\\x{codepoint:02x}", f"\\u{codepoint:04x}"}:
        return "javascript_escape"
    if expected == "\t" and observed == " ":
        return "space_normalized"
    return "changed"


def _one_profile(response_html: str, marker: str, start: int) -> dict[str, str] | None:
    """Parse a contiguous copy; return no untrusted HTML or payload bytes."""
    fields = [name for name, _ in _CHARACTERS] + ["case"]
    expected = [value for _, value in _CHARACTERS] + [_CASE_SAMPLE]
    output: dict[str, str] = {}
    cursor = start
    for index, (name, character) in enumerate(zip(fields, expected, strict=True)):
        opening = _anchor(marker, index)
        closing = _anchor(marker, index + 1)
        if not response_html.startswith(opening, cursor):
            return None
        value_start = cursor + len(opening)
        next_start = response_html.find(closing, value_start, value_start + 128)
        if next_start < 0 or next_start - value_start > _MAX_TRANSFORM_CHARS:
            return None
        output[name] = _classify(response_html[value_start:next_start], character)
        cursor = next_start
    return output


def profile_filter_response(
    *, marker: str, calibration: str, response_html: str | None, response_complete: bool
) -> dict[str, Any]:
    """Report observed character transformations from a complete HTML reply.

    The output has a fixed vocabulary and never contains the calibration value,
    response body, reflected text, URL, or credentials.  Multiple reflections
    are usable only when all copies have the same transformation profile.
    """
    if calibration != make_calibration(marker):
        raise ValueError("calibration input does not match the marker")
    if (
        type(response_complete) is not bool
        or not response_complete
        or not isinstance(response_html, str)
        or len(response_html) > _MAX_RESPONSE_CHARS
    ):
        return {"status": "INCOMPLETE", "reason_code": "XSS_FILTER_RESPONSE_INCOMPLETE"}
    first = _anchor(marker, 0)
    starts = [match.start() for match in re.finditer(re.escape(first), response_html)]
    if not starts:
        return {"status": "NOT_REFLECTED", "reason_code": "XSS_FILTER_CALIBRATION_NOT_REFLECTED"}
    if len(starts) > _MAX_REFLECTIONS:
        return {"status": "AMBIGUOUS", "reason_code": "XSS_FILTER_TOO_MANY_REFLECTIONS"}
    profiles = [_one_profile(response_html, marker, start) for start in starts]
    if any(item is None for item in profiles):
        return {"status": "INCOMPLETE", "reason_code": "XSS_FILTER_REFLECTION_INCOMPLETE"}
    assert profiles[0] is not None
    if any(item != profiles[0] for item in profiles[1:]):
        return {
            "status": "MIXED",
            "reason_code": "XSS_FILTER_MIXED_REFLECTIONS",
            "reflection_count": len(profiles),
        }
    return {
        "status": "OBSERVED",
        "reason_code": "XSS_FILTER_TRANSFORMATIONS_OBSERVED",
        "reflection_count": len(profiles),
        "transformations": profiles[0],
    }


def classify_probe_response(
    *, payload: str, response_html: str | None, response_complete: bool
) -> dict[str, Any]:
    """Give bounded, non-verdict feedback for one already sent execution probe.

    The fingerprint only compares nearby reflected source after replacing the
    unique probe identifier.  It is not a DOM fingerprint or an execution
    observation, and a possible stripped tag is only a selection hint.
    """
    if (
        type(response_complete) is not bool
        or not response_complete
        or not isinstance(response_html, str)
        or len(response_html) > _MAX_RESPONSE_CHARS
        or not isinstance(payload, str)
        or len(payload) > 1024
    ):
        return {"status": "UNKNOWN", "reason_code": "XSS_PROBE_RESPONSE_INCOMPLETE"}
    probe_ids = set(_PROBE_ID.findall(payload))
    if len(probe_ids) != 1:
        return {"status": "UNKNOWN", "reason_code": "XSS_PROBE_ID_AMBIGUOUS"}
    probe_id = next(iter(probe_ids))
    matches = list(re.finditer(re.escape(probe_id), response_html))
    if not matches:
        return {"status": "UNKNOWN", "reason_code": "XSS_PROBE_SIGNAL_NOT_REFLECTED"}
    if len(matches) > _MAX_REFLECTIONS:
        return {"status": "UNKNOWN", "reason_code": "XSS_PROBE_REFLECTION_AMBIGUOUS"}

    exact = payload in response_html
    escaped = not exact and payload in html.unescape(response_html)
    local = [
        response_html[max(0, match.start() - 256) : min(len(response_html), match.end() + 256)]
        for match in matches
    ]
    normalized = "\x1f".join(
        _PROBE_ID.sub("__xss_probe_ID", part) for part in local
    )
    fingerprint = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]
    tag_match = re.search(r"<([a-z][a-z0-9]*)\b", payload, flags=re.IGNORECASE)
    tag_stripped_possible = False
    if tag_match and not exact and not escaped:
        tag = re.escape(tag_match.group(1))
        tag_seen = re.compile(rf"(?:<|&lt;)\s*{tag}\b", flags=re.IGNORECASE)
        tag_stripped_possible = all(tag_seen.search(part) is None for part in local)
    return {
        "status": "OBSERVED",
        "reason_code": "XSS_PROBE_REFLECTION_PROFILED",
        "reflection_count": len(matches),
        "exact_reflection": exact,
        "html_escaped_reflection": escaped,
        "tag_stripped_possible": tag_stripped_possible,
        "fingerprint": fingerprint,
    }


def _probe_input(url: str, probe_id: str, parameter: str) -> tuple[str, str] | None:
    """Find exactly one selected GET input carrying this unique probe ID."""
    try:
        parts = urlsplit(url)
        fragment_path, separator, fragment_query = parts.fragment.partition("?")
        del fragment_path
        locations = [("query", parts.query)]
        if separator:
            locations.append(("fragment_query", fragment_query))
        found: list[tuple[str, str]] = []
        for location, query in locations:
            for name, value in parse_qsl(query, keep_blank_values=True):
                if probe_id in value:
                    if name != parameter or value.count(probe_id) != 1:
                        return None
                    found.append((location, value))
        return found[0] if len(found) == 1 else None
    except ValueError:
        return None


def _complete_html_record(record: dict[str, Any]) -> tuple[bool, str | None]:
    response = record.get("response") or {}
    body = response.get("body") or {}
    headers = response.get("headers") or []
    media_type = ""
    if isinstance(headers, list):
        for item in headers:
            if isinstance(item, dict) and str(item.get("name", "")).lower() == "content-type":
                media_type = str(item.get("value", "")).split(";", 1)[0].strip().lower()
                break
    complete = (
        (record.get("request") or {}).get("method") == "GET"
        and type(response.get("status")) is int
        and 200 <= response["status"] < 300
        and media_type == "text/html"
        and body.get("state") == "captured"
        and body.get("truncated") is False
        and isinstance(body.get("text"), str)
        and not (record.get("execution") or {}).get("error")
        and not (record.get("execution") or {}).get("timeout")
    )
    return complete, body.get("text") if isinstance(body.get("text"), str) else None


def xss_probe_feedback_tool(store: TransactionStore) -> ToolSpec:
    """Classify only an evidence-linked GET response; never return its body."""

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        call_id = arguments["probe_call_id"]
        probe_id = arguments["probe_id"]
        parameter = arguments["parameter"]
        if (
            call_id not in context.evidence_ids
            or _PROBE_ID.fullmatch(probe_id) is None
            or re.fullmatch(r"[A-Za-z0-9_.:-]{1,80}", parameter) is None
        ):
            return ToolOutput("Same-run GET probe evidence is required", is_error=True)
        record = store.get(context.run_id, call_id)
        if record is None:
            return ToolOutput("Same-run GET probe evidence is required", is_error=True)
        request = record.get("request") or {}
        url = request.get("url")
        found = _probe_input(url, probe_id, parameter) if isinstance(url, str) else None
        if request.get("method") != "GET" or found is None:
            return ToolOutput("One exact probe parameter is required", is_error=True)
        location, payload = found
        complete, response_html = _complete_html_record(record)
        result = classify_probe_response(
            payload=payload, response_html=response_html, response_complete=complete
        )
        return ToolOutput(
            json.dumps(
                {
                    "probe_call_id": call_id,
                    "input_location": location,
                    **result,
                    "xss_verdict": "REVIEW",
                    "interpretation": (
                        "HTTP transformation hint only; browser execution remains separate"
                    ),
                }
            )
        )

    return ToolSpec(
        name="xss_probe_feedback",
        description=(
            "Read-only same-run GET response transformation hint for one XSS execution probe. "
            "Returns bounded classifications and a local fingerprint, "
            "not HTML, input, or a verdict."
        ),
        parameters={
            "type": "object",
            "properties": {
                "probe_call_id": {"type": "string", "minLength": 1},
                "probe_id": {
                    "type": "string",
                    "pattern": "^__xss_probe_[A-Za-z0-9_]{12,48}$",
                },
                "parameter": {"type": "string", "minLength": 1},
            },
            "required": ["probe_call_id", "probe_id", "parameter"],
            "additionalProperties": False,
        },
        handler=handler,
    )
