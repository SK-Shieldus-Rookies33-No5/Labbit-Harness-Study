"""Build one bounded XSS probe from a same-worker benign marker response.

Planning is read-only. The caller must execute the returned request through the
normal HTTP Tool and then collect browser evidence before asking a verifier for
a verdict. The operator declares repeat-safe GET targets and permitted POST
surfaces; a POST write still requires a separate exact-request approval.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qsl, quote, quote_plus, unquote_plus, urlsplit, urlunsplit
from uuid import uuid4

from base_harness.redaction import is_sensitive_name
from base_harness.tools.transactions import TransactionStore
from base_harness.types import CompactionPolicy, ToolContext, ToolOutput, ToolSpec

from ..common.multipart_form import (
    multipart_boundary,
    parse_multipart,
    replace_text_field,
    text_fields_only,
)
from .filter_profile import make_calibration, profile_filter_response
from .payload_portfolio import MAX_EXPANDED_PROBES, candidate_templates
from .xss_context import xss_reflection_context_tool
from .xss_raw_text import candidate_raw_text_templates

_MARKER = re.compile(r"[A-Za-z0-9_-]{8,80}\Z")
_MARKER_PREFIX = re.compile(r"[A-Za-z0-9_-]{0,32}\Z")
_NAME = re.compile(r"[A-Za-z0-9_.:-]{1,80}\Z")
_STORED_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,79}\Z")
_DATA_ATTRIBUTE = re.compile(r"data-[a-z0-9:-]{1,30}\Z")
_INERT_DATA_TAGS = frozenset({"article", "div", "main", "p", "section", "span"})
_SOURCE = "internal:benign-browser-variable-probe-v1"
_POST_BODY_LIMIT = 16_384
_POST_MEDIA_TYPES = {
    "form_body": "application/x-www-form-urlencoded",
    "json_body": "application/json",
}
# A stored write may also be a multipart form (title/body plus an optional attachment).
# Reflected POST probes stay form/JSON only: their browser replay has no multipart contract.
_MULTIPART_LOCATION = "multipart_body"
# What the schema admits for stored_write_content_type; the handler reads it strictly.
# Quoted, a boundary may use any RFC 2046 bchars; unquoted it is an RFC 2045 token, so
# none of the tspecials ( ) , / : = ? (a server may end the boundary at one of them).
_MULTIPART_CONTENT_TYPE_PATTERN = (
    "^multipart/form-data; ?boundary=(\"[0-9A-Za-z'()+_,./:=?-]{1,70}\""
    "|[0-9A-Za-z'+_.-]{1,70})$"
)


def _target(url: str) -> str | None:
    """Canonical origin and path, without query or fragment."""
    try:
        parts = urlsplit(url)
        if (
            parts.scheme not in {"http", "https"}
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
        ):
            return None
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return None
    host = parts.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    return f"{parts.scheme}://{host}:{port}{parts.path or '/'}"


def _replace_marker(
    url: str, parameter: str, marker: str, payload: str, *,
    marker_prefix: str = "", plus_space: bool = False,
) -> str | None:
    """Replace the one marked query value while preserving other raw fields."""
    parts = urlsplit(url)
    query = _replace_query_value(
        parts.query, parameter, marker, payload,
        marker_prefix=marker_prefix, plus_space=plus_space,
    )
    if query is None:
        return None
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def _replace_query_value(
    query: str, parameter: str, marker: str, payload: str, *,
    marker_prefix: str = "", plus_space: bool = False,
) -> str | None:
    fields = query.split("&") if query else []
    matches: list[int] = []
    for index, field in enumerate(fields):
        raw_name, _, raw_value = field.partition("=")
        if unquote_plus(raw_name) == parameter:
            if unquote_plus(raw_value) != marker_prefix + marker:
                return None
            matches.append(index)
        elif marker in unquote_plus(raw_value):
            return None
    if len(matches) != 1:
        return None
    raw_name, _, _ = fields[matches[0]].partition("=")
    fields[matches[0]] = raw_name + "=" + (
        quote_plus(payload, safe="") if plus_space else quote(payload, safe="")
    )
    return "&".join(fields)


def _replace_body_value(
    body: str, location: str, parameter: str, marker: str, payload: str, *,
    marker_prefix: str = "",
) -> str | None:
    """Replace exactly one marked top-level POST field, preserving all other bytes.

    JSON is intentionally limited to a top-level string property whose literal
    token occurs once. Nested paths, duplicate keys and parser-dependent JSON
    encodings need a different, explicitly reviewed request contract.
    """
    if (
        not isinstance(body, str)
        or len(body) > _POST_BODY_LIMIT
        or is_sensitive_name(parameter)
    ):
        return None
    if location == "form_body":
        if any(marker in unquote_plus(field.partition("=")[0]) for field in body.split("&")):
            return None
        return _replace_query_value(
            body, parameter, marker, payload, marker_prefix=marker_prefix,
            plus_space=True,
        )
    if location != "json_body":
        return None

    def no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    try:
        document = json.loads(body, object_pairs_hook=no_duplicate_keys)
    except (ValueError, TypeError):
        return None
    if not isinstance(document, dict) or document.get(parameter) != marker_prefix + marker:
        return None
    original_token = json.dumps(marker_prefix + marker, ensure_ascii=False)
    if body.count(original_token) != 1 or body.count(marker) != 1:
        return None
    return body.replace(original_token, json.dumps(payload, ensure_ascii=False), 1)


def _multipart_marker_field(
    body: Any, content_type: Any, parameter: str, marker: str,
) -> str:
    """Why a multipart stored write template cannot be planned, or "" when it can.

    "invalid": no valid boundary, or the body is not a complete, strictly framed form
    (a missing closing delimiter means it was cut short) or a part header is malformed.
    "file_part": any part, the named one or a sibling, is a file upload or a non-text part,
    which is never resent. "mismatch": the marker is not the whole value of exactly one text field
    named `parameter`, or it also occurs elsewhere (another field, a file, a filename or
    a header)."""
    boundary = multipart_boundary(content_type)
    parts = (
        parse_multipart(body, boundary)
        if boundary is not None and isinstance(body, str) and len(body) <= _POST_BODY_LIMIT
        else None
    )
    if parts is None or not isinstance(body, str):
        return "invalid"
    if not text_fields_only(parts):
        return "file_part"
    if (
        is_sensitive_name(parameter)
        or body.count(marker) != 1
        or replace_text_field(body, content_type, parameter, marker, marker) is None
    ):
        return "mismatch"
    return ""


def _sensitive_body_field(body: str, location: str, content_type: str = "") -> bool:
    """Stored write plans cannot display caller-provided credential fields."""
    if location == _MULTIPART_LOCATION:
        boundary = multipart_boundary(content_type)
        parts = parse_multipart(body, boundary) if boundary is not None else None
        return parts is None or any(
            is_sensitive_name(part.name)
            or (part.filename is not None and is_sensitive_name(part.filename))
            for part in parts
        )
    if location == "form_body":
        return any(is_sensitive_name(name) for name, _ in parse_qsl(
            body, keep_blank_values=True
        ))
    if location == "json_body":
        try:
            document = json.loads(body)
        except (ValueError, TypeError):
            return True
        def contains_secret(value: Any) -> bool:
            if isinstance(value, dict):
                return any(
                    is_sensitive_name(name) or contains_secret(item)
                    for name, item in value.items()
                )
            if isinstance(value, list):
                return any(contains_secret(item) for item in value)
            return False
        return contains_secret(document)
    return True


def _post_body_contract(
    request: dict[str, Any], location: str,
) -> tuple[str, str] | None:
    """Return captured body and media type only for an unambiguous POST shape."""
    body = request.get("body") or {}
    headers = request.get("headers") or []
    if (
        not isinstance(body, dict)
        or body.get("state") != "captured"
        or body.get("truncated") is not False
        or not isinstance(body.get("text"), str)
        or len(body["text"]) > _POST_BODY_LIMIT
        or not isinstance(headers, list)
    ):
        return None
    media_types = [
        str(item.get("value", "")).split(";", 1)[0].strip().lower()
        for item in headers
        if isinstance(item, dict) and str(item.get("name", "")).lower() == "content-type"
    ]
    if len(media_types) != 1 or media_types[0] != _POST_MEDIA_TYPES.get(location):
        return None
    return body["text"], media_types[0]


def _replace_fragment_marker(url: str, parameter: str, marker: str, payload: str) -> str | None:
    """Change only a fragment-query value; HTTP's network URL stays identical."""
    parts = urlsplit(url)
    fragment_path, separator, fragment_query = parts.fragment.partition("?")
    if not separator or marker in unquote_plus(parts.path + parts.query + fragment_path):
        return None
    query = _replace_query_value(fragment_query, parameter, marker, payload)
    if query is None:
        return None
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, parts.query, fragment_path + "?" + query)
    )


def _quoted_reflected_attribute(
    html: str,
    marker: str,
    reflection: dict[str, Any],
    analysis: dict[str, Any],
    *,
    total_occurrences: int = 1,
) -> str | None:
    """Return a quote for one exact marker in a supported passive attribute.

    The parser's context must agree with one simple raw start tag. Only inert
    data-* attributes and an input's whole quoted value are supported; script,
    URL, event-handler, partial and unquoted contexts remain out of scope.
    """
    tag, attribute = reflection.get("tag"), reflection.get("attribute")
    supported = (
        tag in _INERT_DATA_TAGS
        and isinstance(attribute, str)
        and _DATA_ATTRIBUTE.fullmatch(attribute) is not None
    ) or (tag == "input" and attribute == "value")
    if (
        not supported
        or reflection.get("count") != 1
        or analysis.get("raw_occurrences") != total_occurrences
        or analysis.get("classified_occurrences") != total_occurrences
    ):
        return None
    start_tag = re.compile(
        rf"<{re.escape(tag)}(?=[\s/>])[^<>]*?\s"
        rf"{re.escape(attribute)}\s*=\s*(?P<quote>['\"])"
        rf"{re.escape(marker)}(?P=quote)[^<>]*>",
        flags=re.IGNORECASE,
    )
    matches = list(start_tag.finditer(html))
    if len(matches) != 1:
        return None
    if tag == "input" and len(re.findall(r"\svalue\s*=", matches[0].group(), re.IGNORECASE)) != 1:
        return None
    return matches[0].group("quote")


def _dual_text_input_reflection(analysis: dict[str, Any]) -> dict[str, Any] | None:
    """Recognize exactly one HTML text and one input value marker occurrence."""
    if analysis.get("raw_occurrences") != 2 or analysis.get("classified_occurrences") != 2:
        return None
    contexts = analysis.get("contexts")
    if not isinstance(contexts, list) or len(contexts) != 2:
        return None
    text = [
        item for item in contexts
        if item.get("context") == "html_text"
        and item.get("count") == 1
        and item.get("tag") == ""
        and item.get("attribute") == ""
    ]
    inputs = [
        item for item in contexts
        if item.get("context") == "attribute_value"
        and item.get("tag") == "input"
        and item.get("attribute") == "value"
        and item.get("count") == 1
    ]
    return inputs[0] if len(text) == len(inputs) == 1 else None


def _style_text_close_probe(probe_id: str) -> str:
    """One fixed, local-effect HTML parser breakout from a style element."""
    return (
        '</style><img src="data:image/png;base64,AA" '
        f'onerror="window.{probe_id}=1"><style>'
    )


def _simple_script_function_string(
    html: str,
    marker: str,
    marker_prefix: str,
    reflection: dict[str, Any],
    analysis: dict[str, Any],
) -> bool:
    """Accept one literal at the end of a flat, top-level function body.

    The generated probe closes that function and opens a harmless replacement
    function. A nested block, escape, comment, or uncertain script tag could
    change how the suffix is parsed, so those cases require manual review.
    """
    if (
        reflection.get("context") != "script_text"
        or reflection.get("tag") != ""
        or reflection.get("attribute") != ""
        or reflection.get("count") != 1
        or analysis.get("raw_occurrences") != 1
        or analysis.get("classified_occurrences") != 1
    ):
        return False
    scripts = re.findall(
        r"<script\b(?P<attributes>[^<>]*)>(?P<code>.*?)</script\s*>",
        html,
        flags=re.IGNORECASE | re.DOTALL,
    )
    containing = [(attributes, code) for attributes, code in scripts if marker in code]
    if len(containing) != 1:
        return False
    attributes, code = containing[0]
    if not re.fullmatch(
        r"\s*(?:type\s*=\s*['\"](?:text|application)/javascript['\"])?\s*",
        attributes,
        flags=re.IGNORECASE,
    ):
        return False
    if code.count(marker) != 1 or any(
        token in code for token in ("//", "/*", "*/", "`", "\\", "<", ">")
    ):
        return False
    function = re.compile(
        r"\bfunction\s+[A-Za-z_$][A-Za-z0-9_$]*\s*"
        r"\(\s*(?:[A-Za-z_$][A-Za-z0-9_$]*\s*"
        r"(?:,\s*[A-Za-z_$][A-Za-z0-9_$]*\s*)*)?\)\s*"
        r"\{(?P<body>[^{}]*)\}",
        flags=re.DOTALL,
    )
    matches = [match for match in function.finditer(code) if marker in match.group("body")]
    if len(matches) != 1:
        return False
    match = matches[0]
    quote: str | None = None
    for char in code[: match.start()]:
        if char in {"'", '"'}:
            if quote is None:
                quote = char
            elif quote == char:
                quote = None
    if quote is not None:
        return False
    # Reject a function nested in another block, including another function.
    if code[: match.start()].count("{") != code[: match.start()].count("}"):
        return False
    body = match.group("body")
    simple_assignment = re.compile(
        r"\s*(?:(?:const|let|var)\s+)?[A-Za-z_$][A-Za-z0-9_$.]*\s*=\s*"
        r"(?:'[^'\\]*'\s*\+\s*)?"
        rf"'{re.escape(marker_prefix + marker)}'\s*;\s*\Z",
        flags=re.DOTALL,
    )
    return simple_assignment.fullmatch(body) is not None


def _simple_script_top_level_string(
    html: str,
    marker: str,
    marker_prefix: str,
    reflection: dict[str, Any],
    analysis: dict[str, Any],
) -> bool:
    """Accept a complete marker literal in the first top-level JS declaration.

    One fixed probe covers a raw quote and a weak quote-only backslash escape.
    A prefix, preceding statement, escape, or comment in the baseline makes
    that parse uncertain and remains for manual review.
    """
    if (
        marker_prefix
        or reflection.get("context") != "script_text"
        or reflection.get("tag") != ""
        or reflection.get("attribute") != ""
        or reflection.get("count") != 1
        or analysis.get("raw_occurrences") != 1
        or analysis.get("classified_occurrences") != 1
    ):
        return False
    scripts = re.findall(
        r"<script\b(?P<attributes>[^<>]*)>(?P<code>.*?)</script\s*>",
        html,
        flags=re.IGNORECASE | re.DOTALL,
    )
    containing = [(attributes, code) for attributes, code in scripts if marker in code]
    if len(containing) != 1:
        return False
    attributes, code = containing[0]
    if not re.fullmatch(
        r"\s*(?:type\s*=\s*['\"](?:text|application)/javascript['\"])?\s*",
        attributes,
        flags=re.IGNORECASE,
    ):
        return False
    if code.count(marker) != 1 or any(
        token in code for token in ("//", "/*", "*/", "`", "\\", "<")
    ):
        return False
    declaration = re.compile(
        r"\A\s*(?:const|let|var)[ \t]+[A-Za-z_$][A-Za-z0-9_$]*[ \t]*"
        rf"=[ \t]*'{re.escape(marker)}'[ \t]*;(?=\s|\Z)",
        flags=re.DOTALL,
    )
    return declaration.match(code) is not None


def _simple_script_function_numeric(
    html: str,
    marker: str,
    marker_prefix: str,
    reflection: dict[str, Any],
    analysis: dict[str, Any],
) -> bool:
    """Recognize one numeric expression at the end of a flat top-level function.

    A probe can close that function, run a local variable signal, and open an
    inert block that consumes the original semicolon and brace. Ambiguous JS
    syntax, multiple reflections, and nonnumeric record keys stay in REVIEW.
    """
    if (
        re.fullmatch(r"(?:0|[1-9][0-9]{0,11})", marker_prefix) is None
        or reflection.get("context") != "script_text"
        or reflection.get("tag") != ""
        or reflection.get("attribute") != ""
        or reflection.get("count") != 1
        or analysis.get("raw_occurrences") != 1
        or analysis.get("classified_occurrences") != 1
    ):
        return False
    scripts = re.findall(
        r"<script\b(?P<attributes>[^<>]*)>(?P<code>.*?)</script\s*>",
        html,
        flags=re.IGNORECASE | re.DOTALL,
    )
    containing = [(attributes, code) for attributes, code in scripts if marker in code]
    if len(containing) != 1:
        return False
    attributes, code = containing[0]
    if not re.fullmatch(
        r"\s*(?:type\s*=\s*['\"](?:text|application)/javascript['\"])?\s*",
        attributes,
        flags=re.IGNORECASE,
    ):
        return False
    if code.count(marker) != 1 or any(
        token in code for token in ("//", "/*", "*/", "`", "\\", "<", ">")
    ):
        return False
    function = re.compile(
        r"\bfunction\s+[A-Za-z_$][A-Za-z0-9_$]*\s*"
        r"\(\s*(?:[A-Za-z_$][A-Za-z0-9_$]*\s*"
        r"(?:,\s*[A-Za-z_$][A-Za-z0-9_$]*\s*)*)?\)\s*"
        r"\{(?P<body>[^{}]*)\}",
        flags=re.DOTALL,
    )
    matches = [match for match in function.finditer(code) if marker in match.group("body")]
    if len(matches) != 1:
        return False
    match = matches[0]
    quote: str | None = None
    for char in code[: match.start()]:
        if char in {"'", '"'}:
            if quote is None:
                quote = char
            elif quote == char:
                quote = None
    if quote is not None or (
        code[: match.start()].count("{") != code[: match.start()].count("}")
    ):
        return False
    assignment = re.compile(
        r"\s*(?:(?:const|let|var)\s+)?[A-Za-z_$][A-Za-z0-9_$.]*\s*=\s*"
        r"(?:'[^'\\]*'\s*\+\s*)?"
        rf"{re.escape(marker_prefix + marker)}\s*;\s*\Z",
        flags=re.DOTALL,
    )
    return assignment.fullmatch(match.group("body")) is not None


def _unambiguous_stored_path(url: str) -> bool:
    """Use only plain absolute paths for a possible state-changing GET."""
    try:
        parts = urlsplit(url)
        path = parts.path or "/"
        return (
            _target(url) is not None
            and "#" not in url
            and path.startswith("/")
            and not path.startswith("//")
            and not any(char in path for char in "%\\")
            and not any(ord(char) <= 32 or ord(char) == 127 for char in path)
            and not any(segment in {".", ".."} for segment in path.split("/"))
        )
    except ValueError:
        return False


def _filter_profile(
    store: TransactionStore,
    context: ToolContext,
    arguments: dict[str, Any],
    *,
    marker_url: str,
    marker: str,
    marker_prefix: str,
    parameter: str,
    input_location: str,
    auth_context_id: str,
) -> dict[str, Any]:
    """Read one same-run inert calibration response without exposing its body."""
    call_id = arguments.get("calibration_call_id")
    if not isinstance(call_id, str):
        return {"status": "NOT_RUN"}
    if call_id not in context.evidence_ids:
        return {"status": "INCOMPLETE"}
    record = store.get(context.run_id, call_id)
    if not isinstance(record, dict):
        return {"status": "INCOMPLETE"}
    calibration = make_calibration(marker)
    replacement = marker_prefix + calibration
    expected_url = (
        _replace_fragment_marker(marker_url, parameter, marker, replacement)
        if input_location == "fragment_query"
        else _replace_marker(
            marker_url, parameter, marker, replacement, marker_prefix=marker_prefix
        )
    )
    expected_url_plus = (
        _replace_marker(
            marker_url, parameter, marker, replacement,
            marker_prefix=marker_prefix, plus_space=True,
        )
        if input_location == "query" else None
    )
    request = record.get("request") or {}
    if (
        expected_url is None
        or request.get("method") != "GET"
        or request.get("url") not in {expected_url, expected_url_plus}
        or request.get("auth_context_id", "") != auth_context_id
    ):
        return {"status": "INCOMPLETE"}
    response = record.get("response") or {}
    body = response.get("body") or {}
    headers = response.get("headers") or []
    html_media = any(
        isinstance(item, dict)
        and str(item.get("name", "")).lower() == "content-type"
        and str(item.get("value", "")).split(";", 1)[0].strip().lower() == "text/html"
        for item in headers
    )
    complete = (
        isinstance(response.get("status"), int)
        and 200 <= response["status"] < 300
        and body.get("state") == "captured"
        and body.get("truncated") is False
        and isinstance(body.get("text"), str)
        and html_media
        and not (record.get("execution") or {}).get("error")
        and not (record.get("execution") or {}).get("timeout")
    )
    return profile_filter_response(
        marker=marker,
        calibration=calibration,
        response_html=body.get("text") if complete else None,
        response_complete=complete,
    )


def _rank_portfolio_templates(
    context_kind: str, profile: dict[str, Any]
) -> tuple[Any, ...]:
    """Cover distinct families early, then favor variants related to measured encoding."""
    templates = candidate_templates(context_kind)
    transforms = profile.get("transformations") if profile.get("status") == "OBSERVED" else {}
    if not isinstance(transforms, dict):
        transforms = {}
    quote_changed = any(
        transforms.get(key, "preserved") != "preserved"
        for key in ("single_quote", "double_quote")
    )
    angle_changed = transforms.get("lt", "preserved") != "preserved"
    preferred_kinds = (
        {"tag_space", "tag_case", "tag_slash", "entity_handler"}
        if angle_changed else {"attr_quote", "attr_space", "event_alt"}
        if quote_changed else set()
    )
    # Keep one representative of each delivery family ahead of a long series
    # of minor spellings of the same element.
    family_seen: set[str] = set()
    ranked = []
    for template in templates:
        family = getattr(template, "family", template.tag)
        diversity = family in family_seen
        family_seen.add(family)
        rank = (diversity, getattr(template, "variant_kind", "") not in preferred_kinds)
        ranked.append((rank, template))
    return tuple(item for _, item in sorted(ranked, key=lambda pair: pair[0]))


def xss_probe_plan_tool(
    store: TransactionStore,
    *,
    repeat_safe_targets: tuple[str, ...] = (),
    stored_write_targets: tuple[str, ...] = (),
    stored_write_target_check: Callable[[str, str, str], bool] | None = None,
    linked_repeat_safe_target_check: Callable[[str], bool] | None = None,
    id_factory: Callable[[], str] = lambda: uuid4().hex,
) -> ToolSpec:
    """Plan bounded context-specific probes from trusted HTTP evidence, without sending them.

    Stored GET planning requires separate operator-declared write and
    repeat-safe read paths. An exact-URL Policy Guard approval is still needed
    before the mutating write Tool can run.
    """
    trusted_targets = {_target(url) for url in repeat_safe_targets}
    trusted_targets.discard(None)
    trusted_write_targets = {_target(url) for url in stored_write_targets}
    trusted_write_targets.discard(None)

    def review(code: str, *missing: str) -> ToolOutput:
        return ToolOutput(
            json.dumps(
                {
                    "plan_status": "REVIEW",
                    "reason_code": code,
                    "missing_evidence": list(missing),
                    "probes": [],
                    "xss_verdict": "REVIEW",
                },
                ensure_ascii=False,
            )
        )

    def stored_plan(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        write_url = arguments.get("stored_write_url")
        write_method = arguments.get("stored_write_method", "GET")
        if not isinstance(write_url, str):
            return review(
                "XSS_MODE_PLAN_NOT_IMPLEMENTED",
                "운영자가 지정한 저장형 쓰기 URL과 승인 대상·후속 조회 경로",
            )
        if write_method not in {"GET", "POST"}:
            return review("XSS_STORED_WRITE_METHOD_UNSUPPORTED", "GET 또는 POST 쓰기 메서드")
        call_id = arguments["marker_call_id"]
        marker, parameter = arguments["marker"], arguments["parameter"]
        if not _MARKER.fullmatch(marker) or not _STORED_NAME.fullmatch(parameter):
            return review("XSS_INVALID_INPUT", "유효한 고유 마커와 query 파라미터 이름")
        if call_id not in context.evidence_ids:
            return review("XSS_MARKER_RECORD_MISSING", "같은 워커 실행의 기준 조회 HTTP 호출")
        record = store.get(context.run_id, call_id)
        if record is None:
            return review("XSS_MARKER_RECORD_MISSING", "같은 워커 실행의 기준 조회 HTTP 기록")
        request = record.get("request") or {}
        read_url = request.get("url")
        if request.get("method") != "GET" or not isinstance(read_url, str):
            return review("XSS_UNSUPPORTED_INPUT_SURFACE", "GET 기준 조회 기록")
        if (
            not _unambiguous_stored_path(read_url)
            or not _unambiguous_stored_path(write_url)
            or "?" in read_url
            or marker in read_url
            or marker in urlsplit(write_url).path
        ):
            return review(
                "XSS_STORED_URL_CONTRACT_INVALID",
                "모호한 경로·fragment·query가 없는 기준 조회와 명확한 저장형 GET 쓰기 URL",
            )
        read_target, write_target = _target(read_url), _target(write_url)
        assert read_target is not None and write_target is not None
        if urlsplit(read_target).netloc != urlsplit(write_target).netloc or urlsplit(
            read_target
        ).scheme != urlsplit(write_target).scheme:
            return review("XSS_STORED_ORIGIN_MISMATCH", "동일 출처의 쓰기·조회 경로")
        if read_target not in trusted_targets:
            return review(
                "XSS_GET_SIDE_EFFECT_UNKNOWN",
                "운영자가 반복 조회해도 상태가 바뀌지 않는다고 확인한 정확한 GET 대상",
            )
        try:
            dynamically_allowed = (
                stored_write_target_check(write_url, write_method, context.run_id)
                if stored_write_target_check is not None else False
            )
        except (TypeError, ValueError):
            dynamically_allowed = False
        if write_target not in trusted_write_targets and dynamically_allowed is not True:
            return review(
                "XSS_STORED_WRITE_TARGET_UNTRUSTED",
                "운영자가 저장 동작과 범위를 확인한 정확한 쓰기 대상",
            )
        headers = request.get("headers") or []
        auth_context_id = request.get("auth_context_id", "")
        if (
            not isinstance(auth_context_id, str)
            or (write_method == "GET" and auth_context_id != "")
            or not isinstance(headers, list)
            or any(
                not isinstance(item, dict)
                or (
                    (write_method == "GET" or not auth_context_id)
                    and str(item.get("name", "")).lower()
                    in {"authorization", "cookie", "proxy-authorization", "x-api-key"}
                )
                for item in headers
            )
        ):
            return review(
                "XSS_STORED_AUTH_CONTEXT_UNSUPPORTED",
                "인증 맥락을 안전하게 전달할 수 있는 별도 쓰기 Tool",
            )
        write_location = "query"
        write_body = None
        write_media_type = None
        if write_method == "GET":
            fields = urlsplit(write_url).query.split("&")
            if len(fields) != 1 or _replace_marker(write_url, parameter, marker, marker) is None:
                return review(
                    "XSS_MARKER_INPUT_MISMATCH",
                    "쓰기 GET의 유일한 query 파라미터에 들어 있는 고유 마커",
                )
        else:
            write_location = arguments.get("input_location", "form_body")
            write_media_type = arguments.get("stored_write_content_type")
            write_body = arguments.get("stored_write_body")
            if write_location == _MULTIPART_LOCATION:
                problem = (
                    "mismatch" if marker in write_url
                    else _multipart_marker_field(
                        write_body, write_media_type, parameter, marker
                    )
                )
                if problem == "invalid":
                    return review(
                        "XSS_STORED_MULTIPART_INVALID",
                        "boundary가 하나 있는 정확한 multipart/form-data Content-Type과 "
                        "닫는 구분자까지 잘리지 않은 엄격한 multipart 본문",
                    )
                if problem == "file_part":
                    return review(
                        "XSS_STORED_MULTIPART_FILE_PART_UNSUPPORTED",
                        "파일·바이너리 파트가 하나도 없고 텍스트 필드만 있는 multipart 본문",
                    )
                if problem:
                    return review(
                        "XSS_MARKER_INPUT_MISMATCH",
                        "쓰기 POST multipart 본문의 단일 텍스트 필드 값 전체에만 있는 고유 마커",
                    )
            elif (
                write_location not in _POST_MEDIA_TYPES
                or write_media_type != _POST_MEDIA_TYPES[write_location]
                or not isinstance(write_body, str)
                or marker in write_url
                or _replace_body_value(
                    write_body, write_location, parameter, marker, marker
                ) is None
            ):
                return review(
                    "XSS_MARKER_INPUT_MISMATCH",
                    "쓰기 POST 본문의 단일 form/JSON 필드와 정확한 Content-Type",
                )
            if _sensitive_body_field(write_body, write_location, write_media_type):
                return review(
                    "XSS_STORED_BODY_SECRET_UNSAFE",
                    "민감 보조 필드를 노출하지 않는 저장형 POST 쓰기 템플릿",
                )
        context_output = xss_reflection_context_tool(store).handler(
            {"response_call_id": call_id, "marker": marker}, context
        )
        if context_output.is_error:
            return review("XSS_STORED_BASELINE_INCOMPLETE", "완전한 기준 조회 HTML 응답")
        analysis = json.loads(context_output.content)
        if analysis["analysis_status"] != "not_reflected":
            return review(
                "XSS_STORED_BASELINE_INCOMPLETE",
                "프로브 마커가 없고 잘리지 않은 기준 조회 HTML 응답",
            )
        probe_id = "__xss_probe_" + id_factory()[:12]
        if not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]{7,79}", probe_id):
            return review("XSS_PROBE_ID_INVALID", "고유한 브라우저 프로브 식별자")
        if probe_id in ((record.get("response") or {}).get("body") or {}).get("text", ""):
            return review(
                "XSS_STORED_BASELINE_INCOMPLETE",
                "생성된 고유 프로브가 없는 기준 조회 HTML 응답",
            )
        value = (
            '<img src="data:image/png;base64,AA" '
            f'onerror="window.{probe_id}=1">'
        )
        if write_method == "GET":
            exact_write_url = _replace_marker(write_url, parameter, marker, value)
            assert exact_write_url is not None
            write_arguments = {"url": exact_write_url, "method": "GET"}
            write_tool = "xss_stored_get_write"
        else:
            assert write_body is not None and write_media_type is not None
            exact_write_body = (
                replace_text_field(write_body, write_media_type, parameter, marker, value)
                if write_location == _MULTIPART_LOCATION
                else _replace_body_value(write_body, write_location, parameter, marker, value)
            )
            assert exact_write_body is not None
            write_arguments = {
                "url": write_url,
                "method": "POST",
                "headers": {"Content-Type": write_media_type},
                "body": exact_write_body,
            }
            if auth_context_id:
                write_arguments["auth_context_id"] = auth_context_id
            write_tool = "http_send"
        read_arguments = {"url": read_url, "method": "GET"}
        if auth_context_id:
            read_arguments["auth_context_id"] = auth_context_id
        return ToolOutput(
            json.dumps(
                {
                    "plan_status": "approval_required",
                    "reason_code": "XSS_STORED_EXACT_WRITE_APPROVAL_REQUIRED",
                    "mode": "stored",
                    "source_call_id": call_id,
                    "target": read_target,
                    "input": {
                        "method": write_method,
                        "location": write_location,
                        "parameter": parameter,
                    },
                    "original_context": {
                        "context": "stored_write_candidate",
                        "baseline_marker_occurrences": 0,
                    },
                    "probes": [
                        {
                            "template_id": (
                                "stored_get_img_onerror_variable_v1"
                                if write_method == "GET"
                                else f"stored_post_{write_location}_img_onerror_variable_v1"
                            ),
                            "source": _SOURCE,
                            "probe_id": probe_id,
                            "value": value,
                            "request_tool": write_tool,
                            "request_arguments": write_arguments,
                            "read_request_arguments": read_arguments,
                            "expected_browser_signal": {
                                "dom_tag": "img",
                                "window_property": probe_id,
                                "value": 1,
                            },
                        }
                    ],
                    "max_probe_requests": 1,
                    "next_tools": [
                        write_tool,
                        "http_request",
                        "xss_browser_observe_stored_generic",
                        "xss_verify_stored_generic",
                    ],
                    "missing_evidence": [
                        "프로브 요청에 대한 Policy Guard의 일회성 정확한 쓰기 승인",
                        "승인된 쓰기 이후 동일 조회 경로의 HTTP·브라우저 실행 증거",
                        "테스트 후 원래 상태로 복구한 기록",
                    ],
                    "xss_verdict": "REVIEW",
                    "interpretation": (
                        "Plan only; exact write approval, post-write evidence and cleanup required"
                    ),
                },
                ensure_ascii=False,
            )
        )

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        mode = arguments["mode"]
        max_probes = arguments.get("max_probes", 1)
        payload_portfolio = arguments.get("payload_portfolio", "core")
        if payload_portfolio not in {"core", "expanded"}:
            return review("XSS_PROBE_PORTFOLIO_INVALID", "core 또는 expanded 프로브 목록")
        max_allowed = 3 if payload_portfolio == "core" else MAX_EXPANDED_PROBES
        if type(max_probes) is not int or not 1 <= max_probes <= max_allowed:
            return review(
                "XSS_PROBE_BUDGET_INVALID",
                f"1~{max_allowed}개의 검토된 읽기 전용 프로브 예산",
            )
        if mode == "stored" and (max_probes != 1 or payload_portfolio != "core"):
            return review(
                "XSS_STORED_MULTI_WRITE_UNSUPPORTED",
                "저장형 입력별 별도 쓰기 승인과 복구 계획",
            )
        marker_prefix = arguments.get("marker_prefix", "")
        if (
            not isinstance(marker_prefix, str)
            or _MARKER_PREFIX.fullmatch(marker_prefix) is None
            or (marker_prefix and mode != "reflected")
        ):
            return review("XSS_INVALID_INPUT", "단순한 기존 query 값 접두어")
        if mode == "stored":
            return stored_plan(arguments, context)
        if mode not in {"reflected", "dom"}:
            return review("XSS_INVALID_MODE", "지원되는 XSS 점검 모드")
        input_location = arguments.get(
            "input_location", "query" if mode == "reflected" else "fragment_query"
        )
        if input_location not in {"query", "fragment_query", *_POST_MEDIA_TYPES} or (
            mode == "reflected" and input_location == "fragment_query"
        ):
            return review("XSS_INVALID_INPUT_LOCATION", "점검 모드와 일치하는 입력 위치")
        if mode == "dom" and input_location in _POST_MEDIA_TYPES:
            return review(
                "XSS_DOM_POST_SINK_UNPROVEN",
                "POST 본문이 어떤 브라우저 DOM sink에 도달하는지 확인한 독립 증거",
            )

        call_id = arguments["marker_call_id"]
        marker = arguments["marker"]
        parameter = arguments["parameter"]
        if not _MARKER.fullmatch(marker) or not _NAME.fullmatch(parameter):
            return review("XSS_INVALID_INPUT", "유효한 고유 마커와 query 파라미터 이름")
        if call_id not in context.evidence_ids:
            return review("XSS_MARKER_RECORD_MISSING", "같은 워커 실행의 성공한 마커 HTTP 호출")
        record = store.get(context.run_id, call_id)
        if record is None:
            return review("XSS_MARKER_RECORD_MISSING", "같은 워커 실행의 저장된 마커 HTTP 기록")
        request = record.get("request") or {}
        url = request.get("url")
        post_input = input_location in _POST_MEDIA_TYPES
        expected_method = "POST" if post_input else "GET"
        if request.get("method") != expected_method or not isinstance(url, str):
            return review(
                "XSS_UNSUPPORTED_INPUT_SURFACE",
                f"{expected_method} 입력이 포함된 HTTP 기록",
            )
        target = _target(url)
        if target is None:
            return review("XSS_INVALID_TARGET", "유효한 HTTP 대상 URL")
        repeat_safe = (
            linked_repeat_safe_target_check(url)
            if linked_repeat_safe_target_check is not None
            else target in trusted_targets
        )
        if not post_input and not repeat_safe:
            return review(
                "XSS_GET_SIDE_EFFECT_UNKNOWN",
                "운영자가 반복 조회해도 상태가 바뀌지 않는다고 확인한 정확한 GET 대상",
            )
        if mode == "dom" and input_location == "query" and urlsplit(url).fragment:
            return review(
                "XSS_INPUT_LOCATION_AMBIGUOUS",
                "query 기반 DOM 점검에서는 fragment가 없는 마커 URL",
            )
        post_body = None
        post_media_type = None
        if post_input:
            if is_sensitive_name(parameter):
                return review(
                    "XSS_POST_SENSITIVE_FIELD_UNSUPPORTED",
                    "자격 증명이 아닌 POST 입력 필드",
                )
            contract = _post_body_contract(request, input_location)
            if contract is None:
                return review(
                    "XSS_POST_BODY_CONTRACT_INVALID",
                    "잘리지 않은 POST 본문과 한 개의 정확한 Content-Type",
                )
            post_body, post_media_type = contract
            if marker in url or _replace_body_value(
                post_body, input_location, parameter, marker, marker,
                marker_prefix=marker_prefix,
            ) is None:
                return review(
                    "XSS_MARKER_INPUT_MISMATCH",
                    "POST 본문의 한 필드에만 고유 마커를 둔 요청",
                )
            marker_url = url
        elif input_location == "query":
            marker_url = _replace_marker(
                url, parameter, marker, marker, marker_prefix=marker_prefix
            )
        else:
            marker_url = _replace_fragment_marker(url, parameter, marker, marker)
        if marker_url is None:
            return review(
                "XSS_MARKER_INPUT_MISMATCH",
                "한 query 또는 fragment-query 파라미터에만 고유 마커를 넣은 HTTP 요청",
            )
        if (
            mode == "reflected"
            and not post_input
            and context.scan_target
            and _target(context.scan_target) == target
        ):
            original_fields = urlsplit(context.scan_target).query.split("&")
            marker_fields = urlsplit(url).query.split("&")

            def unchanged(fields: list[str]) -> tuple[str, ...]:
                return tuple(
                    field for field in fields
                    if unquote_plus(field.partition("=")[0]) != parameter
                )

            if len(original_fields) > 1 and unchanged(marker_fields) != unchanged(
                original_fields
            ):
                return review(
                    "XSS_BASELINE_QUERY_CHANGED",
                    "원래 대상 URL의 다른 query 항목과 순서를 유지한 마커 GET",
                )

        context_output = xss_reflection_context_tool(store).handler(
            {"response_call_id": call_id, "marker": marker}, context
        )
        if context_output.is_error:
            return review("XSS_MARKER_CONTEXT_MISSING", "완전한 마커 HTML 응답")
        analysis = json.loads(context_output.content)
        filter_profile = (
            _filter_profile(
                store,
                context,
                arguments,
                marker_url=url,
                marker=marker,
                marker_prefix=marker_prefix,
                parameter=parameter,
                input_location=input_location,
                auth_context_id=request.get("auth_context_id", ""),
            )
            if payload_portfolio == "expanded" and mode == "reflected" and not post_input
            else {"status": "NOT_RUN"}
        )
        script_supported = False
        script_top_level_supported = False
        script_numeric_supported = False
        style_supported = False
        raw_text_templates = ()
        if mode == "reflected":
            if analysis["analysis_status"] != "analyzed":
                return review(
                    "XSS_MARKER_CONTEXT_MISSING",
                    "완전한 HTML 응답에서 분류된 고유 마커 반사 문맥",
                )
            contexts = analysis["contexts"]
            single_context = (
                len(contexts) == 1
                and analysis["raw_occurrences"] == 1
                and analysis["classified_occurrences"] == 1
            )
            dual_input = _dual_text_input_reflection(analysis)
            if not single_context and dual_input is None:
                return review(
                    "XSS_CONTEXT_TEMPLATE_UNAVAILABLE",
                    "지원되는 HTML 반사 문맥 또는 조합에 적용 가능한 검토된 프로브",
                )
            original_context = (
                contexts[0]
                if single_context
                else {"context": "html_text_and_input_value", "contexts": contexts, "count": 2}
            )
            attribute_reflection = (
                dual_input
                if dual_input is not None
                else original_context if original_context["context"] == "attribute_value" else None
            )
            attribute_quote = None
            if attribute_reflection is not None:
                html = ((record.get("response") or {}).get("body") or {}).get("text")
                if isinstance(html, str):
                    attribute_quote = _quoted_reflected_attribute(
                        html,
                        marker,
                        attribute_reflection,
                        analysis,
                        total_occurrences=2 if dual_input is not None else 1,
                    )
            if original_context["context"] == "script_text":
                html = ((record.get("response") or {}).get("body") or {}).get("text")
                if isinstance(html, str):
                    script_supported = _simple_script_function_string(
                        html, marker, marker_prefix, original_context, analysis
                    )
                    script_top_level_supported = not post_input and _simple_script_top_level_string(
                        html, marker, marker_prefix, original_context, analysis
                    )
                    script_numeric_supported = _simple_script_function_numeric(
                        html, marker, marker_prefix, original_context, analysis
                    )
            if (
                original_context["context"] == "raw_text"
                and original_context.get("tag") in {"textarea", "title"}
                and not marker_prefix
            ):
                raw_text_templates = candidate_raw_text_templates(original_context["tag"])
            style_supported = (
                original_context["context"] == "style_text"
                and original_context.get("tag") == ""
                and not marker_prefix
            )
            if (
                (original_context["context"] != "html_text" and attribute_quote is None
                 and not script_supported and not script_top_level_supported
                 and not script_numeric_supported
                 and not raw_text_templates and not style_supported)
                or (marker_prefix and not script_supported and not script_numeric_supported)
            ):
                return review(
                    "XSS_CONTEXT_TEMPLATE_UNAVAILABLE",
                    "지원되는 HTML 반사 문맥 또는 조합에 적용 가능한 검토된 프로브",
                )
        else:
            if analysis["analysis_status"] == "analyzed":
                return review(
                    "XSS_DOM_MARKER_REFLECTED",
                    "입력 마커가 서버 HTML 응답에 반사되지 않은 기준 기록",
                )
            if analysis["analysis_status"] != "not_reflected":
                return review("XSS_MARKER_CONTEXT_MISSING", "완전한 서버 HTML 응답")
            original_context = {
                "context": "client_query" if input_location == "query" else "client_fragment",
                "server_html_marker_occurrences": 0,
            }

        probe_id = "__xss_probe_" + id_factory()[:12]
        if not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]{7,79}", probe_id):
            return review("XSS_PROBE_ID_INVALID", "고유한 브라우저 프로브 식별자")
        if mode == "reflected":
            if original_context["context"] == "html_text":
                value = f"<script>window.{probe_id}=1</script>"
                tag = "script"
                template_id = "html_text_script_variable_v1"
            elif raw_text_templates:
                template = raw_text_templates[0]
                value = template.render(probe_id)
                tag, template_id = template.tag, template.template_id
            elif style_supported:
                value = _style_text_close_probe(probe_id)
                tag = "img"
                template_id = "style_text_img_close_variable_v1"
            elif script_top_level_supported:
                value = (
                    "';window." + probe_id + "=1;//"
                    + "\\';window." + probe_id + "=1;//"
                )
                tag = ""
                template_id = "script_single_quote_declaration_parity_variable_v1"
            elif script_supported:
                # Close the original function and resume its trailing quote and
                # brace in a new inert function. No alert or data leaves the page.
                value = (
                    marker_prefix
                    + "';}window."
                    + probe_id
                    + "=1;function __harness_resume_"
                    + probe_id
                    + "(){var _='"
                )
                tag = ""
                template_id = "script_single_quote_function_breakout_variable_v1"
            elif script_numeric_supported:
                value = marker_prefix + ";}window." + probe_id + "=1;{"
                tag = ""
                template_id = "script_numeric_function_breakout_variable_v1"
            else:
                # A malformed data image fires onerror without another HTTP
                # request. The leading quote exits the inspected attribute value.
                assert attribute_quote in {"'", '"'}
                value = (
                    attribute_quote
                    + '><img src="data:image/png;base64,AA" '
                    + f'onerror="window.{probe_id}=1">'
                )
                tag = "img"
                template_family = (
                    "html_text_input_value"
                    if dual_input is not None
                    else "input_value" if original_context["tag"] == "input" else "data_attr"
                )
                quote_kind = "double" if attribute_quote == '"' else "single"
                template_id = f"{template_family}_{quote_kind}_img_onerror_variable_v1"
        elif input_location == "query":
            # innerHTML does not execute inserted script elements. A malformed
            # data image fires onerror without an extra network request.
            value = (
                '<img src="data:image/png;base64,AA" '
                f'onerror="window.{probe_id}=1">'
            )
            tag = "img"
            template_id = "query_img_onerror_variable_v1"
        else:
            # The malformed local data image reliably fires after innerHTML
            # insertion; SVG onload can remain inert in this DOM insertion mode.
            value = (
                '<img src="data:image/png;base64,AA" '
                f'onerror="window.{probe_id}=1">'
            )
            tag = "img"
            template_id = "fragment_img_onerror_variable_v1"
        variants = [(template_id, value, tag, probe_id)]
        # The two DOM templates are deliberately distinct; do not repeat one
        # syntax merely to fill the caller's budget.
        # The expanded DOM catalog excludes SVG markup that did not execute
        # in our innerHTML replay; keep the legacy core plan unchanged.
        core_limit = (
            min(len(raw_text_templates), 3 if payload_portfolio == "core" else MAX_EXPANDED_PROBES)
            if raw_text_templates
            else 1 if style_supported
            else 1 if script_top_level_supported
            else 1 if mode == "dom" and payload_portfolio == "expanded"
            else 2 if mode == "dom" else 3
        )
        available = min(max_probes, core_limit)
        for variant in range(1, available):
            new_probe_id = "__xss_probe_" + id_factory()[:12]
            if (
                re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]{7,79}", new_probe_id) is None
                or any(existing_id == new_probe_id for _, _, _, existing_id in variants)
            ):
                return review("XSS_PROBE_ID_INVALID", "서로 다른 고유 브라우저 프로브 식별자")
            if mode == "reflected" and original_context["context"] == "html_text":
                if variant == 1:
                    new_value = (
                        '<img src="data:image/png;base64,AA" '
                        f'onerror="window.{new_probe_id}=1">'
                    )
                    new_tag = "img"
                    new_template = "html_text_img_onerror_variable_v1"
                else:
                    new_value = f"<svg onload=window.{new_probe_id}=1>"
                    new_tag = "svg"
                    new_template = "html_text_svg_onload_variable_v1"
            elif mode == "reflected" and raw_text_templates:
                template = raw_text_templates[variant]
                new_value = template.render(new_probe_id)
                new_tag, new_template = template.tag, template.template_id
            elif mode == "reflected" and script_supported:
                expression = (
                    f"window['{new_probe_id}']=1"
                    if variant == 1 else f"globalThis['{new_probe_id}']=1"
                )
                new_value = (
                    marker_prefix + "';}" + expression
                    + ";function __harness_resume_" + new_probe_id + "(){var _='"
                )
                new_tag = ""
                new_template = (
                    "script_single_quote_function_breakout_bracket_v1"
                    if variant == 1 else "script_single_quote_function_breakout_global_v1"
                )
            elif mode == "reflected" and script_numeric_supported:
                expression = (
                    f"window['{new_probe_id}']=1"
                    if variant == 1 else f"globalThis['{new_probe_id}']=1"
                )
                new_value = marker_prefix + ";}" + expression + ";{"
                new_tag = ""
                new_template = (
                    "script_numeric_function_breakout_bracket_v1"
                    if variant == 1 else "script_numeric_function_breakout_global_v1"
                )
            elif mode == "reflected":
                assert attribute_quote in {"'", '"'}
                quote_kind = "double" if attribute_quote == '"' else "single"
                template_family = (
                    "html_text_input_value"
                    if dual_input is not None
                    else "input_value" if original_context["tag"] == "input" else "data_attr"
                )
                if variant == 1:
                    new_value = (
                        attribute_quote + '><svg onload="window.' + new_probe_id + '=1">'
                    )
                    new_tag = "svg"
                    new_template = f"{template_family}_{quote_kind}_svg_onload_variable_v1"
                else:
                    new_value = (
                        attribute_quote + f"><script>window.{new_probe_id}=1</script>"
                    )
                    new_tag = "script"
                    new_template = f"{template_family}_{quote_kind}_script_variable_v1"
            elif input_location == "query":
                new_value = f"<svg onload=window.{new_probe_id}=1>"
                new_tag = "svg"
                new_template = "query_svg_onload_variable_v1"
            else:
                new_value = f"<svg onload=window.{new_probe_id}=1>"
                new_tag = "svg"
                new_template = "fragment_svg_variable_v1"
            if any(existing_value == new_value for _, existing_value, _, _ in variants):
                return review("XSS_PROBE_DUPLICATE", "서로 다른 검토된 프로브 구문")
            variants.append((new_template, new_value, new_tag, new_probe_id))

        script_expanded = (
            payload_portfolio == "expanded" and (script_supported or script_numeric_supported)
        )
        if script_expanded:
            # Keep the three core spellings first. Calibration only orders the
            # two additional receiver/quote spellings; it does not remove one.
            extra_receivers = ["self_single", "this_double"]
            transforms = (
                filter_profile.get("transformations")
                if filter_profile.get("status") == "OBSERVED" else None
            )
            if (
                isinstance(transforms, dict)
                and transforms.get("single_quote", "preserved") != "preserved"
                and transforms.get("double_quote", "preserved") == "preserved"
            ):
                extra_receivers.reverse()
            for receiver in extra_receivers:
                if len(variants) >= max_probes:
                    break
                new_probe_id = "__xss_probe_" + id_factory()[:12]
                if (
                    re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]{7,79}", new_probe_id) is None
                    or any(existing_id == new_probe_id for _, _, _, existing_id in variants)
                ):
                    return review("XSS_PROBE_ID_INVALID", "서로 다른 고유 브라우저 프로브 식별자")
                expression = (
                    f"self['{new_probe_id}']=1"
                    if receiver == "self_single" else f'this["{new_probe_id}"]=1'
                )
                if script_supported:
                    new_value = (
                        marker_prefix + "';}" + expression
                        + ";function __harness_resume_" + new_probe_id + "(){var _='"
                    )
                    new_template = (
                        "script_single_quote_function_breakout_self_v1"
                        if receiver == "self_single"
                        else "script_single_quote_function_breakout_this_v1"
                    )
                else:
                    new_value = marker_prefix + ";}" + expression + ";{"
                    new_template = (
                        "script_numeric_function_breakout_self_v1"
                        if receiver == "self_single"
                        else "script_numeric_function_breakout_this_v1"
                    )
                if (
                    len(new_value) > 1024
                    or any(existing_value == new_value for _, existing_value, _, _ in variants)
                ):
                    return review("XSS_PROBE_DUPLICATE", "서로 다른 검토된 프로브 구문")
                variants.append((new_template, new_value, "", new_probe_id))

        portfolio_context = ""
        available_template_count = core_limit + (2 if script_expanded else 0)
        if (
            payload_portfolio == "expanded"
            and not script_supported
            and not script_top_level_supported
            and not script_numeric_supported
            and not raw_text_templates
            and not style_supported
        ):
            if mode == "reflected":
                portfolio_context = (
                    "html_text" if original_context["context"] == "html_text"
                    else "quoted_attr"
                )
            else:
                portfolio_context = (
                    "dom_query" if input_location == "query" else "dom_fragment"
                )
            # The core planner already covers these delivery families. Do not
            # spend an expanded request on the same syntax with a fresh ID.
            core_family_ids = {
                "script_plain_v1", "img_data_onerror_v1", "svg_onload_v1"
            }
            available_template_count += sum(
                template.template_id not in core_family_ids
                for template in candidate_templates(portfolio_context)
            )
            for template in _rank_portfolio_templates(portfolio_context, filter_profile):
                if len(variants) >= max_probes:
                    break
                if template.template_id in core_family_ids:
                    continue
                new_probe_id = "__xss_probe_" + id_factory()[:12]
                if (
                    re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]{7,79}", new_probe_id) is None
                    or any(existing_id == new_probe_id for _, _, _, existing_id in variants)
                ):
                    return review("XSS_PROBE_ID_INVALID", "서로 다른 고유 브라우저 프로브 식별자")
                new_value = template.render(
                    new_probe_id,
                    quote=attribute_quote if portfolio_context == "quoted_attr" else "",
                )
                if (
                    len(new_value) > 1024
                    or any(existing_value == new_value for _, existing_value, _, _ in variants)
                ):
                    return review("XSS_PROBE_DUPLICATE", "서로 다른 검토된 프로브 구문")
                variants.append((template.template_id, new_value, template.tag, new_probe_id))

        auth_context_id = request.get("auth_context_id")
        if auth_context_id and not isinstance(auth_context_id, str):
            return review("XSS_AUTH_CONTEXT_INVALID", "등록된 인증 맥락 식별자")
        if post_input and not auth_context_id and any(
            isinstance(item, dict)
            and str(item.get("name", "")).lower()
            in {"authorization", "cookie", "proxy-authorization", "x-api-key"}
            for item in (request.get("headers") or [])
        ):
            return review(
                "XSS_POST_AUTH_CONTEXT_REQUIRED",
                "원본 POST 인증을 재사용할 등록된 인증 맥락 식별자",
            )
        probes = []
        catalog_by_id = (
            {item.template_id: item for item in candidate_templates(portfolio_context)}
            if portfolio_context else {}
        )
        for planned_template, planned_value, planned_tag, planned_id in variants:
            if post_input:
                assert post_body is not None and post_media_type is not None
                probe_body = _replace_body_value(
                    post_body, input_location, parameter, marker, planned_value,
                    marker_prefix=marker_prefix,
                )
                assert probe_body is not None
                probe_url = url
            elif input_location == "query":
                probe_url = _replace_marker(
                    url, parameter, marker, planned_value, marker_prefix=marker_prefix
                )
            else:
                probe_url = _replace_fragment_marker(
                    url, parameter, marker, planned_value
                )
            assert probe_url is not None
            if (
                not post_input and linked_repeat_safe_target_check is not None
                and not linked_repeat_safe_target_check(probe_url)
            ):
                return review(
                    "XSS_GET_SIDE_EFFECT_UNKNOWN",
                    "운영자가 확인한 정확한 GET 경로와 허용 쿼리 파라미터",
                )
            entry = {
                "template_id": planned_template,
                "family": getattr(catalog_by_id.get(planned_template), "family", planned_tag),
                "variant_kind": getattr(
                    catalog_by_id.get(planned_template), "variant_kind", "core"
                ),
                "source": _SOURCE,
                "probe_id": planned_id,
                "value": planned_value,
                "request_tool": "xss_send_planned_post" if post_input else "http_request",
                "expected_browser_signal": {
                    "dom_tag": planned_tag,
                    "window_property": planned_id,
                    "value": 1,
                },
            }
            if script_supported or script_top_level_supported or script_numeric_supported:
                entry["family"] = "inline_script"
                if script_top_level_supported:
                    entry["variant_kind"] = "string_breakout"
                elif planned_template.endswith(("_self_v1", "_this_v1")):
                    entry["variant_kind"] = "js_receiver"
            elif raw_text_templates:
                entry["variant_kind"] = "raw_text_close"
            elif style_supported:
                entry["family"] = "style_text"
                entry["variant_kind"] = "style_close"
            if payload_portfolio == "core" and not post_input:
                request_arguments = {"url": probe_url}
                if auth_context_id:
                    request_arguments["auth_context_id"] = auth_context_id
                entry["request_arguments"] = request_arguments
            probes.append(entry)
        # POST plans never expose the captured body: it may contain CSRF or
        # other private auxiliary fields. The executor must materialize each
        # value from this same-worker record and seek approval for that exact
        # request. Expanded GET plans likewise omit repeated long URLs.
        compact_request = (
            {
                "request_encoding": (
                    "source_call_body_marker_replacement_v1" if post_input
                    else "source_call_marker_replacement_v1"
                ),
                "replacement_marker": marker,
                "marker_prefix": marker_prefix,
                "auth_context_id": auth_context_id or "",
                **({"body_media_type": post_media_type} if post_input else {}),
            }
            if post_input or payload_portfolio == "expanded" else {}
        )
        return ToolOutput(
            json.dumps(
                {
                    "plan_status": "approval_required" if post_input else "ready",
                    "reason_code": (
                        "XSS_POST_EXACT_WRITE_APPROVAL_REQUIRED"
                        if post_input else "XSS_PROBE_PLAN_READY"
                    ),
                    "mode": mode,
                    "source_call_id": call_id,
                    "target": target,
                    "input": {
                        "method": expected_method,
                        "location": input_location,
                        "parameter": parameter,
                    },
                    "original_context": original_context,
                    "filter_profile": filter_profile,
                    "selection_strategy": "context_filter_feedback_v1",
                    "available_template_count": available_template_count,
                    **compact_request,
                    "probes": probes,
                    "max_probe_requests": len(probes),
                    "next_tools": [
                        "xss_send_planned_post" if post_input else "http_request",
                        "xss_browser_probe_post" if post_input else "xss_browser_probe",
                        "xss_verify_reflected" if mode == "reflected" else "xss_verify_dom",
                    ],
                    "xss_verdict": "REVIEW",
                    "interpretation": (
                        "Plan only; every POST probe needs separate exact-request approval, "
                        "HTTP and browser evidence"
                        if post_input else
                        "Plan only; no request sent or browser execution observed"
                    ),
                },
                ensure_ascii=False,
            )
        )

    return ToolSpec(
        name="xss_probe_plan",
        description=(
            "Read-only XSS probe planner. Derives bounded vetted reflected GET query, "
            "reflected POST form/JSON body, or DOM query/fragment-query probes from a "
            "successful benign-marker HTTP call in this same worker run; previous-worker "
            "call IDs are provenance only. GET targets must be operator-confirmed repeat-safe; "
            "each POST probe separately requires exact write approval. Core (default) "
            "accepts max_probes 1..3; "
            f"expanded accepts 1..{MAX_EXPANDED_PROBES}. Expanded plans reference the source "
            "record URL for exact marked-value replacement rather than repeating long GET URLs. "
            "Stored GET/POST planning (POST: form, JSON or multipart_body with the exact "
            "multipart/form-data; boundary=... Content-Type; text fields only: a form with any "
            "file or binary part is refused) additionally requires an operator-declared write "
            "target, "
            "baseline read, separate write approval, post-write GET and restoration. POST body "
            "without a proven DOM sink is not treated as DOM XSS."
        ),
        parameters={
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["reflected", "dom", "stored"]},
                "input_location": {
                    "type": "string",
                    "enum": [
                        "query", "fragment_query", "form_body", "json_body", _MULTIPART_LOCATION,
                    ],
                },
                "marker_call_id": {"type": "string", "minLength": 1},
                "marker": {"type": "string", "pattern": "^[A-Za-z0-9_-]{8,80}$"},
                "marker_prefix": {"type": "string", "pattern": "^[A-Za-z0-9_-]{0,32}$"},
                "calibration_call_id": {"type": "string", "minLength": 1},
                "parameter": {"type": "string", "minLength": 1},
                "stored_write_url": {"type": "string", "minLength": 1},
                "stored_write_method": {"type": "string", "enum": ["GET", "POST"]},
                "stored_write_body": {"type": "string", "maxLength": _POST_BODY_LIMIT},
                "stored_write_content_type": {
                    "type": "string",
                    "maxLength": 200,
                    "anyOf": [
                        {"enum": list(_POST_MEDIA_TYPES.values())},
                        {"pattern": _MULTIPART_CONTENT_TYPE_PATTERN},
                    ],
                },
                "max_probes": {"type": "integer", "minimum": 1, "maximum": MAX_EXPANDED_PROBES},
                "payload_portfolio": {"type": "string", "enum": ["core", "expanded"]},
            },
            "required": ["mode", "marker_call_id", "marker", "parameter"],
            "additionalProperties": False,
            "allOf": [
                {
                    "if": {"properties": {"payload_portfolio": {"const": "core"}}},
                    "then": {"properties": {"max_probes": {"maximum": 3}}},
                },
                {
                    "if": {"properties": {"mode": {"const": "stored"}}},
                    "then": {"properties": {
                        "max_probes": {"const": 1},
                        "payload_portfolio": {"const": "core"},
                    }},
                },
            ],
        },
        handler=handler,
        compaction=CompactionPolicy(
            mode="structured",
            preserve_paths=(
                "/plan_status",
                "/reason_code",
                "/mode",
                "/source_call_id",
                "/target",
                "/input",
                "/request_encoding",
                "/replacement_marker",
                "/marker_prefix",
                "/auth_context_id",
                "/body_media_type",
                "/next_tools",
                "/probes/*/probe_id",
                "/probes/*/template_id",
                "/probes/*/value",
                "/probes/*/request_tool",
                "/probes/*/request_arguments",
                "/probes/*/read_request_arguments",
                "/probes/*/expected_browser_signal",
            ),
            max_preserved_chars=6144,
        ),
    )
