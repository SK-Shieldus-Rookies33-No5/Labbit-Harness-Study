"""저장된 JavaScript와 HTML script에서 입력 후보를 읽기 전용으로 찾는다.

이는 정적 휴리스틱이다. URL/파라미터의 존재는 XSS 데이터 흐름이나 실행 증거가 아니다.
"""

from __future__ import annotations

import json
import re
from heapq import merge
from html.parser import HTMLParser
from typing import Any
from urllib.parse import unquote, urlsplit, urlunsplit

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
_MAX_SPA_ROUTE_LEADS = 32
_MAX_TEMPLATED_ENDPOINT_LEADS = 16
_MAX_AUTH_LOGIN_LEADS = 8
_MAX_SESSION_STORAGE_LEADS = 8
_JS_TYPES = {
    "application/javascript",
    "text/javascript",
    "application/x-javascript",
    "application/ecmascript",
    "text/ecmascript",
}
_JS_LITERAL = r"(?P<quote>['\"`])(?P<literal>[^'\"`\r\n]{1,2048})(?P=quote)"
_HASH_LOCATION = re.compile(
    r"\b(?:(?:window|document|globalThis)\s*\.\s*)?location\s*\.\s*hash\b"
)
_SPA_ROUTE_PATH = re.compile(r"/(?:[A-Za-z0-9._~-]+)(?:/[A-Za-z0-9._~-]+)*\Z")
_STATIC_RESOURCE = re.compile(
    r"\.(?:js|mjs|css|map|json|png|jpe?g|svg|webp|gif|ico|woff2?|ttf|eot|pdf)\Z",
    re.I,
)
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
_API_CALL = re.compile(
    r"\b(?P<api>fetch|axios(?:\s*\.\s*(?P<axios_method>get|post|put|patch|delete))?)"
    r"\s*\(",
    re.I,
)
_HTTP_WRAPPER_CALL = re.compile(
    r"(?<![\w$])(?P<function>[A-Za-z_$][\w$]{0,79})\s*\(\s*"
    r"(?P<quote>['\"])(?P<method>GET|POST|PUT|PATCH|DELETE)(?P=quote)\s*,",
    re.I,
)
_BOUND_WRAPPER = re.compile(
    r"(?<![\w$])(?:const\s+|let\s+|var\s+)?"
    r"(?P<function>[A-Za-z_$][\w$]{0,79})\s*=\s*(?:async\s*)?"
    r"\(\s*(?P<url_arg>[A-Za-z_$][\w$]{0,79})\s*,\s*"
    r"(?P<value_arg>[A-Za-z_$][\w$]{0,79})"
    r"(?:\s*,\s*[A-Za-z_$][\w$]{0,79})*\s*\)\s*=>\s*\{"
)
_FUNCTION_DEFINITION = re.compile(
    r"(?<![\w$])(?:async\s+)?function\s+"
    r"(?P<function>[A-Za-z_$][\w$]{0,79})\s*\("
)
_ARROW_ASSIGNMENT = re.compile(
    r"(?<![\w$])(?P<function>[A-Za-z_$][\w$]{0,79})"
    r"\s*=\s*(?:async\s*)?\("
)
_IDENTIFIER_CALL = re.compile(
    r"(?<![.\w$])(?P<function>[A-Za-z_$][\w$]{0,79})\s*\("
)
_TEMPLATED_URL_CALL = re.compile(
    r"(?<![.\w$])(?P<function>[A-Za-z_$][\w$]{0,79})\s*\(\s*`"
)
_ENCODED_PATH_SEGMENT = re.compile(
    r"\$\{\s*encodeURIComponent\s*\(\s*"
    r"(?:[A-Za-z_$][\w$]*\.)?(?P<field>[A-Za-z_$][\w$]{0,79})"
    r"\s*\)\s*\}"
)
_TEMPLATED_PATH = re.compile(
    r"/(?:[A-Za-z0-9._~-]+|\{[A-Za-z_$][\w$]{0,79}\})"
    r"(?:/(?:[A-Za-z0-9._~-]+|\{[A-Za-z_$][\w$]{0,79}\}))*\Z"
)
_ARROW_PARAMETER = re.compile(r"(?<![\w$])(?P<parameter>[A-Za-z_$][\w$]{0,79})\s*=>")
_OBJECT_PROPERTY = re.compile(
    r"\s*(?:(?P<quote>['\"])(?P<quoted>[A-Za-z_$][\w$.-]{0,79})(?P=quote)"
    r"|(?P<plain>[A-Za-z_$][\w$]{0,79}))\s*(?::\s*(?P<value>.*))?\Z",
    re.S,
)
_MAX_CALL_CHARS = 4096
_MAX_CALL_SITES = 1024
_MAX_WRAPPER_DEFINITIONS = 1024
_MAX_TEMPLATED_CALL_SITES = 256
# Leave room below the worker loop's 20,000-character tool-result limit. Cutting
# a serialized JSON string there makes every lead after the cut unusable.
_MAX_OUTPUT_CHARS = 16_000
_AUTH_LOGIN_PATH = re.compile(r"/(?:auth/)?login(?:/|$)", re.I)
_SESSION_SET_ITEM = re.compile(r"(?<![\w$])sessionStorage\s*\.\s*setItem\s*\(")
_STORAGE_IDENTIFIER = re.compile(r"[A-Za-z_$][\w$]{0,79}\Z")
_STORAGE_KEY = re.compile(r"[A-Za-z0-9_.-]{1,80}\Z")
_TOKEN_FIELD = re.compile(r"(?:access_?token|auth_?token|token|jwt)\Z", re.I)


def _bounded_result(
    *,
    ids: list[str],
    candidates: list[dict[str, Any]],
    endpoint_leads: list[dict[str, Any]],
    auth_login_leads: list[dict[str, Any]],
    session_storage_leads: list[dict[str, Any]],
    templated_endpoint_leads: list[dict[str, Any]],
    spa_route_leads: list[dict[str, Any]],
    script_references: list[dict[str, Any]],
    candidate_limit: int,
    refs_capped: bool,
    skipped_sensitive: int,
    issues: list[str],
) -> str:
    """Keep a whole, parseable JSON object when static discovery is verbose."""
    limited_candidates = candidates[:candidate_limit]
    limited_endpoints = endpoint_leads[:candidate_limit]
    limited_auth_login = auth_login_leads[:_MAX_AUTH_LOGIN_LEADS]
    limited_session_storage = session_storage_leads[:_MAX_SESSION_STORAGE_LEADS]
    limited_templates = templated_endpoint_leads[:_MAX_TEMPLATED_ENDPOINT_LEADS]
    limited_spa_routes = spa_route_leads[:_MAX_SPA_ROUTE_LEADS]
    limited_refs = script_references[:_MAX_SCRIPT_REFS]
    result: dict[str, Any] = {
        "source_kind": "stored_http_transactions",
        "analysis_status": "partial" if issues else "completed",
        "input_call_ids": ids,
        "candidate_count": len(candidates),
        "candidates": limited_candidates,
        "candidate_list_capped": len(candidates) > candidate_limit,
        "candidate_list_omitted_count": len(candidates) - len(limited_candidates),
        "endpoint_lead_count": len(endpoint_leads),
        "endpoint_leads": limited_endpoints,
        "endpoint_leads_capped": len(endpoint_leads) > candidate_limit,
        "endpoint_leads_omitted_count": len(endpoint_leads) - len(limited_endpoints),
        "auth_login_lead_count": len(auth_login_leads),
        "auth_login_leads": limited_auth_login,
        "auth_login_leads_capped": len(auth_login_leads) > len(limited_auth_login),
        "auth_login_leads_omitted_count": len(auth_login_leads) - len(limited_auth_login),
        "session_storage_lead_count": len(session_storage_leads),
        "session_storage_leads": limited_session_storage,
        "session_storage_leads_capped": (
            len(session_storage_leads) > len(limited_session_storage)
        ),
        "session_storage_leads_omitted_count": (
            len(session_storage_leads) - len(limited_session_storage)
        ),
        "templated_endpoint_lead_count": len(templated_endpoint_leads),
        "templated_endpoint_leads": limited_templates,
        "templated_endpoint_leads_capped": (
            len(templated_endpoint_leads) > _MAX_TEMPLATED_ENDPOINT_LEADS
        ),
        "templated_endpoint_leads_omitted_count": (
            len(templated_endpoint_leads) - len(limited_templates)
        ),
        "spa_route_lead_count": len(spa_route_leads),
        "spa_route_leads": limited_spa_routes,
        "spa_route_leads_capped": len(spa_route_leads) > _MAX_SPA_ROUTE_LEADS,
        "spa_route_leads_omitted_count": len(spa_route_leads) - len(limited_spa_routes),
        "script_reference_count": len(script_references),
        "script_references": limited_refs,
        "script_references_capped": refs_capped or len(script_references) > _MAX_SCRIPT_REFS,
        "script_references_omitted_count": len(script_references) - len(limited_refs),
        "skipped_sensitive_inputs": skipped_sensitive,
        "issue_count": len(issues),
        "issues": issues,
        "issues_omitted_count": 0,
        "output_capped": False,
        "xss_verdict": "REVIEW",
        "interpretation": (
            "Static JS endpoint, input and SPA route leads only; "
            "no source-to-sink or execution proof"
        ),
    }

    def encode() -> str:
        return json.dumps(result, ensure_ascii=False, separators=(",", ":"))

    whole = encode()
    if len(whole) <= _MAX_OUTPUT_CHARS:
        return whole

    result["output_capped"] = True
    result["analysis_status"] = "partial"
    result["candidates"] = []
    result["endpoint_leads"] = []
    result["templated_endpoint_leads"] = []
    result["spa_route_leads"] = []
    result["script_references"] = []
    result["issues"] = issues[:32]

    def update_counts() -> None:
        result["candidate_list_omitted_count"] = len(candidates) - len(result["candidates"])
        result["endpoint_leads_omitted_count"] = len(endpoint_leads) - len(result["endpoint_leads"])
        result["auth_login_leads_omitted_count"] = (
            len(auth_login_leads) - len(result["auth_login_leads"])
        )
        result["auth_login_leads_capped"] = bool(result["auth_login_leads_omitted_count"])
        result["session_storage_leads_omitted_count"] = (
            len(session_storage_leads) - len(result["session_storage_leads"])
        )
        result["session_storage_leads_capped"] = bool(
            result["session_storage_leads_omitted_count"]
        )
        result["templated_endpoint_leads_omitted_count"] = (
            len(templated_endpoint_leads) - len(result["templated_endpoint_leads"])
        )
        result["spa_route_leads_omitted_count"] = (
            len(spa_route_leads) - len(result["spa_route_leads"])
        )
        result["script_references_omitted_count"] = (
            len(script_references) - len(result["script_references"])
        )
        result["issues_omitted_count"] = len(issues) - len(result["issues"])
        result["candidate_list_capped"] = bool(result["candidate_list_omitted_count"])
        result["endpoint_leads_capped"] = bool(result["endpoint_leads_omitted_count"])
        result["templated_endpoint_leads_capped"] = bool(
            result["templated_endpoint_leads_omitted_count"]
        )
        result["spa_route_leads_capped"] = bool(result["spa_route_leads_omitted_count"])
        result["script_references_capped"] = (
            refs_capped or bool(result["script_references_omitted_count"])
        )

    update_counts()
    while len(encode()) > _MAX_OUTPUT_CHARS and (
        result["auth_login_leads"] or result["session_storage_leads"]
    ):
        # Keep these leads ahead of general candidates, but never break the
        # complete-JSON output contract for unusually long URLs.
        if result["auth_login_leads"]:
            result["auth_login_leads"].pop()
        else:
            result["session_storage_leads"].pop()
        update_counts()
    while result["issues"] and len(encode()) > _MAX_OUTPUT_CHARS:
        result["issues"].pop()
        update_counts()

    def add_fitting(key: str, values: list[dict[str, Any]]) -> None:
        for value in values:
            result[key].append(value)
            update_counts()
            if len(encode()) > _MAX_OUTPUT_CHARS:
                result[key].pop()
                update_counts()

    add_fitting("candidates", limited_candidates)
    add_fitting("templated_endpoint_leads", limited_templates)
    add_fitting("spa_route_leads", limited_spa_routes)
    add_fitting("script_references", limited_refs)
    # On an overlarge bundle, retain endpoint leads that correspond to named
    # input candidates before unrelated paths. Stable ordering preserves the
    # source order within each group; this is a lead priority, not a verdict.
    candidate_keys = {(item["method"], item["url"]) for item in result["candidates"]}
    prioritized_endpoints = sorted(
        endpoint_leads,
        key=lambda item: (
            (item["method"], item["url"]) not in candidate_keys,
            item["method"] != "GET",
        ),
    )[:candidate_limit]
    add_fitting("endpoint_leads", prioritized_endpoints)
    update_counts()
    return encode()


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


def _code_mask(script: str) -> str:
    """Preserve offsets, including code in template interpolations, but mask text."""
    masked = list(script)
    # Frames are code, a quoted string, or template text. An interpolation is
    # code with a brace depth, so its API calls remain visible.
    frames: list[tuple[str, int]] = [("code", 0)]
    i = 0
    while i < len(script):
        char = script[i]
        kind, depth = frames[-1]
        if kind in {"'", '"', "template"}:
            masked[i] = " "
            if char == "\\" and i + 1 < len(script):
                masked[i + 1] = " "
                i += 2
                continue
            if kind == "template" and char == "$" and script[i + 1 : i + 2] == "{":
                masked[i + 1] = " "
                frames.append(("interpolation", 1))
                i += 2
                continue
            if char == ("`" if kind == "template" else kind):
                frames.pop()
        elif char in {'"', "'", "`"}:
            frames.append(("template" if char == "`" else char, 0))
            masked[i] = " "
        elif kind == "interpolation" and char == "{":
            frames[-1] = (kind, depth + 1)
        elif kind == "interpolation" and char == "}":
            frames[-1] = (kind, depth - 1)
            if depth == 1:
                masked[i] = " "
                frames.pop()
        i += 1
    return "".join(masked)


def _js_code_and_route_literals(
    script: str, positions: list[tuple[str, int]] | None = None
) -> tuple[str, list[str]]:
    """Mask non-code and gather literal paths with a bounded regex-aware lexer.

    A route literal and ``location.hash`` can occur far apart in a bundled SPA.
    These are navigation leads for a browser check, not proof that a page exists.
    """
    routes: list[str] = []
    seen: set[str] = set()
    code = [" "] * len(script)

    def consider(literal: str, start: int) -> None:
        if (
            1 < len(literal) <= 128
            and _SPA_ROUTE_PATH.fullmatch(literal)
            and not _STATIC_RESOURCE.search(literal)
            and not any(segment in {".", ".."} for segment in literal.split("/"))
        ):
            if positions is not None:
                positions.append((literal, start))
            if literal not in seen:
                seen.add(literal)
                routes.append(literal)

    # Lex only the bounded captured body. Regular-expression character classes
    # can contain quotes; treating them as string delimiters hides code after
    # the regex (including a real location.hash router in a minified bundle).
    frames: list[dict[str, Any]] = [{"kind": "code", "regex_allowed": True}]
    i = 0
    while i < len(script):
        frame = frames[-1]
        kind = frame["kind"]
        char = script[i]
        next_char = script[i + 1] if i + 1 < len(script) else ""
        if kind == "line_comment":
            if char == "\n":
                frames.pop()
            i += 1
            continue
        if kind == "block_comment":
            if char == "*" and next_char == "/":
                frames.pop()
                i += 2
                continue
            i += 1
            continue
        if kind == "regex":
            if char == "\\" and next_char:
                i += 2
                continue
            if char == "[":
                frame["in_class"] = True
            elif char == "]":
                frame["in_class"] = False
            elif char == "/" and not frame["in_class"]:
                frames.pop()
                frames[-1]["regex_allowed"] = False
            i += 1
            continue
        if kind in {"'", '"', "template"}:
            if char == "\\" and next_char:
                i += 2
                continue
            if kind == "template" and char == "$" and next_char == "{":
                frame["dynamic"] = True
                frames.append({"kind": "interpolation", "depth": 1, "regex_allowed": True})
                i += 2
                continue
            if char == ("`" if kind == "template" else kind):
                if not frame.get("dynamic"):
                    consider(script[frame["start"]:i], frame["start"])
                frames.pop()
            i += 1
            continue

        if kind == "interpolation" and char == "}":
            frame["depth"] -= 1
            if frame["depth"] == 0:
                frames.pop()
                i += 1
                continue
        elif kind == "interpolation" and char == "{":
            frame["depth"] += 1
        if char == "/" and next_char in {"/", "*"}:
            frames.append({"kind": "line_comment" if next_char == "/" else "block_comment"})
            i += 2
            continue
        if char == "/" and frame["regex_allowed"]:
            frames.append({"kind": "regex", "in_class": False})
            i += 1
            continue
        if char in {"'", '"', "`"}:
            frames.append({"kind": "template" if char == "`" else char, "start": i + 1})
            frame["regex_allowed"] = False
            i += 1
            continue
        if char.isalpha() or char in "_$":
            end = i + 1
            while end < len(script) and (script[end].isalnum() or script[end] in "_$"):
                end += 1
            code[i:end] = script[i:end]
            frame["regex_allowed"] = script[i:end] in {
                "return", "throw", "case", "yield", "await", "else", "do",
                "in", "of", "delete", "void", "typeof", "instanceof",
            }
            i = end
            continue
        if char.isdigit():
            frame["regex_allowed"] = False
        elif not char.isspace():
            frame["regex_allowed"] = char in "=([{,:;!?&|+-*%^~<>/"
        code[i] = char
        i += 1
    return "".join(code), routes


def _spa_route_literals(script: str) -> list[str]:
    """Find literal root paths only when executable code reads the hash route."""
    code, routes = _js_code_and_route_literals(script)
    return routes if _HASH_LOCATION.search(code) else []


def _spa_route_usage(script: str) -> dict[str, tuple[str, ...]]:
    """Separate navigation-shaped literals from unrelated transport strings.

    A bundle-wide hash router is insufficient to label every path as a page.
    These static cues rank leads only; the browser still confirms the surface.
    """
    positions: list[tuple[str, int]] = []
    code, routes = _js_code_and_route_literals(script, positions)
    if not _HASH_LOCATION.search(code):
        return {}
    usage: dict[str, set[str]] = {route: set() for route in routes}
    for route, start in positions:
        preceding = code[max(0, start - 256):start].rstrip()
        property_match = re.search(r"\b(to|href|path)\s*:\s*$", preceding)
        if property_match:
            usage[route].add("route_prop")
            if property_match.group(1) in {"to", "href"}:
                usage[route].add("navigation_prop")
        if re.search(r"\bonClick\s*:\s*.{0,120}\(\s*$", preceding, re.S):
            usage[route].add("click_navigation")
        if re.search(
            r"\b(?:menu|links|routes|navigation)\s*[:=]\s*\[[^\]]*$",
            preceding, re.S,
        ):
            usage[route].add("menu_link")
    return {route: tuple(sorted(signals)) for route, signals in usage.items()}


def _strong_navigation_signal(signals: tuple[str, ...] | list[str]) -> bool:
    """A generic `path:` property alone may describe an HTTP transport target."""
    return bool({"click_navigation", "menu_link", "navigation_prop"}.intersection(signals))


def _spa_excluded_transport_paths(
    endpoints: list[dict[str, Any]],
) -> tuple[set[str], set[str]]:
    """Match the raw and prefix-normalized API paths excluded from SPA leads."""
    endpoint_paths = {urlsplit(item["url"]).path for item in endpoints}
    transport_source_paths: set[str] = set()
    for item in endpoints:
        if item.get("path_resolution") != "static_prefix_inferred":
            continue
        prefix = item.get("path_prefix_evidence", {}).get("prefix")
        path = urlsplit(item["url"]).path
        if isinstance(prefix, str) and path.startswith(prefix.rstrip("/") + "/"):
            transport_source_paths.add(prefix)
            transport_source_paths.add(path[len(prefix.rstrip("/")):])
    return endpoint_paths, transport_source_paths


def _split_top_level(source: str) -> list[str] | None:
    """Split a bounded JS argument/object list, without evaluating expressions."""
    fields: list[str] = []
    stack: list[str] = []
    quote = ""
    start = 0
    pairs = {")": "(", "]": "[", "}": "{"}
    i = 0
    while i < len(source):
        char = source[i]
        if quote:
            if char == "\\" and i + 1 < len(source):
                i += 2
                continue
            if char == quote:
                quote = ""
        elif char in {'"', "'", "`"}:
            quote = char
        elif char in "([{":
            stack.append(char)
        elif char in ")]}":
            if not stack or stack.pop() != pairs[char]:
                return None
        elif char == "," and not stack:
            fields.append(source[start:i].strip())
            start = i + 1
        i += 1
    if quote or stack:
        return None
    fields.append(source[start:].strip())
    return fields


def _balanced_inner(script: str, opening: int, opener: str) -> str | None:
    """Read a bounded call or block body without executing its JavaScript."""
    limit = min(len(script), opening + _MAX_CALL_CHARS)
    stack = [opener]
    quote = ""
    pairs = {")": "(", "]": "[", "}": "{"}
    i = opening + 1
    while i < limit:
        char = script[i]
        if quote:
            if char == "\\" and i + 1 < limit:
                i += 2
                continue
            if char == quote:
                quote = ""
        elif char in {'"', "'", "`"}:
            quote = char
        elif char in "([{":
            stack.append(char)
        elif char in ")]}":
            if not stack or stack.pop() != pairs[char]:
                return None
            if not stack:
                return script[opening + 1 : i]
        i += 1
    return None


def _call_arguments(script: str, opening: int) -> list[str] | None:
    inner = _balanced_inner(script, opening, "(")
    return _split_top_level(inner) if inner is not None else None


def _query_string_builders(script: str) -> set[str]:
    """Recognize short functions that turn their second argument into URL query pairs.

    This does not establish a network method or a concrete destination. It only
    licenses a passive lead for a call whose own arguments are statically clear.
    """
    builders: set[str] = set()
    for index, definition in enumerate(_FUNCTION_DEFINITION.finditer(script)):
        if index >= _MAX_WRAPPER_DEFINITIONS:
            break
        if not _locally_visible_call(script, definition.start()):
            continue
        opening = definition.end() - 1
        inner = _balanced_inner(script, opening, "(")
        params = _split_top_level(inner) if inner is not None else None
        if params is None or len(params) < 2:
            continue
        path_arg, query_arg = params[:2]
        if not all(re.fullmatch(r"[A-Za-z_$][\w$]{0,79}", arg) for arg in (path_arg, query_arg)):
            continue
        body_start = opening + len(inner) + 2
        while body_start < len(script) and script[body_start].isspace():
            body_start += 1
        if script[body_start:body_start + 1] != "{":
            continue
        body = _balanced_inner(script, body_start, "{")
        if body is None:
            continue
        code = _code_mask(body)
        params_match = re.search(
            r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]{0,79})\s*=\s*"
            r"new\s+URLSearchParams\b",
            code,
        )
        if params_match is None:
            continue
        params_var = re.escape(params_match.group(1))
        if not all((
            re.search(
                rf"\bObject\s*\.\s*entries\s*\(\s*{re.escape(query_arg)}"
                r"\s*(?:\|\|\s*\{\s*\})?\s*\)",
                code,
            ),
            re.search(rf"\b{params_var}\s*\.\s*set\s*\(", code),
            re.search(rf"\b{params_var}\s*\.\s*toString\s*\(\s*\)", code),
            re.search(rf"\breturn\b[\s\S]{{0,256}}\b{re.escape(path_arg)}\b", code),
        )):
            continue
        builders.add(definition.group("function"))
    return builders


def _templated_endpoint_candidates(
    script: str,
) -> tuple[list[tuple[str, tuple[str, ...], str]], bool]:
    """Extract unresolved URL templates and query names, never a usable URL."""
    source = _without_comments(script)
    builders = _query_string_builders(source)
    leads: list[tuple[str, tuple[str, ...], str]] = []
    capped = False
    for index, call in enumerate(_TEMPLATED_URL_CALL.finditer(source)):
        if index >= _MAX_TEMPLATED_CALL_SITES:
            capped = True
            break
        function = call.group("function")
        if function not in builders or not _visible_templated_call(source, call.start(), function):
            continue
        args = _call_arguments(source, source.index("(", call.start(), call.end()))
        if args is None or len(args) < 2:
            continue
        path_arg = args[0].strip()
        if len(path_arg) < 4 or len(path_arg) > 258 or not (
            path_arg.startswith("`/") and path_arg.endswith("`")
        ):
            continue
        raw_path = path_arg[1:-1]
        matches = list(_ENCODED_PATH_SEGMENT.finditer(raw_path))
        if not matches or len(matches) > 3 or len(matches) != raw_path.count("${"):
            continue
        if any(
            _SENSITIVE.search(match.group("field"))
            or is_sensitive_name(match.group("field"))
            for match in matches
        ):
            continue
        path = _ENCODED_PATH_SEGMENT.sub(lambda match: "{" + match.group("field") + "}", raw_path)
        if (
            _TEMPLATED_PATH.fullmatch(path) is None
            or any(segment in {".", ".."} for segment in path.split("/"))
            or _STATIC_RESOURCE.search(path)
        ):
            continue
        query = _object_fields(args[1])
        if query is None or not 1 <= len(query) <= 8 or any(
            _SAFE_PARAMETER.fullmatch(name) is None
            or _SENSITIVE.search(name)
            or is_sensitive_name(name)
            or re.fullmatch(r"[A-Za-z_$][\w$]{0,79}", value.strip()) is None
            for name, value in query.items()
        ):
            continue
        leads.append((path, tuple(query), function))
    return leads, capped


def _visible_templated_call(script: str, position: int, function: str) -> bool:
    """Check a short containing function when a minified expression has no reset point.

    Whole-bundle lexers can lose synchronization on JavaScript regex/division;
    the existing short-window check can start inside a preceding long string.
    A nearby function definition gives a bounded code start in that case.
    """
    if _locally_visible_call(script, position):
        return True
    bound = max(0, position - _MAX_CALL_CHARS)
    definitions = list(_FUNCTION_DEFINITION.finditer(script, bound, position))
    if not definitions:
        return False
    start = definitions[-1].start()
    if not _locally_visible_call(script, start):
        return False
    local_code, _ = _js_code_and_route_literals(
        script[start:position + len(function)]
    )
    return local_code[-len(function):] == function


def _locally_visible_call(script: str, position: int) -> bool:
    """Reject nearby quoted decoys without trusting a whole-bundle JS lexer.

    A semicolon or newline inside a string is not a safe lexer restart point.
    Start from the earliest nearby boundary so a later delimiter inside a
    string cannot turn the remaining quoted text into apparent code.
    Whole-bundle masking is unreliable for regex literals in minified bundles.
    """
    bound = max(0, position - 512)
    start = (
        0
        if bound == 0
        else next(
            (index + 1 for index in range(bound, position) if script[index] in ";\n"),
            bound,
        )
    )
    quote = ""
    i = start
    while i < position:
        char = script[i]
        if quote:
            if char == "\\" and i + 1 < position:
                i += 2
                continue
            if char == quote:
                quote = ""
        elif char in {'"', "'", "`"}:
            quote = char
        i += 1
    return not quote


def _object_fields(source: str) -> dict[str, str] | None:
    source = source.strip()
    if not (source.startswith("{") and source.endswith("}")):
        return None
    entries = _split_top_level(source[1:-1])
    if entries is None:
        return None
    fields: dict[str, str] = {}
    for entry in entries:
        match = _OBJECT_PROPERTY.fullmatch(entry)
        if match:
            name = match.group("quoted") or match.group("plain")
            fields[name] = match.group("value") or name
    return fields


def _static_session_storage_key(argument: str, script: str, code: str) -> str | None:
    """Resolve only a literal or one unambiguous assignment in this source."""
    argument = argument.strip()
    literal = re.fullmatch(r"(['\"])([A-Za-z0-9_.-]{1,80})\1", argument)
    if literal:
        return literal[2]
    if _STORAGE_IDENTIFIER.fullmatch(argument) is None:
        return None
    assignment = re.compile(rf"(?<![\w$]){re.escape(argument)}\s*=")
    positions = list(assignment.finditer(code))
    if len(positions) != 1:
        return None
    match = re.match(
        rf"{re.escape(argument)}\s*=\s*(['\"])([A-Za-z0-9_.-]{{1,80}})\1",
        script[positions[0].start():],
    )
    return match[2] if match else None


def _session_storage_leads(script: str) -> list[tuple[str, str]]:
    """List static JSON object token fields; actual login must confirm a token."""
    code, _ = _js_code_and_route_literals(script)
    leads: list[tuple[str, str]] = []
    for index, match in enumerate(_SESSION_SET_ITEM.finditer(code)):
        if index >= _MAX_CALL_SITES:
            break
        arguments = _call_arguments(script, match.end() - 1)
        if arguments is None or len(arguments) != 2:
            continue
        key = _static_session_storage_key(arguments[0], script, code)
        if key is None or _STORAGE_KEY.fullmatch(key) is None:
            continue
        value = arguments[1].strip()
        serializer = re.match(r"JSON\s*\.\s*stringify\s*\(", value)
        if serializer is None:
            continue
        inner = _balanced_inner(value, serializer.end() - 1, "(")
        if inner is None or value[serializer.end() + len(inner) + 1:].strip():
            continue
        serialized = _split_top_level(inner)
        if serialized is None or len(serialized) != 1:
            continue
        object_literal = serialized[0].strip()
        if not (object_literal.startswith("{") and object_literal.endswith("}")):
            continue
        entries = _split_top_level(object_literal[1:-1])
        if entries is None:
            continue
        names: set[str] = set()
        token_fields: list[str] = []
        for entry in entries:
            property_match = _OBJECT_PROPERTY.fullmatch(entry)
            if property_match is None or property_match.group("value") is None:
                token_fields = []
                break
            name = property_match.group("quoted") or property_match.group("plain")
            if name in names:
                token_fields = []
                break
            names.add(name)
            value_expression = property_match.group("value").strip()
            if (
                _TOKEN_FIELD.fullmatch(name)
                and re.fullmatch(
                    r"[A-Za-z_$][\w$]{0,79}\s*(?:\.|\?\.)\s*"
                    r"[A-Za-z_$][\w$]{0,79}", value_expression,
                )
            ):
                token_fields.append(name)
        if len(token_fields) == 1 and (key, token_fields[0]) not in leads:
            leads.append((key, token_fields[0]))
    return leads


def _nearby_member_names(script: str, position: int, variable: str) -> list[str]:
    """Use only explicit accesses in the same short arrow-method expression."""
    window = script[max(0, position - 1024) : position]
    arrows = list(_ARROW_PARAMETER.finditer(window))
    if not arrows or arrows[-1].group("parameter") != variable:
        return []
    suffix = window[arrows[-1].end() :]
    if ";" in suffix or "}" in suffix:
        return []
    member = re.compile(
        rf"(?<![\w$]){re.escape(variable)}\s*(?:\?\.|\.)\s*"
        r"([A-Za-z_$][\w$]{0,79})\b"
    )
    return list(dict.fromkeys(match.group(1) for match in member.finditer(_code_mask(suffix))))


def _literal_url(source: str) -> str | None:
    """Accept a fixed path and fixed query names; values may be expressions."""
    source = source.strip()
    if not source or source[0] not in {'"', "'", "`"}:
        return None
    quote = source[0]
    for i in range(1, min(len(source), 2050)):
        if source[i] == "\\":
            return None
        if source[i] == quote:
            literal = source[1:i]
            rest = source[i + 1 :].strip()
            if rest and (not rest.startswith("+") or "?" not in literal):
                return None
            if "${" in literal and ("?" not in literal or "${" in literal.split("?", 1)[0]):
                return None
            return literal
        if source[i] in "\r\n":
            return None
    return None


def _literal_method(source: str) -> str | None:
    value = _literal_url(source)
    if value is None or value.upper() not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
        return None
    return value.upper()


def _object_parameter_names(source: str) -> list[str]:
    fields = _object_fields(source)
    return list(fields) if fields is not None else []


def _encoded_body_fields(source: str) -> tuple[str, list[str]] | None:
    source = source.strip()
    for prefix, location in (("JSON.stringify", "json_body"), ("new URLSearchParams", "form_body")):
        if source.startswith(prefix):
            opening = source.find("(", len(prefix))
            if opening != -1:
                args = _call_arguments(source, opening)
                if args:
                    return location, _object_parameter_names(args[0])
    return None


def _request_candidates(
    api: str,
    axios_method: str | None,
    args: list[str],
    base_url: str,
    document_url: str | None,
) -> list[tuple[str, str, str, str]]:
    if not args:
        return []
    config: dict[str, str] | None = None
    body: str | None = None
    if api.lower() == "fetch":
        raw_url = _literal_url(args[0])
        config = _object_fields(args[1]) if len(args) > 1 else None
        method = _literal_method(config["method"]) if config and "method" in config else None
        if config:
            body = config.get("body")
    elif axios_method:
        raw_url = _literal_url(args[0])
        method = axios_method.upper()
        if method in {"POST", "PUT", "PATCH"}:
            body = args[1] if len(args) > 1 else None
            config = _object_fields(args[2]) if len(args) > 2 else None
        else:
            config = _object_fields(args[1]) if len(args) > 1 else None
    else:
        config = _object_fields(args[0])
        raw_url = _literal_url(config["url"]) if config and "url" in config else None
        method = _literal_method(config["method"]) if config and "method" in config else None
        if config:
            body = config.get("data")
    if raw_url is None:
        return []
    if document_url is None and not raw_url.startswith(("/", "http://", "https://")):
        return []
    target = _target(raw_url, document_url or base_url)
    if target is None:
        return []
    http_method = method or "UNKNOWN"
    found = [(http_method, target[0], "query", name) for name in target[1]]
    if config and "params" in config:
        params = _object_fields(config["params"])
        if params:
            found.extend((http_method, target[0], "query", name) for name in params)
    if body:
        if api.lower() == "fetch":
            encoded = _encoded_body_fields(body)
            if encoded:
                location, names = encoded
                found.extend((http_method, target[0], location, name) for name in names)
        else:
            found.extend(
                (http_method, target[0], "json_body", name)
                for name in _object_parameter_names(body)
            )
    return found


def _function_definitions(script: str) -> tuple[dict[str, tuple[list[str], str]], bool]:
    """Read short named functions and arrow assignments, rejecting ambiguous names."""
    definitions: dict[str, list[tuple[list[str], str]]] = {}
    definition_count = 0
    capped = False
    matches = merge(
        _FUNCTION_DEFINITION.finditer(script),
        _ARROW_ASSIGNMENT.finditer(script),
        key=lambda match: match.start(),
    )
    for match in matches:
        if not _locally_visible_call(script, match.start()):
            continue
        opening = match.end() - 1
        parameters = _balanced_inner(script, opening, "(")
        if parameters is None:
            continue
        args = _split_top_level(parameters)
        if args is None:
            continue
        after = opening + len(parameters) + 2
        if match.re is _ARROW_ASSIGNMENT:
            arrow = re.match(r"\s*=>\s*", script[after:after + 16])
            if arrow is None:
                continue
            after += arrow.end()
        else:
            after += len(script[after:after + 16]) - len(script[after:after + 16].lstrip())
        if after >= len(script):
            continue
        if script[after] == "{":
            body = _balanced_inner(script, after, "{")
        elif match.re is _ARROW_ASSIGNMENT:
            call = _IDENTIFIER_CALL.match(script, after)
            if call is None:
                continue
            inner = _balanced_inner(script, call.end() - 1, "(")
            body = script[after : call.end() + len(inner) + 1] if inner is not None else None
        else:
            continue
        if body is None:
            continue
        if definition_count >= _MAX_WRAPPER_DEFINITIONS:
            capped = True
            break
        definitions.setdefault(match.group("function"), []).append((args, body))
        definition_count += 1
    return {name: values[0] for name, values in definitions.items() if len(values) == 1}, capped


def _visible_calls(body: str) -> list[tuple[str, list[str], int]]:
    code = _code_mask(body)
    calls: list[tuple[str, list[str], int]] = []
    for match in _IDENTIFIER_CALL.finditer(body):
        if code[match.start()] == " ":
            continue
        args = _call_arguments(body, match.end() - 1)
        if args is not None:
            calls.append((match.group("function"), args, match.start()))
    return calls


def _method_object_value(source: str, method_arg: str) -> bool:
    fields = _object_fields(source)
    return fields is not None and fields.get("method", "").strip() == method_arg


def _transport_options_use_method(
    body: str, call_position: int, options: str, method_arg: str
) -> bool:
    if _method_object_value(options, method_arg):
        return True
    variable = options.strip()
    if re.fullmatch(r"[A-Za-z_$][\w$]{0,79}", variable) is None:
        return False
    assignment = re.compile(rf"(?<![\w$]){re.escape(variable)}\s*=\s*\{{")
    for match in assignment.finditer(body, 0, call_position):
        source = _balanced_inner(body, match.end() - 1, "{")
        if source is not None and _method_object_value("{" + source + "}", method_arg):
            return True
    return False


def _simple_parameter_name(source: str) -> str | None:
    match = re.fullmatch(
        r"\s*([A-Za-z_$][\w$]{0,79})(?:\s*=\s*.+)?\s*", source, re.S
    )
    return match.group(1) if match else None


def _callee_unshadowed(code: str, parameters: list[str], callee: str) -> bool:
    if any(_simple_parameter_name(value) == callee for value in parameters):
        return False
    return re.search(rf"(?<![.\w$]){re.escape(callee)}\s*=", code) is None


def _query_source(parameters: list[str]) -> tuple[str, str] | None:
    if len(parameters) < 3:
        return None
    config = parameters[2].strip()
    name = _simple_parameter_name(config)
    if name:
        return "config", name
    if config.startswith("{"):
        inner = _balanced_inner(config, 0, "{")
        fields = _object_fields("{" + inner + "}") if inner is not None else None
        alias = fields.get("query", "").strip() if fields else ""
        if re.fullmatch(r"[A-Za-z_$][\w$]{0,79}", alias):
            return "alias", alias
    return None


def _query_reaches_url(
    url_expression: str,
    url_arg: str,
    query_source: tuple[str, str] | None,
    builders: set[str],
) -> bool:
    if query_source is None:
        return False
    kind, name = query_source
    code = _code_mask(url_expression)
    if kind == "config":
        return bool(
            re.search(rf"(?<![\w$]){re.escape(name)}\s*(?:\?\.|\.)\s*query\b", code)
            and "URLSearchParams" in code
        )
    if re.search(rf"\bnew\s+URLSearchParams\s*\(\s*{re.escape(name)}\b", code):
        return True
    return any(
        callee in builders and len(args) >= 2
        and args[0].strip() == url_arg and args[1].strip() == name
        for callee, args, _ in _visible_calls(url_expression)
    )


def _path_normalizer_prefix(parameters: list[str], body: str) -> str | None:
    """Recognize an idempotent literal prefix guarded against double prefixing."""
    if not parameters:
        return None
    path_arg = _simple_parameter_name(parameters[0])
    if path_arg is None:
        return None
    guard = re.search(
        r"\breturn\s+(?P<variable>[A-Za-z_$][\w$]{0,79})\s*===?\s*"
        r"(?P<quote>['\"])(?P<prefix>/[A-Za-z0-9._~/-]{1,127})(?P=quote)"
        r"\s*\|\|\s*(?P=variable)\s*\.\s*startsWith\s*\(\s*"
        r"(?P<second_quote>['\"])(?P=prefix)/(?P=second_quote)\s*\)"
        r"\s*\?\s*(?P=variable)\s*:\s*`(?P=prefix)\$\{(?P=variable)\}`",
        body,
    )
    if guard is None:
        return None
    prefix = guard.group("prefix")
    if any(segment in {"", ".", ".."} for segment in prefix.split("/")[1:]):
        return None
    variable = re.escape(guard.group("variable"))
    path = re.escape(path_arg)
    normalized = re.search(
        rf"\b{variable}\s*=\s*{path}\s*\.\s*startsWith\s*\(\s*"
        rf"(?P<quote>['\"])/(?P=quote)\s*\)\s*\?\s*{path}\s*:\s*`/\$\{{{path}\}}`",
        body[: guard.start()],
    )
    return prefix if normalized else None


def _url_builder_prefixes(
    definitions: dict[str, tuple[list[str], str]],
) -> dict[str, tuple[str, str]]:
    normalizers = {
        name: prefix
        for name, (params, body) in definitions.items()
        if (prefix := _path_normalizer_prefix(params, body)) is not None
    }
    builders: dict[str, tuple[str, str]] = {}
    for name, (params, body) in definitions.items():
        if not params or (path_arg := _simple_parameter_name(params[0])) is None:
            continue
        returned = re.search(
            rf"\breturn\s*`[^`]*\$\{{(?P<normalizer>[A-Za-z_$][\w$]{{0,79}})"
            rf"\s*\(\s*{re.escape(path_arg)}\s*\)\}}[^`]*`",
            body,
        )
        if returned is None:
            continue
        normalizer = returned.group("normalizer")
        if normalizer in normalizers:
            builders[name] = normalizers[normalizer], normalizer
    return builders


def _transport_path_rule(
    expression: str,
    url_arg: str,
    builders: dict[str, tuple[str, str]],
) -> tuple[str, str, str, str]:
    """Return kind, prefix, builder, and normalizer for a transport URL."""
    if expression.strip() == url_arg:
        return "literal", "", "", ""
    for callee, args, _ in _visible_calls(expression):
        if callee in builders and args and args[0].strip() == url_arg:
            prefix, normalizer = builders[callee]
            return "prefix", prefix, callee, normalizer
    # A visible URLSearchParams expression can append a query to the same path.
    code = _code_mask(expression)
    if re.match(rf"\s*{re.escape(url_arg)}\s*\+", code) and "URLSearchParams" in code:
        return "literal", "", "", ""
    return "unresolved", "", "", ""


def _verified_http_wrappers(
    script: str,
) -> tuple[set[str], set[str], dict[str, tuple[str, str, str, str]], bool]:
    """Require a bounded method/path flow to fetch or a validated wrapper."""
    definitions, capped = _function_definitions(script)
    path_builders = _url_builder_prefixes(definitions)
    calls = {name: _visible_calls(body) for name, (_, body) in definitions.items()}
    body_codes = {name: _code_mask(body) for name, (_, body) in definitions.items()}
    query_builders: set[str] = set()
    for name, (params, _body) in definitions.items():
        if len(params) < 2:
            continue
        query_arg = params[1].strip()
        code = body_codes[name]
        if (
            re.fullmatch(r"[A-Za-z_$][\w$]{0,79}", query_arg)
            and "URLSearchParams" in code
            and re.search(rf"\bObject\s*\.\s*entries\s*\(\s*{re.escape(query_arg)}\b", code)
            and ".set(" in code
            and ".toString(" in code
            and "return" in code
        ):
            query_builders.add(name)
    transport_aliases: set[str] = set()
    for name, (params, _) in definitions.items():
        if len(params) != 1 or not params[0].startswith("..."):
            continue
        spread = params[0].strip()
        if any(
            callee in {"fetch", "axios"} and args == [spread]
            and _callee_unshadowed(body_codes[name], params, callee)
            for callee, args, _ in calls[name]
        ):
            transport_aliases.add(name)

    verified: set[str] = set()
    query_verified: set[str] = set()
    path_rules: dict[str, tuple[str, str, str, str]] = {}
    for name, (params, body) in definitions.items():
        if len(params) < 2 or any(
            re.fullmatch(r"[A-Za-z_$][\w$]{0,79}", value) is None
            for value in params[:2]
        ):
            continue
        method_arg, url_arg = params[:2]
        for callee, args, position in calls[name]:
            if (
                callee not in {"fetch", "axios", *transport_aliases}
                or len(args) < 2
                or not _callee_unshadowed(body_codes[name], params, callee)
            ):
                continue
            if re.search(rf"(?<![\w$]){re.escape(url_arg)}(?![\w$])", _code_mask(args[0])) is None:
                continue
            if _transport_options_use_method(body, position, args[1], method_arg):
                verified.add(name)
                path_rules[name] = _transport_path_rule(args[0], url_arg, path_builders)
                if _query_reaches_url(args[0], url_arg, _query_source(params), query_builders):
                    query_verified.add(name)
                break

    # Forwarding wrappers may call another validated wrapper with unchanged
    # method and URL arguments. Four bounded passes cover short minified chains.
    for _ in range(4):
        previous = len(verified)
        for name, (params, _body) in definitions.items():
            if name in verified or len(params) < 2:
                continue
            method_arg, url_arg = params[:2]
            if any(
                callee in verified and len(args) >= 2
                and args[0].strip() == method_arg and args[1].strip() == url_arg
                and _callee_unshadowed(body_codes[name], params, callee)
                for callee, args, _ in calls[name]
            ):
                verified.add(name)
                forwarding = next(
                    (
                        callee for callee, args, _ in calls[name]
                        if callee in verified and callee != name and len(args) >= 2
                        and args[0].strip() == method_arg and args[1].strip() == url_arg
                    ),
                    None,
                )
                path_rules[name] = path_rules.get(forwarding, ("unresolved", "", "", ""))
                if len(params) >= 3:
                    config_arg = _simple_parameter_name(params[2])
                    if any(
                        callee in query_verified and len(args) >= 3
                        and args[0].strip() == method_arg
                        and args[1].strip() == url_arg
                        and config_arg is not None and args[2].strip() == config_arg
                        and _callee_unshadowed(body_codes[name], params, callee)
                        for callee, args, _ in calls[name]
                    ):
                        query_verified.add(name)
        if len(verified) == previous:
            break
    return verified, query_verified, path_rules, capped


def _wrapper_target(
    raw_url: str,
    base_url: str,
    rule: tuple[str, str, str, str] | None,
    wrapper: str,
) -> tuple[tuple[str, list[str]] | None, dict[str, str] | None]:
    kind, prefix, builder, normalizer = rule or ("unresolved", "", "", "")
    if kind == "literal":
        return _target(raw_url, base_url), None
    if kind == "prefix":
        parts = urlsplit(raw_url)
        if not parts.scheme and not parts.netloc and parts.path.startswith("/"):
            path = parts.path
            if path != prefix and not path.startswith(prefix + "/"):
                path = prefix + path
            transformed = urlunsplit(("", "", path, parts.query, parts.fragment))
            return _target(transformed, base_url), {
                "status": "static_prefix_inferred",
                "prefix": prefix,
                "normalizer_function": normalizer,
                "url_builder_function": builder,
                "http_wrapper_function": wrapper,
            }
    return _target(raw_url, base_url), {
        "status": "unresolved_static_path_transform",
        "http_wrapper_function": wrapper,
    }


def _bound_wrapper_queries(
    script: str, query_wrappers: set[str]
) -> tuple[dict[str, tuple[str, tuple[str, ...], str]], bool]:
    """Bind one literal URL argument through one short method wrapper.

    The wrapper itself must show an HTTP-method call and an explicit query
    object whose values are the wrapper's second parameter. No arbitrary
    variable propagation or inferred parameter names are attempted.
    """
    bindings: dict[str, tuple[str, tuple[str, ...], str]] = {}
    capped = False
    for index, assignment in enumerate(_BOUND_WRAPPER.finditer(script)):
        if index >= _MAX_CALL_SITES:
            capped = True
            break
        body = _balanced_inner(script, assignment.end() - 1, "{")
        if body is None:
            continue
        url_arg = assignment.group("url_arg")
        value_arg = assignment.group("value_arg")
        for call in _HTTP_WRAPPER_CALL.finditer(body):
            if call.group("function") not in query_wrappers or not _locally_visible_call(
                body, call.start()
            ):
                continue
            args = _call_arguments(body, body.index("(", call.start(), call.end()))
            if args is None or len(args) < 3 or args[1].strip() != url_arg:
                continue
            config = _object_fields(args[2])
            query = _object_fields(config["query"]) if config and "query" in config else None
            if not query:
                continue
            names = tuple(name for name, value in query.items() if value.strip() == value_arg)
            if names:
                bindings[assignment.group("function")] = (
                    call.group("method").upper(),
                    names,
                    call.group("function"),
                )
                break
    return bindings, capped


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
) -> tuple[
    list[tuple[str, str, str, str, dict[str, str] | None]],
    list[tuple[str, str, dict[str, str] | None]],
    bool,
    bool,
    bool,
]:
    """Extract static API and page-input leads, without claiming a data flow."""
    script = _without_comments(script)
    found: list[tuple[str, str, str, str, dict[str, str] | None]] = []
    endpoints: list[tuple[str, str, dict[str, str] | None]] = []
    verified_wrappers, query_wrappers, path_rules, definitions_capped = (
        _verified_http_wrappers(script)
    )
    path_uncertain = False

    # Only short literal call sites are inspected; the body parser has a fixed budget.
    call_sites_capped = False
    call_sites = 0
    for match in _API_CALL.finditer(script):
        call_sites += 1
        if call_sites > _MAX_CALL_SITES:
            call_sites_capped = True
            break
        if not _locally_visible_call(script, match.start()):
            continue
        args = _call_arguments(script, match.end() - 1)
        if args is not None:
            found.extend(
                (*lead, None)
                for lead in _request_candidates(
                    match.group("api"),
                    match.group("axios_method"),
                    args,
                    base_url,
                    document_url,
                )
            )

    for match in _HTTP_WRAPPER_CALL.finditer(script):
        call_sites += 1
        if call_sites > _MAX_CALL_SITES:
            call_sites_capped = True
            break
        if match.group("function") not in verified_wrappers or not _locally_visible_call(
            script, match.start()
        ):
            continue
        args = _call_arguments(script, script.index("(", match.start(), match.end()))
        if args is None or len(args) < 2:
            continue
        raw_url = _literal_url(args[1])
        if raw_url is None or (
            document_url is None and not raw_url.startswith(("/", "http://", "https://"))
        ):
            continue
        wrapper = match.group("function")
        target, path_info = _wrapper_target(
            raw_url, document_url or base_url, path_rules.get(wrapper), wrapper
        )
        if target is None:
            continue
        path_uncertain |= bool(path_info and path_info["status"].startswith("unresolved"))
        method = match.group("method").upper()
        endpoints.append((method, target[0], path_info))
        found.extend((method, target[0], "query", name, path_info) for name in target[1])
        config = _object_fields(args[2]) if len(args) > 2 else None
        if config and match.group("function") in query_wrappers:
            query = config.get("query") or config.get("params")
            if query:
                names = _object_parameter_names(query)
                if not names and re.fullmatch(r"[A-Za-z_$][\w$]{0,79}", query.strip()):
                    names = _nearby_member_names(script, match.start(), query.strip())
                found.extend((method, target[0], "query", name, path_info) for name in names)

    bindings, bindings_capped = _bound_wrapper_queries(script, query_wrappers)
    definitions_capped |= bindings_capped
    if bindings:
        for match in _IDENTIFIER_CALL.finditer(script):
            binding = bindings.get(match.group("function"))
            if binding is None:
                continue
            call_sites += 1
            if call_sites > _MAX_CALL_SITES:
                call_sites_capped = True
                break
            if not _locally_visible_call(script, match.start()):
                continue
            args = _call_arguments(script, match.end() - 1)
            if args is None or len(args) < 2 or args[1].strip() in {"null", "undefined"}:
                continue
            raw_url = _literal_url(args[0])
            if raw_url is None or (
                document_url is None and not raw_url.startswith(("/", "http://", "https://"))
            ):
                continue
            method, names, wrapper = binding
            target, path_info = _wrapper_target(
                raw_url, document_url or base_url, path_rules.get(wrapper), wrapper
            )
            if target:
                path_uncertain |= bool(
                    path_info and path_info["status"].startswith("unresolved")
                )
                endpoints.append((method, target[0], path_info))
                found.extend(
                    (method, target[0], "query", name, path_info)
                    for name in (*target[1], *names)
                )
    for match in _XHR.finditer(script):
        literal = match.group("literal")
        if "${" in literal:
            continue
        if document_url is None and not literal.startswith(("/", "http://", "https://")):
            continue
        target = _target(literal, document_url or base_url)
        if target:
            found.extend(
                (match.group("method").upper(), target[0], "query", name, None)
                for name in target[1]
            )

    page = _target(document_url, document_url) if document_url is not None else None
    if page:
        for match in _DIRECT_SEARCH_GET.finditer(script):
            found.append(("GET", page[0], "query", match.group(2), None))
        for assignment in _SEARCH_PARAMS_ASSIGN.finditer(script):
            variable = re.escape(assignment.group("variable"))
            getter = re.compile(
                rf"\b{variable}\s*\.get\s*\(\s*(['\"])([A-Za-z_]"
                rf"[A-Za-z0-9_.\-\[\]]{{0,79}})\1\s*\)"
            )
            for match in getter.finditer(script, assignment.end()):
                found.append(("GET", page[0], "query", match.group(2), None))
    return found, endpoints, call_sites_capped, definitions_capped, path_uncertain


def _spa_navigation_paths_for_source(
    record: dict[str, Any], source_url: str, source: str,
) -> list[str]:
    """Return only navigation leads that the JS discovery would expose.

    This is used for bounded retry hints after a browser surface lacks inputs.
    A failure to inspect sensitive fields or inline scripts yields no hints.
    """
    try:
        secrets = harvest_record_secrets([record], min_length=4)
        media_type = _header(record, "response", "content-type")
        if media_type == "text/html":
            parser = _Scripts(source_url)
            parser.feed(source)
            parser.close()
            if parser.changed_base or parser.inline_capped:
                return []
            scripts = [(script, source_url) for script in parser.inline]
        elif media_type in _JS_TYPES:
            scripts = [(source, None)]
        else:
            return []
        routes: dict[str, tuple[str, ...]] = {}
        endpoint_rows: list[dict[str, Any]] = []
        for script, document_url in scripts:
            if len(script) > _MAX_BODY_CHARS:
                return []
            for path, signals in _spa_route_usage(script).items():
                routes[path] = tuple(sorted(set(routes.get(path, ())) | set(signals)))
            _, endpoints, _, _, _ = _js_candidates(script, source_url, document_url)
            for _method, url, path_info in endpoints:
                row: dict[str, Any] = {"url": url}
                if path_info:
                    row["path_resolution"] = path_info["status"]
                    if path_info["status"] == "static_prefix_inferred":
                        row["path_prefix_evidence"] = {
                            key: value for key, value in path_info.items() if key != "status"
                        }
                endpoint_rows.append(row)
        endpoint_paths, transport_source_paths = _spa_excluded_transport_paths(
            endpoint_rows
        )
        return [
            path for path, signals in routes.items()
            if signals and path not in endpoint_paths
            and (path not in transport_source_paths
                 or _strong_navigation_signal(signals))
            and not any(secret in path for secret in secrets)
        ]
    except (ValueError, RecursionError, TypeError):
        return []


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
        endpoint_leads: dict[tuple[str, str], dict[str, Any]] = {}
        session_storage_leads: dict[tuple[str, str], dict[str, Any]] = {}
        templated_endpoints: dict[tuple[str, tuple[str, ...]], dict[str, Any]] = {}
        spa_routes: dict[str, dict[str, Any]] = {}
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
            for storage_key, token_field in _session_storage_leads(script):
                if any(secret in storage_key for secret in secrets):
                    continue
                item = session_storage_leads.setdefault(
                    (storage_key, token_field),
                    {
                        "storage_kind": "sessionStorage",
                        "storage_key": storage_key,
                        "token_field": token_field,
                        "value_shape": "JSON.stringify(object_literal)",
                        "evidence_call_ids": [],
                        "requires_runtime_confirmation": True,
                    },
                )
                if call_id not in item["evidence_call_ids"]:
                    item["evidence_call_ids"].append(call_id)
            template_leads, templates_capped = _templated_endpoint_candidates(script)
            if templates_capped:
                issues.append(f"{call_id}: templated URL call sites capped")
            for path_template, query_names, builder in template_leads:
                if any(
                    secret in path_template or any(secret in name for name in query_names)
                    for secret in secrets
                ):
                    continue
                template = templated_endpoints.setdefault(
                    (path_template, query_names),
                    {
                        "path_template": path_template,
                        "query_parameters": list(query_names),
                        "method": "UNCONFIRMED",
                        "path_resolution": "unresolved_dynamic_segment",
                        "url_builder_function": builder,
                        "requires_rendered_confirmation": True,
                        "evidence_call_ids": [],
                    },
                )
                if call_id not in template["evidence_call_ids"]:
                    template["evidence_call_ids"].append(call_id)
            for route_path, navigation_signals in _spa_route_usage(script).items():
                if any(secret in route_path for secret in secrets):
                    continue
                route = spa_routes.setdefault(
                    route_path,
                    {
                        "route_path": route_path,
                        "route_format": "hash",
                        "hash_router_evidence": "location.hash",
                        "route_usage": "unclassified_literal",
                        "navigation_evidence": [],
                        "observed_in": [],
                        "evidence_call_ids": [],
                        "requires_rendered_confirmation": True,
                    },
                )
                if source not in route["observed_in"]:
                    route["observed_in"].append(source)
                for signal in navigation_signals:
                    if signal not in route["navigation_evidence"]:
                        route["navigation_evidence"].append(signal)
                if route["navigation_evidence"]:
                    route["route_usage"] = "navigation_literal"
                if call_id not in route["evidence_call_ids"]:
                    route["evidence_call_ids"].append(call_id)
            for document_url, page_call_id in document_contexts:
                leads, endpoints, call_sites_capped, definitions_capped, path_uncertain = (
                    _js_candidates(script, base_url, document_url)
                )
                if call_sites_capped:
                    issues.append(f"{call_id}: API call sites capped")
                if definitions_capped:
                    issues.append(f"{call_id}: wrapper definitions capped")
                if path_uncertain:
                    issues.append(f"{call_id}: HTTP wrapper path transform unresolved")
                for method, url, path_info in endpoints:
                    if any(secret in unquote(url) for secret in secrets):
                        continue
                    item = endpoint_leads.setdefault(
                        (method, url),
                        {
                            "method": method,
                            "url": url,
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
                    if path_info:
                        item["path_resolution"] = path_info["status"]
                        if path_info["status"] == "static_prefix_inferred":
                            item["path_prefix_evidence"] = {
                                key: value for key, value in path_info.items() if key != "status"
                            }
                for method, url, location, name, path_info in leads:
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
                    if path_info:
                        item["path_resolution"] = path_info["status"]
                        if path_info["status"] == "static_prefix_inferred":
                            item["path_prefix_evidence"] = {
                                key: value for key, value in path_info.items() if key != "status"
                            }

        all_candidates = list(candidates.values())
        auth_login_leads = [
            item for item in endpoint_leads.values()
            if item["method"] == "POST"
            and _AUTH_LOGIN_PATH.search(urlsplit(item["url"]).path)
        ]
        endpoint_paths, transport_source_paths = _spa_excluded_transport_paths(
            list(endpoint_leads.values())
        )
        named_query_segments = {
            segment.lower()
            for item in all_candidates
            if item["location"] == "query"
            for segment in urlsplit(item["url"]).path.split("/")
            if len(segment) >= 4
        }
        spa_route_leads = sorted(
            (
                item
                for path, item in spa_routes.items()
                if path not in endpoint_paths
                and (path not in transport_source_paths
                     or _strong_navigation_signal(item["navigation_evidence"]))
            ),
            key=lambda item: (
                item["route_usage"] != "navigation_literal",
                -sum(
                    segment.lower() in named_query_segments
                    for segment in item["route_path"].split("/")
                    if segment
                ),
            ),
        )
        refs = [
            {"url": url, "evidence_call_ids": call_ids}
            for url, call_ids in script_refs.items()
            if not any(secret in unquote(url) for secret in secrets)
        ]
        return ToolOutput(_bounded_result(
            ids=ids,
            candidates=all_candidates,
            endpoint_leads=list(endpoint_leads.values()),
            auth_login_leads=auth_login_leads,
            session_storage_leads=list(session_storage_leads.values()),
            templated_endpoint_leads=list(templated_endpoints.values()),
            spa_route_leads=spa_route_leads,
            script_references=refs,
            candidate_limit=candidate_limit,
            refs_capped=refs_capped,
            skipped_sensitive=skipped_sensitive,
            issues=issues,
        ))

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
