"""Collect linked reflected and DOM browser observations from captured HTTP calls."""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import asdict, replace
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qsl, unquote, unquote_plus, urlsplit, urlunsplit

from base_harness.config import PolicyConfig
from base_harness.prompts import load_prompt
from base_harness.redaction import (
    harvest_record_secrets,
    is_sensitive_name,
    mask_text,
    mask_url,
    public_record_digest,
    public_transaction,
)
from base_harness.supersession import (
    REJECTED_SUBJECT,
    carries_credential,
    record_secrets,
    verifier_subject,
)
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.transactions import REFERENCE_KEY, Record, TransactionStore
from base_harness.types import (
    EvidenceRef,
    Finding,
    ToolContext,
    ToolOutput,
    ToolSpec,
    Verdict,
    VerifierSubjectRejection,
)
from base_harness.xss_browser_evidence import browser_requests_complete

from .browser_runtime import (
    _PROBE_ID,
    REFLECTED_BROWSER_MAX_REQUESTS,
    BrowserObservationRequest,
    BrowserObservationResult,
    BrowserObserver,
    NetworkRequestBudgetExceeded,
    _result_valid,
    playwright_browser_observer,
)
from .evidence_criteria import (
    classify_browser_proof,
    is_verified_script_numeric_probe,
    is_verified_script_string_probe,
    is_verified_script_top_level_string_probe,
)
from .http_chain import _origin, _sent_at
from .verdict import XSS_SCAN_SCOPE_MISMATCH, XssObservationStore, bind_xss_scan_finding


def _redacted(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def _xss_subject(
    probe: Record, arguments: Mapping[str, Any],
) -> dict[str, Any] | VerifierSubjectRejection:
    """Iter42 supersession subject of a reflected or DOM verdict: the probe's route and the one
    input the call named; authenticated only when the probe carried a host auth context.
    Credential values observed in the probe record (any length) reject the subject
    (`verifier_subject`), and so does a probe record that cannot be read for credentials. A
    rejection is explicit (`REJECTED_SUBJECT`, not None): the finding's target is the same
    redacted probe route, so falling back to it would rebuild the refused subject.

    The raw probe URL, query and fragment included, is checked before `_redacted` discards
    them: a credential the probe carried in its query (a recognized credential value, or one
    of the record's own credentials echoed under any name) rejects the subject too."""
    parameter = arguments.get("parameter")
    secrets = record_secrets([probe])
    raw_url = probe["request"]["url"]
    if secrets is None or carries_credential(raw_url, secrets):
        return REJECTED_SUBJECT
    return verifier_subject(
        _redacted(raw_url),
        [parameter] if isinstance(parameter, str) else None,
        authenticated=bool(probe["request"].get("auth_context_id")),
        secrets=secrets,
    )


def _verdict_output(finding: Finding, probe: Record, arguments: Mapping[str, Any]) -> ToolOutput:
    """The verdict as the model sees it (unchanged bytes) and, beside it for the host only,
    the supersession subject. A scope-mismatch REVIEW names the planned target, not what was
    collected, so the verifier names no subject (None) and the target rule applies."""
    subject = (
        None if finding.reason_code == XSS_SCAN_SCOPE_MISMATCH
        else _xss_subject(probe, arguments)
    )
    return ToolOutput(
        json.dumps(asdict(finding), ensure_ascii=False), findings=(finding,),
        verifier_subject=subject,
    )


def _blocked_browser_result(result: BrowserObservationResult, probe_id: str) -> ToolOutput:
    """Report bounded path-only diagnostics without treating blocked loads as proof."""
    safe_paths = (
        [
            path
            for path in result.blocked_request_paths
            if isinstance(path, str)
            and len(path) <= 160
            and re.fullmatch(r"[A-Za-z0-9._~/\[\]-]+", path)
            and "?" not in path
            and "#" not in path
            and probe_id not in path
        ]
        if isinstance(result.blocked_request_paths, tuple)
        else []
    )
    detail: dict[str, Any] = {
                "error": "browser requests were blocked by the read-only scope",
                "reason_code": "XSS_BROWSER_BLOCKED_REQUESTS",
                "blocked_requests": result.blocked_requests,
                "blocked_request_paths": safe_paths[:12],
                "requests_seen": (
                    result.requests_seen if type(result.requests_seen) is int else None
                ),
    }
    if isinstance(result.blocked_reason_counts, tuple) and result.blocked_reason_counts:
        detail["blocked_reason_counts"] = {
            reason: count
            for reason, count in result.blocked_reason_counts
            if reason in {
                "request_limit", "non_read_method", "other_origin",
                "path_not_allowed", "invalid_url", "query_not_allowed", "websocket",
            }
            and type(count) is int
            and 0 < count <= 1000
        }
    if isinstance(result.blocked_resource_types, tuple) and result.blocked_resource_types:
        detail["blocked_resource_types"] = {
            kind: count
            for kind, count in result.blocked_resource_types
            if kind in {
                "document", "stylesheet", "script", "image", "font", "xhr", "fetch",
                "media", "other", "manifest", "websocket",
            }
            and type(count) is int
            and 0 < count <= 1000
        }
    if isinstance(result.blocked_other_origins, tuple) and result.blocked_other_origins:
        detail["blocked_other_origins"] = [
            origin
            for origin in result.blocked_other_origins[:6]
            if isinstance(origin, str)
            and re.fullmatch(r"https?://[A-Za-z0-9.:-]{1,200}", origin)
        ]
    return ToolOutput(json.dumps(detail, ensure_ascii=False), is_error=True)


def _post_result_valid(result: BrowserObservationResult, body_sha256: str) -> bool:
    """Validate one POST document load; GET's two-load validator does not apply."""
    if not isinstance(result, BrowserObservationResult):
        return False
    def safe_scalar(value: Any) -> bool:
        return (
            value is None
            or type(value) in {str, int, float, bool}
            and (not isinstance(value, str) or len(value) <= 80)
            and (not isinstance(value, float) or math.isfinite(value))
        )

    return (
        result.observation_complete is True
        and result.render_mode in {"html", "text", "undetermined"}
        and type(result.observation_window_ms) is int
        and 1000 <= result.observation_window_ms <= 10000
        and type(result.requests_seen) is int
        and 1 <= result.requests_seen <= REFLECTED_BROWSER_MAX_REQUESTS
        and type(result.blocked_requests) is int
        and result.blocked_requests == 0
        and all(type(value) is bool for value in (
            result.literal_value_visible,
            result.dom_element_created,
            result.probe_executed,
        ))
        and result.reproduced_after_reload is False
        and safe_scalar(result.probe_before_render)
        and safe_scalar(result.probe_after_render)
        and result.probe_after_reload is None
        and result.navigation_method == "POST"
        and result.navigation_post_count == 1
        and result.navigation_post_body_sha256 == body_sha256
        and isinstance(result.navigation_response_body_sha256, str)
        and re.fullmatch(r"[0-9a-f]{64}", result.navigation_response_body_sha256) is not None
    )


def _html(record: Record, *, method: str = "GET") -> str | None:
    request_body = (record.get("request") or {}).get("body") or {}
    execution = record.get("execution") or {}
    response = record.get("response") or {}
    body = response.get("body") or {}
    if (
        (record.get("request") or {}).get("method") != method
        or request_body.get("state") != (
            "not_applicable" if method == "GET" else "captured"
        )
        or not isinstance(request_body.get("text"), str)
        or (method == "GET" and request_body.get("text") != "")
        or (method == "POST" and not request_body.get("text"))
        or method not in {"GET", "POST"}
        or request_body.get("truncated") is not False
        or type(response.get("status")) is not int
        or response["status"] == 206
        or not 200 <= response["status"] < 300
        or body.get("state") != "captured"
        or body.get("truncated") is not False
        or not isinstance(body.get("text"), str)
        or execution.get("error", True) is not None
        or execution.get("timeout") is not False
        or execution.get("redirects") != []
    ):
        return None
    headers = response.get("headers")
    if not isinstance(headers, list) or not all(
        isinstance(h, dict) and isinstance(h.get("name"), str) and isinstance(h.get("value"), str)
        for h in headers
    ):
        return None
    if any(h["name"].lower() == "content-range" for h in headers):
        return None
    media = [
        h["value"].split(";", 1)[0].strip().lower()
        for h in headers
        if h["name"].lower() == "content-type"
    ]
    return body["text"] if media == ["text/html"] else None


def _verified_script_string_probe(
    baseline: Record, probe: Record, parameter: str, marker: str, value: str | None
) -> bool:
    """Bind the one vetted JS breakout to the original value and script response.

    The planner's template name is not accepted as evidence: this independently
    checks the exact value, captured HTML, and unencoded inline script context.
    """
    if value is None:
        return False
    try:
        original_input = _record_input_fields(baseline)[parameter]
    except (KeyError, TypeError, ValueError):
        return False
    method = (baseline.get("request") or {}).get("method", "GET")
    baseline_html = _html(baseline, method=method)
    probe_html = _html(probe, method=method)
    if (
        method == "GET" and baseline_html is not None and probe_html is not None
        and is_verified_script_top_level_string_probe(
            original_value=original_input, probe_value=value, probe_id=marker,
            baseline_html=baseline_html, probe_html=probe_html,
        )
    ):
        return True
    original, delimiter, _ = value.partition("';}")
    if not delimiter:
        return False
    return (
        baseline_html is not None
        and probe_html is not None
        and is_verified_script_string_probe(
            original_value=original,
            probe_value=value,
            probe_id=marker,
            baseline_html=baseline_html,
            probe_html=probe_html,
        )
    )


def _verified_script_numeric_probe(
    baseline: Record, probe: Record, parameter: str, marker: str, value: str | None
) -> bool:
    """Bind a vetted numeric-function breakout to same-run raw script evidence."""
    if value is None:
        return False
    try:
        original = _record_input_fields(baseline)[parameter]
    except (KeyError, TypeError, ValueError):
        return False
    method = (baseline.get("request") or {}).get("method", "GET")
    baseline_html = _html(baseline, method=method)
    probe_html = _html(probe, method=method)
    return (
        baseline_html is not None
        and probe_html is not None
        and is_verified_script_numeric_probe(
            original_value=original,
            probe_value=value,
            probe_id=marker,
            baseline_html=baseline_html,
            probe_html=probe_html,
        )
    )


def _fields(
    query: str, *, probe_parameter: str | None = None,
    allow_sensitive_helpers: bool = False,
) -> dict[str, str]:
    if (
        ";" in query
        or re.search(r"%(?![a-fA-F0-9]{2})", query)
        or any(ord(char) < 32 or ord(char) == 127 for char in query)
    ):
        raise ValueError
    pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=True, errors="strict")
    fields = dict(pairs)
    if len(fields) != len(pairs) or any(
        not k.strip()
        or (is_sensitive_name(k) and (not allow_sensitive_helpers or k == probe_parameter))
        for k in fields
    ):
        raise ValueError
    for key, value in pairs:
        controls = {c for c in value if ord(c) < 32 or ord(c) == 127}
        if (
            any(ord(c) < 32 or ord(c) == 127 for c in key)
            or (controls and (key != probe_parameter or not controls <= {"\t", "\n", "\r", "\f"}))
            or (mask_text(value) != value and not (
                allow_sensitive_helpers and is_sensitive_name(key) and key != probe_parameter
            ))
        ):
            raise ValueError
    return fields


def _request_content_type(record: Record) -> str | None:
    value = _request_content_type_value(record)
    return value.split(";", 1)[0].strip().lower() if value is not None else None


def _request_content_type_value(record: Record) -> str | None:
    headers = (record.get("request") or {}).get("headers")
    if not isinstance(headers, list):
        return None
    values = [
        item.get("value")
        for item in headers
        if isinstance(item, dict) and str(item.get("name", "")).lower() == "content-type"
    ]
    if len(values) != 1 or not isinstance(values[0], str):
        return None
    return values[0]


def _post_navigation_headers(record: Record) -> dict[str, str]:
    allowed = {"x-csrf-token", "x-xsrf-token", "x-requested-with"}
    headers = (record.get("request") or {}).get("headers") or []
    selected = [
        (header["name"].lower(), header["value"])
        for header in headers
        if isinstance(header, dict)
        and isinstance(header.get("name"), str)
        and header["name"].lower() in allowed
    ]
    if len(selected) != len(dict(selected)) or any(
        not isinstance(value, str) or not 1 <= len(value) <= 2048
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
        for _, value in selected
    ):
        raise ValueError("invalid POST navigation header")
    return dict(selected)


def _json_string_fields(body: str, *, probe_parameter: str | None = None) -> dict[str, str]:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate JSON field")
        return result

    document = json.loads(body, object_pairs_hook=unique)
    if not isinstance(document, dict) or not document:
        raise ValueError("JSON object required")
    if any(
        not isinstance(key, str)
        or not key.strip()
        or is_sensitive_name(key)
        or not isinstance(value, str)
        or mask_text(value) != value
        or any(ord(char) < 32 or ord(char) == 127 for char in key)
        or any(
            ord(char) < 32 or ord(char) == 127
            for char in value
            if key != probe_parameter
        )
        for key, value in document.items()
    ):
        raise ValueError("unsafe JSON field")
    if probe_parameter is not None and any(
        ord(char) < 32 or ord(char) == 127
        for char in document.get(probe_parameter, "")
        if char not in {"\t", "\n", "\r", "\f"}
    ):
        raise ValueError("unsafe probe control")
    return document


def _record_input_fields(record: Record) -> dict[str, str]:
    request = record.get("request") or {}
    if request.get("method") == "POST":
        body = (request.get("body") or {}).get("text")
        if not isinstance(body, str):
            raise ValueError("missing POST body")
        media = _request_content_type(record)
        if media == "application/x-www-form-urlencoded":
            return _fields(body, allow_sensitive_helpers=True)
        if media == "application/json":
            return _json_string_fields(body)
        raise ValueError("unsupported POST body")
    return _fields(urlsplit(request["url"]).query)


def _input_location(mode: str, arguments: dict[str, Any]) -> str:
    location = arguments.get("input_location")
    if location is None:
        location = "query" if mode == "reflected" else "fragment_query"
    if (mode == "reflected" and location not in {"query", "form_body", "json_body"}) or (
        mode == "dom" and location not in {"query", "fragment_query"}
    ):
        raise ValueError("unsupported input location")
    return location


def _linked(
    baseline: Record,
    probe: Record,
    mode: str,
    probe_id: str,
    parameter: str,
    input_location: str | None = None,
) -> tuple[str | None, list[str]]:
    """Return the probe value and missing evidence, never a vulnerability verdict."""
    missing: list[str] = []
    before, after = baseline.get("request") or {}, probe.get("request") or {}
    baseline_url, probe_url = before.get("url", ""), after.get("url", "")
    if mode not in {"reflected", "dom"}:
        return None, ["지원되는 관찰 유형"]
    location = _input_location(mode, {"input_location": input_location})
    request_method = "POST" if location in {"form_body", "json_body"} else "GET"
    try:
        base_parts, probe_parts = urlsplit(baseline_url), urlsplit(probe_url)
        same_page = (
            _origin(baseline_url) is not None
            and _origin(baseline_url) == _origin(probe_url)
            and base_parts.path == probe_parts.path
            and (request_method == "GET" or baseline_url == probe_url)
        )
    except ValueError:
        base_parts, probe_parts = urlsplit(""), urlsplit("")
        same_page = False
    if not same_page or before.get("auth_context_id", "") != after.get("auth_context_id", ""):
        missing.append(f"동일 출처·경로·인증 맥락의 기준·프로브 {request_method} 요청")
    before_html = _html(baseline, method=request_method)
    after_html = _html(probe, method=request_method)
    if before_html is None or after_html is None:
        missing.append("완전한 기준·프로브 HTML 응답")
    before_at, after_at = _sent_at(baseline), _sent_at(probe)
    if before_at is None or after_at is None or after_at < before_at:
        missing.append("기준 요청 이후의 프로브 요청 시각")
    if not _PROBE_ID.fullmatch(probe_id):
        missing.append("유효한 프로브 식별자")

    value: str | None = None
    parts = [base_parts, probe_parts]
    for index, (url, page) in enumerate(zip((baseline_url, probe_url), parts, strict=True)):
        path = unquote(page.path, errors="strict")
        if (
            mask_url(url) != url
            or mask_text(path) != path
            or probe_id in path
            or any(seg in {".", ".."} for seg in path.split("/"))
            or path.count("/") != page.path.count("/")
        ):
            raise ValueError
        if mode == "dom" or request_method == "POST":
            _fields(
                page.query,
                probe_parameter=parameter if index == 1 and location == "query" else None,
            )
    if mode == "dom" and location == "fragment_query":
        if (
            baseline_url.partition("#")[0] != probe_url.partition("#")[0]
            or before_html != after_html
        ):
            missing.append("동일한 서버 GET URL과 HTML")
        parts = [urlsplit(page.fragment) for page in parts]
        if any(
            p.scheme
            or p.netloc
            or p.fragment
            or "#" in page.fragment
            or page.fragment.startswith("//")
            for p, page in zip(parts, (base_parts, probe_parts), strict=True)
        ):
            raise ValueError
        if parts[0].path != parts[1].path or probe_id in unquote(parts[0].path):
            raise ValueError
    elif mode == "dom" and location == "query":
        if "#" in baseline_url or "#" in probe_url:
            raise ValueError
        if before_html != after_html:
            missing.append("동일한 기준·프로브 서버 HTML")
    elif base_parts.fragment or probe_parts.fragment:
        raise ValueError
    if request_method == "POST":
        expected_media = (
            "application/x-www-form-urlencoded"
            if location == "form_body" else "application/json"
        )
        if any(_request_content_type(record) != expected_media for record in (baseline, probe)):
            missing.append("동일한 POST 본문 Content-Type")
        if _request_content_type_value(baseline) != _request_content_type_value(probe):
            missing.append("기준·프로브 POST Content-Type 불일치")
        bodies = [
            (record.get("request") or {}).get("body") or {}
            for record in (baseline, probe)
        ]
        if any(
            body.get("state") != "captured"
            or body.get("truncated") is not False
            or not isinstance(body.get("text"), str)
            for body in bodies
        ):
            missing.append("잘리지 않은 기준·프로브 POST 본문")
            return None, missing
        if is_sensitive_name(parameter):
            raise ValueError("sensitive POST parameter")
        if location == "form_body":
            left = _fields(bodies[0]["text"], allow_sensitive_helpers=True)
            right = _fields(
                bodies[1]["text"], probe_parameter=parameter,
                allow_sensitive_helpers=True,
            )
        else:
            left = _json_string_fields(bodies[0]["text"])
            right = _json_string_fields(bodies[1]["text"], probe_parameter=parameter)
        if baseline_url != probe_url or probe_id in unquote_plus(baseline_url):
            missing.append("동일한 기준·프로브 POST 대상 URL")
    else:
        left = _fields(parts[0].query)
        right = _fields(parts[1].query, probe_parameter=parameter)
    if (
        list(left) != list(right)
        or parameter not in left
        or not parameter
        or [k for k in left if left[k] != right[k]] != [parameter]
        or probe_id in unquote_plus(baseline_url)
        or (request_method == "POST" and probe_id in left[parameter])
        or probe_id not in right[parameter]
        or any(probe_id in k or (k != parameter and probe_id in v) for k, v in right.items())
    ):
        missing.append("하나의 명확한 입력 차이와 프로브가 없는 기준 입력")
    else:
        value = right[parameter]
    if before_html is not None and probe_id in before_html:
        missing.append("프로브가 없는 기준 HTML")
    if after_html is not None and (probe_id in after_html) != (mode == "reflected"):
        missing.append("관찰 유형과 일치하는 서버 HTML")
    return value, missing


def _records(
    store: TransactionStore, context: ToolContext, arguments: dict[str, Any]
) -> tuple[Record, Record] | None:
    baseline_id, probe_id = arguments["baseline_call_id"], arguments["probe_call_id"]
    if (
        baseline_id == probe_id
        or baseline_id not in context.evidence_ids
        or probe_id not in context.evidence_ids
    ):
        return None
    ids = store.ids(context.run_id)
    if (
        baseline_id not in ids or probe_id not in ids
        or ids.index(baseline_id) >= ids.index(probe_id)
    ):
        return None
    baseline, probe = store.get(context.run_id, baseline_id), store.get(context.run_id, probe_id)
    if baseline is None or probe is None:
        return None
    if any(
        record.get("run_id") != context.run_id
        or record.get("transaction_id") != expected
        or REFERENCE_KEY in record
        for record, expected in ((baseline, baseline_id), (probe, probe_id))
    ):
        return None
    return deepcopy(baseline), deepcopy(probe)


def xss_browser_probe_tool(
    store: TransactionStore,
    observations: XssObservationStore,
    observer: BrowserObserver | None = None,
    *,
    policy: PolicyConfig | None = None,
    auth_store: AuthContextStore | None = None,
) -> ToolSpec:
    """Opt-in browser collector; the model supplies references, never observation facts."""

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        if observer is None or observer is playwright_browser_observer:
            return ToolOutput("A network-confined operator observer is required", is_error=True)
        records = _records(store, context, arguments)
        if records is None or policy is None:
            return ToolOutput("linked HTTP records and browser policy are required", is_error=True)
        baseline, probe = records
        mode, probe_id = arguments["mode"], arguments["probe_id"]
        ids = store.ids(context.run_id)
        if (
            context.call_id in ids
            or observations.get(context.run_id, context.call_id) is not None
            or arguments["baseline_call_id"] not in ids
            or arguments["probe_call_id"] not in ids
            or ids.index(arguments["baseline_call_id"]) >= ids.index(arguments["probe_call_id"])
        ):
            return ToolOutput("Invalid observation ID or HTTP collection order", is_error=True)
        try:
            location = _input_location(mode, arguments)
            if location in {"form_body", "json_body"}:
                return ToolOutput(
                    "Use separately approved xss_browser_probe_post calls for POST", is_error=True
                )
            value, missing = _linked(
                baseline, probe, mode, probe_id, arguments.get("parameter", ""), location
            )
        except (ValueError, TypeError, AttributeError):
            return ToolOutput("Invalid or sensitive HTTP evidence", is_error=True)
        if missing or value is None:
            return ToolOutput("HTTP probe chain incomplete: " + "; ".join(missing), is_error=True)
        baseline_url = baseline["request"]["url"]
        probe_url = probe["request"]["url"]
        if (sent_at := _sent_at(probe)) is None or sent_at > datetime.now(UTC):
            return ToolOutput("Invalid HTTP observation time", is_error=True)
        if context.scan_target and context.scan_target not in {_redacted(probe_url), probe_url}:
            return ToolOutput("Browser page differs from the scan target", is_error=True)
        if any(policy.url_scope_error("url", url) for url in (baseline_url, probe_url)):
            return ToolOutput("browser URL outside allowed scope", is_error=True)
        auth_id = probe["request"].get("auth_context_id", "")
        raw_headers = [record["request"].get("headers") for record in records]
        if not all(
            isinstance(items, list)
            and all(
                isinstance(h, dict)
                and isinstance(h.get("name"), str)
                and isinstance(h.get("value"), str)
                for h in items
            )
            for items in raw_headers
        ):
            return ToolOutput("Incomplete captured headers", is_error=True)
        secrets = harvest_record_secrets(records, min_length=1)
        if any(
            secret in unquote_plus(url) for url in (baseline_url, probe_url) for secret in secrets
        ):
            return ToolOutput("Sensitive value in observation URL", is_error=True)
        if not auth_id and any(
            is_sensitive_name(str(header.get("name", "")))
            for headers in raw_headers
            for header in headers
        ):
            return ToolOutput("registered browser auth context required", is_error=True)
        try:
            auth_headers = (
                auth_store.inject(auth_id, probe_url, {}) if auth_id and auth_store else {}
            )
        except AuthContextError:
            return ToolOutput("browser auth context unavailable", is_error=True)
        if auth_id and not auth_headers:
            return ToolOutput("browser auth context unavailable", is_error=True)
        current_headers = {name.lower(): value for name, value in auth_headers.items()}
        expected_headers = sorted(current_headers.items())
        for headers in raw_headers:
            captured = sorted(
                (str(header.get("name", "")).lower(), header.get("value"))
                for header in headers
                if str(header.get("name", "")).lower() in current_headers
                or is_sensitive_name(str(header.get("name", "")))
            )
            if captured != expected_headers:
                return ToolOutput(
                    "Browser credentials differ from stored HTTP calls", is_error=True
                )

        def observe(url: str) -> BrowserObservationResult:
            if auth_id and (
                auth_store is None or auth_store.inject(auth_id, url, {}) != auth_headers
            ):
                raise ValueError("Authentication context changed")
            result = observer(
                BrowserObservationRequest(
                    display_url=url,
                    probe_id=probe_id,
                    observed_value=value,
                    policy=policy,
                    timeout_s=min(context.timeout_s, 20),
                    max_requests=REFLECTED_BROWSER_MAX_REQUESTS,
                    auth_headers=dict(auth_headers),
                    record_blocked_requests=True,
                )
            )
            if isinstance(result, BrowserObservationResult) and (
                type(result.blocked_requests) is int and result.blocked_requests > 0
            ):
                return result
            if not isinstance(result, BrowserObservationResult) or not _result_valid(
                result, REFLECTED_BROWSER_MAX_REQUESTS
            ):
                raise ValueError("incomplete browser observation")
            return result

        try:
            control = observe(baseline_url)
            if control.blocked_requests:
                return _blocked_browser_result(control, probe_id)
            if (
                control.probe_executed
                or control.literal_value_visible
                or control.dom_element_created
                or control.probe_before_render is not None
                or control.probe_after_render is not None
                or control.probe_after_reload is not None
                or control.reproduced_after_reload is not True
            ):
                return ToolOutput("Contaminated browser baseline", is_error=True)
            result = observe(probe_url)
            if result.blocked_requests:
                return _blocked_browser_result(result, probe_id)
        except NetworkRequestBudgetExceeded as exc:
            return ToolOutput(
                json.dumps({
                    "error": "browser network request budget exhausted",
                    "reason_code": exc.reason_code,
                    "limit": exc.limit,
                    "used": exc.used,
                    "denied": exc.denied,
                }),
                is_error=True,
            )
        except Exception as exc:
            kind = type(exc).__name__
            return ToolOutput(
                json.dumps(
                    {
                        "error": "browser observation failed",
                        "reason_code": (
                            "XSS_BROWSER_TIMEOUT"
                            if kind == "TimeoutError"
                            else "XSS_BROWSER_RUNTIME_ERROR"
                        ),
                        "exception_type": (
                            kind
                            if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", kind)
                            else "Error"
                        ),
                    }
                ),
                is_error=True,
            )
        observed_at = datetime.now(UTC)
        if observed_at < sent_at:
            return ToolOutput("browser observation predates HTTP probe", is_error=True)
        observation = {
            "source_kind": "browser_runtime",
            "observation_kind": mode,
            "input_location": location,
            "source_transaction_id": arguments["probe_call_id"],
            "baseline_transaction_id": arguments["baseline_call_id"],
            "baseline_url": baseline_url,
            "display_url": probe_url,
            "observed_value": value,
            "probe_id": probe_id,
            "observed_at": observed_at.isoformat(),
            "baseline_probe_executed": control.probe_executed,
            "baseline_dom_element_created": control.dom_element_created,
            "baseline_literal_value_visible": control.literal_value_visible,
            "baseline_reproduced_after_reload": control.reproduced_after_reload,
            "baseline_observation_complete": control.observation_complete,
            "baseline_observation_window_ms": control.observation_window_ms,
            "render_mode": result.render_mode,
            "literal_value_visible": result.literal_value_visible,
            "dom_element_created": result.dom_element_created,
            "probe_executed": result.probe_executed,
            "reproduced_after_reload": result.reproduced_after_reload,
            "probe_before_render": result.probe_before_render,
            "probe_after_render": result.probe_after_render,
            "probe_after_reload": result.probe_after_reload,
            "observation_complete": result.observation_complete,
            "observation_window_ms": result.observation_window_ms,
            "requests_seen": control.requests_seen + result.requests_seen,
            "blocked_requests": control.blocked_requests + result.blocked_requests,
            "response_modified": False,
            "devtools_injected": False,
        }
        try:
            observations._record_runtime(context.run_id, context.call_id, observation)
        except ValueError:
            return ToolOutput("duplicate browser observation call ID", is_error=True)
        return ToolOutput(
            json.dumps(
                {
                    "observation_call_id": context.call_id,
                    "source_kind": "browser_runtime",
                    "observation_kind": mode,
                    "input_location": location,
                    "baseline_transaction_id": arguments["baseline_call_id"],
                    "source_transaction_id": arguments["probe_call_id"],
                    "display_url": _redacted(probe_url),
                    "http_record_sha256": [
                        public_record_digest(public_transaction(record, context.run_id))
                        for record in records
                    ],
                    "observed_at": observed_at.isoformat(),
                    "observed_value_sha256": hashlib.sha256(value.encode("utf-8")).hexdigest(),
                    "baseline_url_sha256": hashlib.sha256(baseline_url.encode("utf-8")).hexdigest(),
                    "probe_url_sha256": hashlib.sha256(probe_url.encode("utf-8")).hexdigest(),
                    "render_mode": result.render_mode,
                    "baseline_probe_executed": control.probe_executed,
                    "baseline_dom_element_created": control.dom_element_created,
                    "baseline_literal_value_visible": control.literal_value_visible,
                    "baseline_reproduced_after_reload": control.reproduced_after_reload,
                    "baseline_observation_complete": control.observation_complete,
                    "baseline_observation_window_ms": control.observation_window_ms,
                    "probe_executed": result.probe_executed,
                    "dom_element_created": result.dom_element_created,
                    "literal_value_visible": result.literal_value_visible,
                    "reproduced_after_reload": result.reproduced_after_reload,
                    "observation_complete": result.observation_complete,
                    "observation_window_ms": result.observation_window_ms,
                    "response_modified": False,
                    "devtools_injected": False,
                    "blocked_requests": observation["blocked_requests"],
                },
                ensure_ascii=False,
            )
        )

    return ToolSpec(
        name="xss_browser_probe",
        description=load_prompt("tools/xss_browser_probe/description.md"),
        parameters={
            "type": "object",
            "properties": {
                "baseline_call_id": {"type": "string", "minLength": 1},
                "probe_call_id": {"type": "string", "minLength": 1},
                "mode": {"type": "string", "enum": ["reflected", "dom"]},
                "input_location": {
                    "type": "string",
                    "enum": ["query", "fragment_query"],
                },
                "probe_id": {"type": "string", "minLength": 8, "maxLength": 80},
                "parameter": {"type": "string", "minLength": 1},
            },
            "required": ["baseline_call_id", "probe_call_id", "mode", "probe_id", "parameter"],
            "additionalProperties": False,
        },
        handler=handler,
        timeout_s=45,
    )


def xss_browser_probe_post_tool(
    store: TransactionStore,
    observations: XssObservationStore,
    observer: BrowserObserver | None = None,
    *,
    policy: PolicyConfig | None = None,
    auth_store: AuthContextStore | None = None,
) -> ToolSpec:
    """Observe one approved POST document navigation from a linked form-body pair.

    Baseline and probe are separate tool calls. Each invocation consumes its own
    exact POST approval; the browser never repeats a state-changing navigation.
    """

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        if observer is None or observer is playwright_browser_observer or policy is None:
            return ToolOutput("A network-confined operator observer is required", is_error=True)
        if not getattr(context, "approval_ref", ""):
            return ToolOutput("Exact POST browser replay approval is required", is_error=True)
        records = _records(store, context, arguments)
        if records is None:
            return ToolOutput("linked HTTP POST records are required", is_error=True)
        baseline, probe = records
        baseline_id, probe_call_id = arguments["baseline_call_id"], arguments["probe_call_id"]
        ids = store.ids(context.run_id)
        if (
            context.call_id in ids
            or observations.get(context.run_id, context.call_id) is not None
            or baseline_id not in ids
            or probe_call_id not in ids
            or ids.index(baseline_id) >= ids.index(probe_call_id)
        ):
            return ToolOutput("Invalid observation ID or HTTP collection order", is_error=True)
        if arguments["method"] != "POST" or arguments["input_location"] != "form_body":
            return ToolOutput(
                "Only approved form POST document navigation is supported", is_error=True
            )
        try:
            value, missing = _linked(
                baseline, probe, "reflected", arguments["probe_id"],
                arguments["parameter"], "form_body",
            )
        except (ValueError, TypeError, AttributeError):
            return ToolOutput("Invalid or sensitive HTTP POST evidence", is_error=True)
        if missing or value is None:
            return ToolOutput(
                "HTTP POST probe chain incomplete: " + "; ".join(missing), is_error=True
            )
        role = arguments["observation_role"]
        record = baseline if role == "baseline" else probe
        url = record["request"]["url"]
        body = record["request"]["body"]["text"]
        if arguments["url"] != url:
            return ToolOutput("Approved POST URL differs from captured HTTP request", is_error=True)
        if context.scan_target and context.scan_target not in {_redacted(url), url}:
            return ToolOutput("Browser page differs from the scan target", is_error=True)
        try:
            path = urlsplit(url).path or "/"
            browser_policy = replace(
                policy,
                allowed_url_paths=tuple(dict.fromkeys((*policy.allowed_url_paths, path))),
            )
        except (TypeError, ValueError):
            return ToolOutput("Invalid browser POST URL", is_error=True)
        if browser_policy.url_scope_error("url", url) is not None:
            return ToolOutput("browser POST URL outside allowed scope", is_error=True)
        secrets = harvest_record_secrets(records, min_length=1)
        if any(secret in unquote_plus(url) for secret in secrets):
            return ToolOutput("Sensitive value in observation URL", is_error=True)
        auth_id = record["request"].get("auth_context_id", "")
        raw_headers = [(item.get("request") or {}).get("headers") for item in records]
        if not all(
            isinstance(headers, list)
            and all(
                isinstance(header, dict)
                and isinstance(header.get("name"), str)
                and isinstance(header.get("value"), str)
                for header in headers
            )
            for headers in raw_headers
        ):
            return ToolOutput("Incomplete captured headers", is_error=True)
        if not auth_id and any(
            is_sensitive_name(header["name"])
            and header["name"].lower() not in {
                "x-csrf-token", "x-xsrf-token", "x-requested-with",
            }
            for headers in raw_headers for header in headers
        ):
            return ToolOutput("registered browser auth context required", is_error=True)
        try:
            auth_headers = auth_store.inject(auth_id, url, {}) if auth_id and auth_store else {}
        except AuthContextError:
            return ToolOutput("browser auth context unavailable", is_error=True)
        if auth_id and not auth_headers:
            return ToolOutput("browser auth context unavailable", is_error=True)
        expected_headers = sorted((name.lower(), value) for name, value in auth_headers.items())
        try:
            navigation_headers = _post_navigation_headers(record)
        except ValueError:
            return ToolOutput("Invalid captured POST navigation headers", is_error=True)
        navigation_names = {"x-csrf-token", "x-xsrf-token", "x-requested-with"}
        for headers in raw_headers:
            captured = sorted(
                (header["name"].lower(), header["value"])
                for header in headers
                if header["name"].lower() in {name for name, _ in expected_headers}
                or (
                    is_sensitive_name(header["name"])
                    and header["name"].lower() not in navigation_names
                )
            )
            if captured != expected_headers:
                return ToolOutput(
                    "Browser credentials differ from stored HTTP calls", is_error=True
                )
        sent_at = _sent_at(record)
        if sent_at is None or sent_at >= datetime.now(UTC):
            return ToolOutput("Invalid HTTP POST observation time", is_error=True)
        try:
            result = observer(
                BrowserObservationRequest(
                    display_url=url,
                    probe_id=arguments["probe_id"],
                    observed_value=value,
                    policy=browser_policy,
                    timeout_s=min(context.timeout_s, 30),
                    max_requests=REFLECTED_BROWSER_MAX_REQUESTS,
                    auth_headers=auth_headers,
                    record_blocked_requests=True,
                    baseline_control=role == "baseline",
                    request_method="POST",
                    request_body=body,
                    request_content_type=_request_content_type_value(record),
                    post_replay_approval_ref=context.approval_ref,
                    navigation_headers=navigation_headers,
                )
            )
        except NetworkRequestBudgetExceeded as exc:
            return ToolOutput(json.dumps({
                "error": "browser network request budget exhausted",
                "reason_code": exc.reason_code,
                "limit": exc.limit, "used": exc.used, "denied": exc.denied,
            }), is_error=True)
        except Exception as exc:
            kind = type(exc).__name__
            return ToolOutput(json.dumps({
                "error": "POST browser observation failed",
                "reason_code": (
                    "XSS_BROWSER_TIMEOUT" if kind == "TimeoutError"
                    else "XSS_BROWSER_RUNTIME_ERROR"
                ),
                "exception_type": (
                    kind if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", kind) else "Error"
                ),
            }), is_error=True)
        if not isinstance(result, BrowserObservationResult):
            return ToolOutput("Incomplete POST browser observation", is_error=True)
        if result.blocked_requests:
            return _blocked_browser_result(result, arguments["probe_id"])
        body_sha256 = hashlib.sha256(body.encode("utf-8")).hexdigest()
        if not _post_result_valid(result, body_sha256):
            return ToolOutput("POST browser navigation did not match HTTP evidence", is_error=True)
        observed_at = datetime.now(UTC)
        if observed_at <= sent_at:
            return ToolOutput("browser observation predates HTTP POST", is_error=True)
        observation = {
            "source_kind": "browser_runtime",
            "observation_kind": "reflected",
            "request_method": "POST",
            "input_location": "form_body",
            "observation_role": role,
            "source_transaction_id": record["transaction_id"],
            "baseline_transaction_id": baseline_id,
            "probe_transaction_id": probe_call_id,
            "baseline_url": baseline["request"]["url"],
            "display_url": url,
            "observed_value": value,
            "probe_id": arguments["probe_id"],
            "observed_at": observed_at.isoformat(),
            "render_mode": result.render_mode,
            "literal_value_visible": result.literal_value_visible,
            "dom_element_created": result.dom_element_created,
            "probe_executed": result.probe_executed,
            "reproduced_after_reload": result.reproduced_after_reload,
            "probe_before_render": result.probe_before_render,
            "probe_after_render": result.probe_after_render,
            "probe_after_reload": result.probe_after_reload,
            "observation_complete": result.observation_complete,
            "observation_window_ms": result.observation_window_ms,
            "requests_seen": result.requests_seen,
            "blocked_requests": result.blocked_requests,
            "matched_passive_font_blocks": 0,
            "navigation_method": result.navigation_method,
            "navigation_post_count": result.navigation_post_count,
            "navigation_post_body_sha256": result.navigation_post_body_sha256,
            "navigation_response_body_sha256": result.navigation_response_body_sha256,
            "response_modified": False,
            "devtools_injected": False,
        }
        try:
            observations._record_runtime(context.run_id, context.call_id, observation)
        except ValueError:
            return ToolOutput("duplicate browser observation call ID", is_error=True)
        return ToolOutput(json.dumps({
            "observation_call_id": context.call_id,
            "source_kind": "browser_runtime",
            "observation_kind": "reflected",
            "request_method": "POST",
            "input_location": "form_body",
            "observation_role": role,
            "baseline_transaction_id": baseline_id,
            "source_transaction_id": record["transaction_id"],
            "display_url": _redacted(url),
            "http_record_sha256": public_record_digest(public_transaction(record, context.run_id)),
            "observed_value_sha256": hashlib.sha256(value.encode("utf-8")).hexdigest(),
            "navigation_post_body_sha256": body_sha256,
            "navigation_response_body_sha256": result.navigation_response_body_sha256,
            "navigation_post_count": 1,
            "observation_complete": result.observation_complete,
            "probe_executed": result.probe_executed,
            "blocked_requests": 0,
        }, ensure_ascii=False))

    return ToolSpec(
        name="xss_browser_probe_post",
        description=(
            "Observe one approved exact POST form response as a target-origin browser document. "
            "Call once for baseline and once for probe with separate POST approvals; never reloads "
            "or submits another POST. Use xss_verify_reflected with both observation IDs."
        ),
        parameters={
            "type": "object",
            "properties": {
                "baseline_call_id": {"type": "string", "minLength": 1},
                "probe_call_id": {"type": "string", "minLength": 1},
                "probe_id": {"type": "string", "minLength": 8, "maxLength": 80},
                "parameter": {"type": "string", "minLength": 1},
                "input_location": {"type": "string", "const": "form_body"},
                "observation_role": {"type": "string", "enum": ["baseline", "probe"]},
                "method": {"type": "string", "const": "POST"},
                "url": {"type": "string", "minLength": 1},
            },
            "required": [
                "baseline_call_id", "probe_call_id", "probe_id", "parameter",
                "input_location", "observation_role", "method", "url",
            ],
            "additionalProperties": False,
        },
        handler=handler,
        mutating=True,
        url_params=("url",),
        timeout_s=45,
    )


def _time(value: Any) -> datetime | None:
    try:
        result = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    return result if result.tzinfo is not None else None


def _post_observation_matches(
    observation: dict[str, Any], *, record: Record, role: str,
    baseline_id: str, probe_call_id: str, marker: str, value: str,
) -> bool:
    request = record["request"]
    body = request["body"]["text"]
    observed_at, sent_at = _time(observation.get("observed_at")), _sent_at(record)
    window = observation.get("observation_window_ms")
    return (
        observation.get("source_kind") == "browser_runtime"
        and observation.get("observation_kind") == "reflected"
        and observation.get("request_method") == "POST"
        and observation.get("input_location") == "form_body"
        and observation.get("observation_role") == role
        and observation.get("source_transaction_id") == record["transaction_id"]
        and observation.get("baseline_transaction_id") == baseline_id
        and observation.get("probe_transaction_id") == probe_call_id
        and observation.get("baseline_url") == request["url"]
        and observation.get("display_url") == request["url"]
        and observation.get("observed_value") == value
        and observation.get("probe_id") == marker
        and observation.get("navigation_method") == "POST"
        and observation.get("navigation_post_count") == 1
        and observation.get("navigation_post_body_sha256")
            == hashlib.sha256(body.encode("utf-8")).hexdigest()
        and isinstance(observation.get("navigation_response_body_sha256"), str)
        and re.fullmatch(r"[0-9a-f]{64}", observation["navigation_response_body_sha256"])
            is not None
        and observation.get("observation_complete") is True
        and type(window) is int and 1000 <= window <= 10000
        and type(observation.get("requests_seen")) is int
        and 1 <= observation["requests_seen"] <= REFLECTED_BROWSER_MAX_REQUESTS
        and browser_requests_complete(observation)
        and observation.get("response_modified") is False
        and observation.get("devtools_injected") is False
        and all(
            value is None or type(value) in {str, int, float, bool}
            for value in (
                observation.get("probe_before_render"),
                observation.get("probe_after_render"),
            )
        )
        and observed_at is not None and sent_at is not None and observed_at > sent_at
    )


def _post_browser_verdict(
    observation: dict[str, Any], *, script_string_probe: bool,
    script_numeric_probe: bool,
) -> tuple[Verdict, str]:
    """Classify one target-origin POST navigation without replaying the write."""
    before = observation.get("probe_before_render")
    after = observation.get("probe_after_render")
    if (
        observation.get("render_mode") == "html"
        and observation.get("dom_element_created") is True
        and observation.get("probe_executed") is True
        and before is None
        and after not in (None, False, 0, "")
    ):
        return Verdict.FAIL, "XSS_BROWSER_EXECUTION"
    if (
        (script_string_probe or script_numeric_probe)
        and observation.get("render_mode") == "undetermined"
        and observation.get("dom_element_created") is False
        and observation.get("literal_value_visible") is False
        and observation.get("probe_executed") is True
        and before is None
        and type(after) is int and after == 1
    ):
        return Verdict.FAIL, "XSS_BROWSER_EXECUTION"
    if (
        observation.get("render_mode") == "text"
        and observation.get("literal_value_visible") is True
        and observation.get("dom_element_created") is False
        and observation.get("probe_executed") is False
        and before is None and after is None
    ):
        return Verdict.PASS, "XSS_BROWSER_SAFE_RENDER"
    return Verdict.REVIEW, "XSS_BROWSER_CONFLICT"


def _verify_post_reflected(
    arguments: dict[str, Any], context: ToolContext,
    store: TransactionStore, observations: XssObservationStore,
    location: str,
) -> ToolOutput:
    records = _records(store, context, arguments)
    if records is None:
        return ToolOutput("Use distinct successful POST calls from this run", is_error=True)
    baseline, probe = records
    baseline_id, probe_call_id = arguments["baseline_call_id"], arguments["probe_call_id"]
    marker = arguments["probe_id"]
    try:
        value, missing = _linked(
            baseline, probe, "reflected", marker, arguments["parameter"], location
        )
    except (ValueError, TypeError, AttributeError):
        return ToolOutput("Invalid or sensitive POST evidence", is_error=True)
    if any(
        secret in unquote_plus(record["request"]["url"])
        for secret in harvest_record_secrets(records, min_length=1)
        for record in records
    ):
        return ToolOutput("Sensitive value in evidence URL", is_error=True)
    baseline_observation_id = arguments.get("baseline_observation_call_id")
    probe_observation_id = arguments.get("observation_call_id")
    control: dict[str, Any] | None = None
    observed: dict[str, Any] | None = None
    if location == "json_body":
        missing.append("JSON POST 응답의 실제 출처 브라우저 문서 관찰")
    elif baseline_observation_id is None or probe_observation_id is None:
        missing.append("기준·프로브 POST를 각각 승인해 얻은 브라우저 관찰")
    else:
        observation_ids = {baseline_observation_id, probe_observation_id}
        if (
            len(observation_ids) != 2
            or observation_ids & {baseline_id, probe_call_id}
            or not observation_ids <= context.evidence_ids
            or any(store.get(context.run_id, item) is not None for item in observation_ids)
        ):
            return ToolOutput("Use two distinct successful POST browser calls", is_error=True)
        control = observations.get(context.run_id, baseline_observation_id)
        observed = observations.get(context.run_id, probe_observation_id)
        if control is None or observed is None:
            return ToolOutput("POST browser observation missing from this run", is_error=True)
        if value is None or not (
            _post_observation_matches(
                control, record=baseline, role="baseline",
                baseline_id=baseline_id, probe_call_id=probe_call_id,
                marker=marker, value=value,
            )
            and _post_observation_matches(
                observed, record=probe, role="probe",
                baseline_id=baseline_id, probe_call_id=probe_call_id,
                marker=marker, value=value,
            )
            and _time(control["observed_at"]) < _time(observed["observed_at"])
        ):
            missing.append("POST 본문·응답과 브라우저 관찰의 출처·시각 연결")
        if not (
            control.get("probe_executed") is False
            and control.get("dom_element_created") is False
            and control.get("literal_value_visible") is False
            and control.get("probe_before_render") is None
            and control.get("probe_after_render") is None
        ):
            missing.append("프로브 실행이 없는 기준 POST 화면")
    evidence = (
        EvidenceRef(baseline_id, "기준 POST 본문 및 HTML 응답"),
        EvidenceRef(probe_call_id, "프로브 POST 본문 및 HTML 응답"),
        *(
            (EvidenceRef(baseline_observation_id, "기준 POST 브라우저 관찰"),)
            if control is not None else ()
        ),
        *(
            (EvidenceRef(probe_observation_id, "프로브 POST 브라우저 관찰"),)
            if observed is not None else ()
        ),
    )
    script_string_probe = False
    script_numeric_probe = False
    if missing:
        verdict, code = Verdict.REVIEW, "XSS_EVIDENCE_INCOMPLETE"
        rationale = "POST 입력, HTML 응답, 기준·프로브 브라우저 관찰의 연결이 불충분합니다."
    else:
        assert observed is not None
        script_string_probe = _verified_script_string_probe(
            baseline, probe, arguments["parameter"], marker, value
        )
        script_numeric_probe = _verified_script_numeric_probe(
            baseline, probe, arguments["parameter"], marker, value
        )
        verdict, code = _post_browser_verdict(
            observed,
            script_string_probe=script_string_probe,
            script_numeric_probe=script_numeric_probe,
        )
        if verdict is Verdict.FAIL:
            rationale = "프로브 POST 응답이 원래 출처의 브라우저 문서에서 실행됐습니다."
        elif verdict is Verdict.PASS:
            rationale = (
                "해당 POST 프로브가 문자 그대로 표시되고 "
                "단회 브라우저 관찰에서 실행되지 않았습니다."
            )
        else:
            rationale = "POST 응답의 표시·실행 신호가 일관되지 않아 판정할 수 없습니다."
            missing.append("POST 응답의 일관된 브라우저 실행·표시 신호")
    finding = Finding(
        check="xss", verdict=verdict, title="반사형 XSS POST 점검",
        target=_redacted(probe["request"]["url"]), rationale=rationale,
        evidence=evidence, reason_code=code, missing_evidence=tuple(missing),
        limitations=("한 POST 본문 입력과 한 브라우저 표시 경로의 단회 관찰에 한정한다.",),
        remediation=(
            "JavaScript에 입력을 직접 연결하지 말고 문맥에 맞게 직렬화한다."
            if verdict is Verdict.FAIL and (script_string_probe or script_numeric_probe)
            else "사용자 입력을 HTML로 해석하지 말고 텍스트로 삽입한다. "
                 "HTML이 필요하면 문맥별 인코딩과 허용 목록을 적용한다."
        ),
        next_checks=("수정 후 동일 POST 본문과 승인된 브라우저 관찰로 재검증",),
    )
    finding = bind_xss_scan_finding(
        finding, context, variant="reflected",
        observed_targets=[_redacted(probe["request"]["url"])],
    )
    return _verdict_output(finding, probe, arguments)


def _xss_verify_tool(
    mode: str, store: TransactionStore, observations: XssObservationStore
) -> ToolSpec:
    """Record a verdict for one linked GET or reflected POST/browser path."""

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        try:
            location = _input_location(mode, arguments)
        except (ValueError, TypeError):
            return ToolOutput("Unsupported XSS input location", is_error=True)
        if mode == "reflected" and location in {"form_body", "json_body"}:
            return _verify_post_reflected(arguments, context, store, observations, location)
        records = _records(store, context, arguments)
        if records is None:
            return ToolOutput("Use distinct successful HTTP calls from this run", is_error=True)
        baseline, probe = records
        baseline_id, probe_id = arguments["baseline_call_id"], arguments["probe_call_id"]
        marker = arguments["probe_id"]
        try:
            value, missing = _linked(
                baseline, probe, mode, marker, arguments["parameter"], location
            )
        except (ValueError, TypeError, AttributeError):
            return ToolOutput("Invalid or sensitive HTTP evidence", is_error=True)
        if any(
            secret in unquote_plus(record["request"]["url"])
            for secret in harvest_record_secrets(records, min_length=1)
            for record in records
        ):
            return ToolOutput("Sensitive value in evidence URL", is_error=True)
        observation_id = arguments.get("observation_call_id")
        observation = None
        if observation_id is not None:
            if (
                observation_id not in context.evidence_ids
                or observation_id
                in {
                    baseline_id,
                    probe_id,
                }
                or store.get(context.run_id, observation_id) is not None
            ):
                return ToolOutput("Use a distinct successful browser call", is_error=True)
            observation = observations.get(context.run_id, observation_id)
            if observation is None:
                return ToolOutput("Browser observation missing from this run", is_error=True)
        if observation is None:
            missing.append("같은 기준·프로브 경로의 브라우저 실행 관찰")
        else:
            observed_at = _time(observation.get("observed_at"))
            sent_at = _sent_at(probe)
            linked = (
                value is not None
                and observation.get("source_kind") == "browser_runtime"
                and observation.get("observation_kind") == mode
                and observation.get("request_method", "GET") == "GET"
                and observation.get("input_location") == location
                and observation.get("source_transaction_id") == probe_id
                and observation.get("baseline_transaction_id") == baseline_id
                and observation.get("baseline_url") == baseline["request"]["url"]
                and observation.get("display_url") == probe["request"]["url"]
                and observation.get("observed_value") == value
                and observation.get("probe_id") == marker
                and observation.get("baseline_probe_executed") is False
                and observation.get("baseline_dom_element_created") is False
                and observation.get("baseline_literal_value_visible") is False
                and observation.get("baseline_reproduced_after_reload") is True
                and observation.get("baseline_observation_complete") is True
                and type(observation.get("baseline_observation_window_ms")) is int
                and 1000 <= observation["baseline_observation_window_ms"] <= 10000
                and observation.get("observation_complete") is True
                and observation.get("response_modified") is False
                and observation.get("devtools_injected") is False
                and observation.get("blocked_requests") == 0
                and type(observation.get("observation_window_ms")) is int
                and 1000 <= observation["observation_window_ms"] <= 10000
                and observed_at is not None
                and sent_at is not None
                and observed_at >= sent_at
            )
            if not linked:
                missing.append("HTTP 입력·응답과 무변조 브라우저 관찰의 출처·시각 연결")
        evidence = (
            EvidenceRef(baseline_id, "기준 GET 및 HTML 응답"),
            EvidenceRef(probe_id, "프로브 GET 및 HTML 응답"),
            *((EvidenceRef(observation_id, "브라우저 기준·프로브 관찰"),) if observation else ()),
        )
        script_string_probe = False
        script_numeric_probe = False
        if missing:
            verdict, code = Verdict.REVIEW, "XSS_EVIDENCE_INCOMPLETE"
            rationale = "입력, HTML 응답, 브라우저 관찰의 연결이 불충분합니다."
        else:
            script_string_probe = mode == "reflected" and _verified_script_string_probe(
                baseline, probe, arguments["parameter"], marker, value
            )
            script_numeric_probe = mode == "reflected" and _verified_script_numeric_probe(
                baseline, probe, arguments["parameter"], marker, value
            )
            proof = classify_browser_proof(
                observation,
                baseline_required=True,
                verified_script_string_probe=script_string_probe,
                verified_script_numeric_probe=script_numeric_probe,
            )
            verdict, code = proof.verdict, proof.reason_code
            if verdict is Verdict.FAIL:
                if script_string_probe and observation.get("dom_element_created") is False:
                    rationale = (
                        "검토된 JavaScript 문자열 탈출 프로브가 인라인 스크립트에서 "
                        "실행됐고 재방문 후에도 재현됐습니다."
                    )
                elif script_numeric_probe and observation.get("dom_element_created") is False:
                    rationale = (
                        "검토된 JavaScript 숫자 표현식 탈출 프로브가 인라인 스크립트에서 "
                        "실행됐고 재방문 후에도 재현됐습니다."
                    )
                else:
                    rationale = (
                        "기준 화면에서는 실행되지 않았고 "
                        "프로브 화면의 실행이 재방문 후 재현됐습니다."
                    )
            elif verdict is Verdict.PASS:
                rationale = "프로브 값이 문자 그대로 표시됐고 관찰과 재방문 동안 실행이 없었습니다."
            elif code == "XSS_BROWSER_INCOMPLETE":
                rationale = (
                    "브라우저 관찰이 누락되거나 완료되지 않아 실행 여부를 확정할 수 없습니다."
                )
                missing.append("기준·프로브 화면의 완료된 브라우저 관찰 기록")
            else:
                rationale = "브라우저 표시 또는 실행 관찰이 불완전하거나 충돌합니다."
                missing.append("표시 방식과 실행 여부의 일관된 재현")
        finding = Finding(
            check="xss",
            verdict=verdict,
            title=f"{'반사형' if mode == 'reflected' else 'DOM'} XSS 점검",
            target=_redacted(probe["request"]["url"]),
            rationale=rationale,
            evidence=evidence,
            reason_code=code,
            missing_evidence=tuple(missing),
            limitations=("한 GET 입력과 한 브라우저 표시 경로에 한정한다.",),
            remediation=(
                "JavaScript 코드에 사용자 입력을 직접 연결하지 말고 문맥에 맞게 "
                "직렬화한다. 숫자 식별자는 숫자로 검증한다."
                if verdict is Verdict.FAIL and mode == "reflected" and (
                    script_string_probe or script_numeric_probe
                )
                else "사용자 입력을 HTML로 해석하지 말고 텍스트로 삽입한다. "
                "HTML이 필요하면 문맥별 인코딩과 허용 목록을 적용한다."
            ),
            next_checks=("수정 후 동일 기준·프로브 요청과 브라우저 관찰로 재검증",),
        )
        finding = bind_xss_scan_finding(
            finding,
            context,
            variant=mode,
            observed_targets=[_redacted(probe["request"]["url"])],
        )
        return _verdict_output(finding, probe, arguments)

    return ToolSpec(
        name=f"xss_verify_{mode}",
        description=load_prompt(f"tools/xss_verify_{mode}/description.md"),
        parameters={
            "type": "object",
            "properties": {
                "baseline_call_id": {"type": "string", "minLength": 1},
                "probe_call_id": {"type": "string", "minLength": 1},
                "probe_id": {"type": "string", "minLength": 8, "maxLength": 80},
                "parameter": {"type": "string", "minLength": 1},
                "input_location": {
                    "type": "string",
                    "enum": (
                        ["query", "form_body", "json_body"]
                        if mode == "reflected" else ["query", "fragment_query"]
                    ),
                },
                "observation_call_id": {"type": "string", "minLength": 1},
                "baseline_observation_call_id": {"type": "string", "minLength": 1},
            },
            "required": ["baseline_call_id", "probe_call_id", "probe_id", "parameter"],
            "additionalProperties": False,
        },
        handler=handler,
    )


def xss_verify_reflected_tool(
    store: TransactionStore, observations: XssObservationStore
) -> ToolSpec:
    return _xss_verify_tool("reflected", store, observations)


def xss_verify_dom_tool(store: TransactionStore, observations: XssObservationStore) -> ToolSpec:
    return _xss_verify_tool("dom", store, observations)
