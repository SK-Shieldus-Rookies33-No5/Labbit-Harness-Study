"""Collect linked reflected/DOM GET observations with an operator-owned browser."""

from __future__ import annotations

import hashlib
import json
import re
from copy import deepcopy
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qsl, unquote, unquote_plus, urlsplit, urlunsplit

from base_harness.config import PolicyConfig
from base_harness.prompts import load_prompt
from base_harness.redaction import harvest_record_secrets, is_sensitive_name, mask_text, mask_url
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.transactions import REFERENCE_KEY, Record, TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from .browser_runtime import (
    _PROBE_ID,
    BrowserObservationRequest,
    BrowserObservationResult,
    BrowserObserver,
    _result_valid,
    playwright_browser_observer,
)
from .http_chain import _origin, _sent_at
from .verdict import XssObservationStore


def _redacted(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def _html(record: Record) -> str | None:
    request_body = (record.get("request") or {}).get("body") or {}
    execution = record.get("execution") or {}
    response = record.get("response") or {}
    body = response.get("body") or {}
    if (
        (record.get("request") or {}).get("method") != "GET"
        or request_body.get("state") != "not_applicable"
        or request_body.get("text") != ""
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


def _fields(query: str) -> dict[str, str]:
    if ";" in query or re.search(r"%(?![a-fA-F0-9]{2})", query):
        raise ValueError
    pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=True, errors="strict")
    fields = dict(pairs)
    if len(fields) != len(pairs) or any(not k.strip() or is_sensitive_name(k) for k in fields):
        raise ValueError
    for key, value in pairs:
        if any(ord(c) < 32 or ord(c) == 127 for c in key + value) or mask_text(value) != value:
            raise ValueError
    return fields


def _linked(
    baseline: Record, probe: Record, mode: str, probe_id: str, parameter: str
) -> tuple[str | None, list[str]]:
    """Return the probe value and missing evidence, never a vulnerability verdict."""
    missing: list[str] = []
    before, after = baseline.get("request") or {}, probe.get("request") or {}
    baseline_url, probe_url = before.get("url", ""), after.get("url", "")
    try:
        base_parts, probe_parts = urlsplit(baseline_url), urlsplit(probe_url)
        same_page = (
            _origin(baseline_url) is not None
            and _origin(baseline_url) == _origin(probe_url)
            and base_parts.path == probe_parts.path
        )
    except ValueError:
        base_parts, probe_parts = urlsplit(""), urlsplit("")
        same_page = False
    if not same_page or before.get("auth_context_id", "") != after.get("auth_context_id", ""):
        missing.append("동일 출처·경로·인증 맥락의 기준·프로브 GET 요청")
    before_html, after_html = _html(baseline), _html(probe)
    if before_html is None or after_html is None:
        missing.append("완전한 기준·프로브 HTML 응답")
    before_at, after_at = _sent_at(baseline), _sent_at(probe)
    if before_at is None or after_at is None or after_at <= before_at:
        missing.append("기준 요청 이후의 프로브 요청 시각")
    if not _PROBE_ID.fullmatch(probe_id):
        missing.append("유효한 프로브 식별자")

    value: str | None = None
    if mode not in {"reflected", "dom"}:
        return None, ["지원되는 관찰 유형"]
    parts = [base_parts, probe_parts]
    for url, page in zip((baseline_url, probe_url), parts, strict=True):
        path = unquote(page.path, errors="strict")
        if (
            mask_url(url) != url
            or mask_text(path) != path
            or probe_id in path
            or any(seg in {".", ".."} for seg in path.split("/"))
            or path.count("/") != page.path.count("/")
        ):
            raise ValueError
        if mode == "dom":
            _fields(page.query)
    if mode == "dom":
        if base_parts.query != probe_parts.query or before_html != after_html:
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
    elif base_parts.fragment or probe_parts.fragment:
        raise ValueError
    left, right = (_fields(p.query) for p in parts)
    if (
        list(left) != list(right)
        or parameter not in left
        or not parameter
        or [k for k in left if left[k] != right[k]] != [parameter]
        or probe_id in unquote_plus(baseline_url)
        or probe_id not in right[parameter]
        or any(probe_id in k or (k != parameter and probe_id in v) for k, v in right.items())
    ):
        missing.append("하나의 명확한 입력 차이와 프로브가 없는 기준 URL")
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
            value, missing = _linked(
                baseline, probe, mode, probe_id, arguments.get("parameter", "")
            )
        except (ValueError, TypeError, AttributeError):
            return ToolOutput("Invalid or sensitive HTTP evidence", is_error=True)
        if missing or value is None:
            return ToolOutput("HTTP probe chain incomplete: " + "; ".join(missing), is_error=True)
        baseline_url = baseline["request"]["url"]
        probe_url = probe["request"]["url"]
        if (sent_at := _sent_at(probe)) is None or sent_at >= datetime.now(UTC):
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
                    max_requests=60,
                    auth_headers=dict(auth_headers),
                )
            )
            if not isinstance(result, BrowserObservationResult) or not _result_valid(result, 60):
                raise ValueError("incomplete browser observation")
            return result

        try:
            control = observe(baseline_url)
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
        except Exception:
            return ToolOutput("browser observation failed", is_error=True)
        observed_at = datetime.now(UTC)
        if observed_at <= sent_at:
            return ToolOutput("browser observation predates HTTP probe", is_error=True)
        observation = {
            "source_kind": "browser_runtime",
            "observation_kind": mode,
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
                    "baseline_transaction_id": arguments["baseline_call_id"],
                    "source_transaction_id": arguments["probe_call_id"],
                    "display_url": _redacted(probe_url),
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
                "probe_id": {"type": "string", "minLength": 8, "maxLength": 80},
                "parameter": {"type": "string", "minLength": 1},
            },
            "required": ["baseline_call_id", "probe_call_id", "mode", "probe_id", "parameter"],
            "additionalProperties": False,
        },
        handler=handler,
        timeout_s=45,
    )
