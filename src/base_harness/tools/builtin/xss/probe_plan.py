"""Build one bounded XSS probe from a same-run benign marker response.

Planning is read-only. The caller must execute the returned request through the
normal HTTP Tool and then collect browser evidence before asking a verifier for
a verdict. The operator, rather than the model, declares which GET targets may
be repeated without a state change.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any
from urllib.parse import quote, unquote_plus, urlsplit, urlunsplit
from uuid import uuid4

from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from .xss_context import xss_reflection_context_tool

_MARKER = re.compile(r"[A-Za-z0-9_-]{8,80}\Z")
_NAME = re.compile(r"[A-Za-z0-9_.:-]{1,80}\Z")
_SOURCE = "internal:benign-browser-variable-probe-v1"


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


def _replace_marker(url: str, parameter: str, marker: str, payload: str) -> str | None:
    """Replace the one marked query value while preserving other raw fields."""
    parts = urlsplit(url)
    query = _replace_query_value(parts.query, parameter, marker, payload)
    if query is None:
        return None
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def _replace_query_value(query: str, parameter: str, marker: str, payload: str) -> str | None:
    fields = query.split("&") if query else []
    matches: list[int] = []
    for index, field in enumerate(fields):
        raw_name, _, raw_value = field.partition("=")
        if unquote_plus(raw_name) == parameter:
            if unquote_plus(raw_value) != marker:
                return None
            matches.append(index)
        elif marker in unquote_plus(raw_value):
            return None
    if len(matches) != 1:
        return None
    raw_name, _, _ = fields[matches[0]].partition("=")
    fields[matches[0]] = raw_name + "=" + quote(payload, safe="")
    return "&".join(fields)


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


def xss_probe_plan_tool(
    store: TransactionStore,
    *,
    repeat_safe_targets: tuple[str, ...] = (),
    id_factory: Callable[[], str] = lambda: uuid4().hex,
) -> ToolSpec:
    """Plan reflected-query or query/fragment-query DOM probes for repeat-safe paths.

    Stored mode returns explicit prerequisites until its generic evidence
    contract exists; it never produces a misleading probe URL.
    """
    trusted_targets = {_target(url) for url in repeat_safe_targets}
    trusted_targets.discard(None)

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

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        mode = arguments["mode"]
        if mode == "stored":
            return review(
                "XSS_MODE_PLAN_NOT_IMPLEMENTED",
                "승인된 쓰기, 후속 조회·표시, 원상 복구 경로의 연결",
            )
        if mode not in {"reflected", "dom"}:
            return review("XSS_INVALID_MODE", "지원되는 XSS 점검 모드")
        input_location = arguments.get(
            "input_location", "query" if mode == "reflected" else "fragment_query"
        )
        if input_location not in {"query", "fragment_query"} or (
            mode == "reflected" and input_location != "query"
        ):
            return review("XSS_INVALID_INPUT_LOCATION", "점검 모드와 일치하는 입력 위치")

        call_id = arguments["marker_call_id"]
        marker = arguments["marker"]
        parameter = arguments["parameter"]
        if not _MARKER.fullmatch(marker) or not _NAME.fullmatch(parameter):
            return review("XSS_INVALID_INPUT", "유효한 고유 마커와 query 파라미터 이름")
        if call_id not in context.evidence_ids:
            return review("XSS_MARKER_RECORD_MISSING", "같은 실행의 성공한 마커 HTTP 호출")
        record = store.get(context.run_id, call_id)
        if record is None:
            return review("XSS_MARKER_RECORD_MISSING", "같은 실행의 저장된 마커 HTTP 기록")
        request = record.get("request") or {}
        url = request.get("url")
        if request.get("method") != "GET" or not isinstance(url, str):
            return review("XSS_UNSUPPORTED_INPUT_SURFACE", "GET 입력이 포함된 HTTP 기록")
        target = _target(url)
        if target is None:
            return review("XSS_INVALID_TARGET", "유효한 HTTP 대상 URL")
        if target not in trusted_targets:
            return review(
                "XSS_GET_SIDE_EFFECT_UNKNOWN",
                "운영자가 반복 조회해도 상태가 바뀌지 않는다고 확인한 정확한 GET 대상",
            )
        if mode == "dom" and input_location == "query" and urlsplit(url).fragment:
            return review(
                "XSS_INPUT_LOCATION_AMBIGUOUS",
                "query 기반 DOM 점검에서는 fragment가 없는 마커 URL",
            )
        replace = (
            _replace_marker if input_location == "query" else _replace_fragment_marker
        )
        if replace(url, parameter, marker, marker) is None:
            return review(
                "XSS_MARKER_INPUT_MISMATCH",
                "한 query 또는 fragment-query 파라미터에만 고유 마커를 넣은 HTTP 요청",
            )

        context_output = xss_reflection_context_tool(store).handler(
            {"response_call_id": call_id, "marker": marker}, context
        )
        if context_output.is_error:
            return review("XSS_MARKER_CONTEXT_MISSING", "완전한 마커 HTML 응답")
        analysis = json.loads(context_output.content)
        if mode == "reflected":
            if analysis["analysis_status"] != "analyzed":
                return review(
                    "XSS_MARKER_CONTEXT_MISSING",
                    "완전한 HTML 응답에서 분류된 고유 마커 반사 문맥",
                )
            contexts = analysis["contexts"]
            if len(contexts) != 1 or contexts[0]["context"] != "html_text":
                return review(
                    "XSS_CONTEXT_TEMPLATE_UNAVAILABLE",
                    "단일 HTML 텍스트 반사 문맥에 적용 가능한 검토된 프로브",
                )
            original_context = contexts[0]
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
            value = f"<script>window.{probe_id}=1</script>"
            tag = "script"
            template_id = "html_text_script_variable_v1"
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
            value = f"<svg onload=window.{probe_id}=1>"
            tag = "svg"
            template_id = "fragment_svg_variable_v1"
        probe_url = replace(url, parameter, marker, value)
        assert probe_url is not None
        request_arguments = {"url": probe_url}
        auth_context_id = request.get("auth_context_id")
        if auth_context_id:
            if not isinstance(auth_context_id, str):
                return review("XSS_AUTH_CONTEXT_INVALID", "등록된 인증 맥락 식별자")
            request_arguments["auth_context_id"] = auth_context_id
        return ToolOutput(
            json.dumps(
                {
                    "plan_status": "ready",
                    "reason_code": "XSS_PROBE_PLAN_READY",
                    "mode": mode,
                    "source_call_id": call_id,
                    "target": target,
                    "input": {
                        "method": "GET",
                        "location": input_location,
                        "parameter": parameter,
                    },
                    "original_context": original_context,
                    "probes": [
                        {
                            "template_id": template_id,
                            "source": _SOURCE,
                            "probe_id": probe_id,
                            "value": value,
                            "request_tool": "http_request",
                            "request_arguments": request_arguments,
                            "expected_browser_signal": {
                                "dom_tag": tag,
                                "window_property": probe_id,
                                "value": 1,
                            },
                        }
                    ],
                    "max_probe_requests": 1,
                    "next_tools": [
                        "http_request",
                        "xss_browser_probe",
                        "xss_verify_reflected" if mode == "reflected" else "xss_verify_dom",
                    ],
                    "xss_verdict": "REVIEW",
                    "interpretation": "Plan only; no request sent or browser execution observed",
                },
                ensure_ascii=False,
            )
        )

    return ToolSpec(
        name="xss_probe_plan",
        description=(
            "Read-only XSS probe planner. Derives one safe reflected GET query or DOM "
            "query/fragment-query probe from a same-run benign-marker record on an "
            "operator-confirmed repeat-safe target. Stored mode needs a generic "
            "write/read contract."
        ),
        parameters={
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["reflected", "dom", "stored"]},
                "input_location": {
                    "type": "string",
                    "enum": ["query", "fragment_query"],
                },
                "marker_call_id": {"type": "string", "minLength": 1},
                "marker": {"type": "string", "pattern": "^[A-Za-z0-9_-]{8,80}$"},
                "parameter": {"type": "string", "minLength": 1},
            },
            "required": ["mode", "marker_call_id", "marker", "parameter"],
            "additionalProperties": False,
        },
        handler=handler,
    )
