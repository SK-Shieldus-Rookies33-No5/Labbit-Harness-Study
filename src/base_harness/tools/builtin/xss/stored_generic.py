"""Service-neutral stored XSS evidence binding and optional browser observation.

The older nickname-specific tools remain available for existing exercises. These tools
only trust HTTP transactions and program-owned browser observations from the same run.
They do not send a write request or choose a payload.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from base_harness.config import PolicyConfig
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.transactions import Record, TransactionStore
from base_harness.types import EvidenceRef, Finding, ToolContext, ToolOutput, ToolSpec, Verdict

from .browser_runtime import (
    _PROBE_ID,
    BrowserObservationRequest,
    BrowserObservationResult,
    BrowserObserver,
    _result_valid,
    _url_contains_probe,
)
from .evidence_criteria import classify_browser_proof
from .http_chain import _origin, _repeat_safe_plain_get, _sent_at
from .verdict import XssObservationStore, bind_xss_scan_finding


def _body_text(record: Record, *, response: bool) -> str | None:
    section = record.get("response") if response else record.get("request")
    if not isinstance(section, dict):
        return None
    body = section.get("body") or {}
    if not isinstance(body, dict) or not isinstance(body.get("text"), str):
        return None
    if response and (body.get("state") != "captured" or body.get("truncated") is not False):
        return None
    return body["text"]


def _successful(record: Record) -> bool:
    response = record.get("response") or {}
    execution = record.get("execution") or {}
    return (
        type(response.get("status")) is int
        and 200 <= response["status"] < 300
        and response["status"] != 206
        and not execution.get("error")
        and not execution.get("timeout")
        and not execution.get("redirects")
    )


def _string_leaves(document: Any) -> list[str]:
    if isinstance(document, str):
        return [document]
    if isinstance(document, list):
        return [item for value in document for item in _string_leaves(value)]
    if isinstance(document, dict):
        return [item for value in document.values() for item in _string_leaves(value)]
    return []


def _write_values(write: Record, probe_id: str) -> list[str]:
    request = write.get("request") or {}
    url = request.get("url", "")
    try:
        values = [value for _, value in parse_qsl(urlsplit(url).query, keep_blank_values=True)]
    except ValueError:
        return []
    body = _body_text(write, response=False)
    if body is not None:
        try:
            values.extend(_string_leaves(json.loads(body)))
        except json.JSONDecodeError:
            headers = request.get("headers") or []
            media_type = next(
                (
                    str(item.get("value", "")).split(";", 1)[0].lower().strip()
                    for item in headers
                    if isinstance(item, dict)
                    and str(item.get("name", "")).lower() == "content-type"
                ),
                "",
            )
            if media_type == "application/x-www-form-urlencoded":
                values.extend(value for _, value in parse_qsl(body, keep_blank_values=True))
            else:
                values.append(body)
    return list(dict.fromkeys(value for value in values if probe_id in value))


def _auth_key(record: Record) -> tuple[str, tuple[tuple[str, str], ...]] | None:
    request = record.get("request") or {}
    auth_id = request.get("auth_context_id", "")
    if not isinstance(auth_id, str):
        return None
    raw_headers = request.get("headers") or []
    if not isinstance(raw_headers, list):
        return None
    credentials = []
    for header in raw_headers:
        if not isinstance(header, dict):
            return None
        name = str(header.get("name", "")).lower()
        if name in {"authorization", "cookie", "x-api-key"}:
            value = header.get("value")
            if not isinstance(value, str) or not value or value in {"[masked]", "[REDACTED]"}:
                return None
            credentials.append((name, value))
    if credentials and not auth_id:
        # Browser reuse of a raw credential requires a registered auth context.
        return None
    # Cookies can rotate between the baseline, write and read. The registered
    # context ID is the stable identity; AuthContextStore prevents callers from
    # overriding its protected headers when each HTTP request is sent.
    return auth_id, () if auth_id else tuple(sorted(credentials))


def _linked(
    baseline: Record, write: Record, read: Record, collected_ids: list[str], probe_id: str
) -> tuple[str | None, list[str]]:
    """Derive the exact probe value from the captured write, not model arguments."""
    missing: list[str] = []
    if not _PROBE_ID.fullmatch(probe_id):
        missing.append("유효한 고유 프로브 식별자")
        return None, missing
    requests = [record.get("request") or {} for record in (baseline, write, read)]
    baseline_request, write_request, read_request = requests
    baseline_url = baseline_request.get("url")
    write_url = write_request.get("url")
    read_url = read_request.get("url")
    if (
        baseline_request.get("method") != "GET"
        or read_request.get("method") != "GET"
        or baseline_url != read_url
        or not isinstance(read_url, str)
        or _url_contains_probe(read_url, probe_id)
    ):
        missing.append("프로브가 없는 동일 GET 조회 경로의 변경 전·후 기록")
    auth_before, auth_write, auth_after = (
        _auth_key(baseline), _auth_key(write), _auth_key(read)
    )
    if auth_before is None or auth_before != auth_write or auth_before != auth_after:
        missing.append("동일한 등록 인증 맥락의 변경 전 조회·쓰기·후속 조회")
    origin = _origin(baseline_url)
    if origin is None or origin != _origin(write_url) or origin != _origin(read_url):
        missing.append("동일 출처의 쓰기·조회 기록")
    if any(not _successful(record) for record in (baseline, write, read)):
        missing.append("오류·타임아웃 없는 성공 HTTP 응답")
    if write_request.get("method") in {"POST", "PUT", "PATCH", "DELETE"}:
        write_body = write_request.get("body") or {}
        if (
            not isinstance(write_body, dict)
            or write_body.get("state") != "captured"
            or write_body.get("truncated") is not False
            or not isinstance(write_body.get("text"), str)
        ):
            missing.append("잘리지 않은 원본 쓰기 요청 본문")
    before_body = _body_text(baseline, response=True)
    after_body = _body_text(read, response=True)
    if before_body is None or after_body is None:
        missing.append("잘리지 않은 변경 전·후 조회 본문")
    if probe_id in (before_body or ""):
        missing.append("변경 전 응답에 없는 고유 프로브")
    if probe_id not in (after_body or ""):
        missing.append("쓰기 후 응답에 나타난 고유 프로브")
    values = _write_values(write, probe_id)
    value = values[0] if len(values) == 1 else None
    if value is None:
        missing.append("쓰기 요청에서 단일 값으로 확인된 고유 프로브")
    sent = [_sent_at(record) for record in (baseline, write, read)]
    ids = [record["transaction_id"] for record in (baseline, write, read)]
    if (
        any(item is None for item in sent)
        or not sent[0] < sent[1] < sent[2]
        or len(set(ids)) != 3
        or any(call_id not in collected_ids for call_id in ids)
        or not collected_ids.index(ids[0])
        < collected_ids.index(ids[1])
        < collected_ids.index(ids[2])
    ):
        missing.append("기준 조회 → 쓰기 → 후속 조회의 순서와 시각")
    return value, missing


def _records(
    store: TransactionStore, context: ToolContext, arguments: dict[str, Any]
) -> tuple[Record, Record, Record] | None:
    ids = [arguments[f"{name}_call_id"] for name in ("baseline", "write", "read")]
    if len(set(ids)) != 3 or any(call_id not in context.evidence_ids for call_id in ids):
        return None
    records = [store.get(context.run_id, call_id) for call_id in ids]
    return tuple(records) if all(record is not None for record in records) else None


_HTTP_ARGUMENTS = {
    "baseline_call_id": {"type": "string", "minLength": 1},
    "write_call_id": {"type": "string", "minLength": 1},
    "read_call_id": {"type": "string", "minLength": 1},
    "probe_id": {"type": "string", "minLength": 8, "maxLength": 80},
}


def xss_browser_observe_stored_generic_tool(
    store: TransactionStore,
    observations: XssObservationStore,
    observer: BrowserObserver | None = None,
    *,
    policy: PolicyConfig | None = None,
    auth_store: AuthContextStore | None = None,
) -> ToolSpec:
    """Observe a linked stored value on a program-approved repeat-safe display path."""

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        records = _records(store, context, arguments)
        if records is None or policy is None:
            return ToolOutput("linked HTTP records and browser policy are required", is_error=True)
        baseline, write, read = records
        probe_id = arguments["probe_id"]
        value, missing = _linked(baseline, write, read, store.ids(context.run_id), probe_id)
        if missing or value is None:
            return ToolOutput(
                "stored HTTP probe chain incomplete: " + "; ".join(missing), is_error=True
            )
        display_url = arguments["display_url"]
        read_url = read["request"]["url"]
        if (
            policy.url_scope_error("display_url", display_url)
            or _origin(display_url) != _origin(read_url)
            or _url_contains_probe(display_url, probe_id)
            or not _repeat_safe_plain_get(display_url, policy.repeat_safe_get_targets)
        ):
            return ToolOutput("display URL outside approved repeat-safe scope", is_error=True)
        registered_id = arguments.get("auth_context_id", "")
        read_auth_id = read["request"].get("auth_context_id", "")
        if registered_id != read_auth_id:
            return ToolOutput(
                "browser authentication context does not match HTTP read", is_error=True
            )
        try:
            auth_headers = (
                auth_store.inject(registered_id, display_url, {})
                if registered_id and auth_store is not None
                else {}
            )
            auth_cookies = (
                auth_store.xss_browser_cookies(registered_id, display_url)
                if registered_id and auth_store is not None else ()
            )
        except AuthContextError:
            return ToolOutput("browser auth context unavailable or outside scope", is_error=True)
        if registered_id and not auth_headers:
            return ToolOutput("registered browser auth context unavailable", is_error=True)
        observation_request = BrowserObservationRequest(
            display_url=display_url,
            probe_id=probe_id,
            observed_value=value,
            policy=policy,
            timeout_s=min(context.timeout_s, 20),
            max_requests=60,
            auth_headers=auth_headers,
            auth_cookies=auth_cookies,
            record_blocked_requests=True,
            require_queryless_subrequests=True,
        )
        try:
            if observer is None:
                return ToolOutput("operator browser observer is required", is_error=True)
            result = observer(observation_request)
        except Exception as exc:
            known = {
                "browser navigation incomplete or outside read-only scope",
                "browser made a blocked request during observation",
            }
            detail = (
                str(exc)
                if isinstance(exc, RuntimeError) and str(exc) in known
                else type(exc).__name__
            )
            return ToolOutput(f"browser observation failed: {detail}", is_error=True)
        if not isinstance(result, BrowserObservationResult) or not _result_valid(
            result, observation_request.max_requests
        ):
            if isinstance(result, BrowserObservationResult):
                paths = (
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
                detail = {
                    "error": "browser observation incomplete",
                    "reason_code": (
                        "XSS_BROWSER_BLOCKED_REQUESTS"
                        if type(result.blocked_requests) is int and result.blocked_requests > 0
                        else "XSS_BROWSER_INVALID_RESULT"
                    ),
                    "blocked_requests": result.blocked_requests
                    if type(result.blocked_requests) is int
                    else None,
                    "blocked_request_paths": paths[:12],
                    "requests_seen": (
                        result.requests_seen if type(result.requests_seen) is int else None
                    ),
                }
                return ToolOutput(json.dumps(detail, ensure_ascii=False), is_error=True)
            return ToolOutput("browser observation incomplete: invalid result type", is_error=True)
        observed_at = datetime.now(UTC)
        read_at = _sent_at(read)
        if read_at is None or observed_at <= read_at:
            return ToolOutput("browser observation predates HTTP read", is_error=True)
        observation = {
            "source_kind": "browser_runtime",
            "observation_kind": "stored_generic",
            "baseline_transaction_id": arguments["baseline_call_id"],
            "write_transaction_id": arguments["write_call_id"],
            "source_transaction_id": arguments["read_call_id"],
            "observed_value": value,
            "probe_id": probe_id,
            "display_url": display_url,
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
            "blocked_requests": result.blocked_requests,
            "response_modified": False,
            "devtools_injected": False,
        }
        observations._record_runtime(context.run_id, context.call_id, observation)
        parts = urlsplit(display_url)
        return ToolOutput(
            json.dumps(
                {
                    "observation_call_id": context.call_id,
                    "source_kind": "browser_runtime",
                    "observation_kind": "stored_generic",
                    "baseline_transaction_id": arguments["baseline_call_id"],
                    "write_transaction_id": arguments["write_call_id"],
                    "source_transaction_id": arguments["read_call_id"],
                    "display_url": urlunsplit((parts.scheme, parts.netloc, parts.path, "", "")),
                    "probe_executed": result.probe_executed,
                    "dom_element_created": result.dom_element_created,
                    "literal_value_visible": result.literal_value_visible,
                    "reproduced_after_reload": result.reproduced_after_reload,
                    "blocked_requests": result.blocked_requests,
                },
                ensure_ascii=False,
            )
        )

    return ToolSpec(
        name="xss_browser_observe_stored_generic",
        description=(
            "Opt-in browser observation of a stored probe on any approved same-origin display "
            "path declared repeat-safe by the application, bound to baseline/write/read HTTP "
            "calls. Sends no write request."
        ),
        parameters={
            "type": "object",
            "properties": {
                **_HTTP_ARGUMENTS,
                "display_url": {"type": "string", "minLength": 1},
                "auth_context_id": {"type": "string", "minLength": 1},
            },
            "required": [*_HTTP_ARGUMENTS, "display_url"],
            "additionalProperties": False,
        },
        handler=handler,
        url_params=("display_url",),
        timeout_s=45,
    )


def xss_verify_stored_generic_tool(
    store: TransactionStore, observations: XssObservationStore
) -> ToolSpec:
    """Produce a scoped stored XSS verdict for arbitrary service paths."""

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        records = _records(store, context, arguments)
        if records is None:
            return ToolOutput("Use distinct successful HTTP calls from this run", is_error=True)
        baseline, write, read = records
        probe_id = arguments["probe_id"]
        value, missing = _linked(baseline, write, read, store.ids(context.run_id), probe_id)
        observation_id = arguments.get("observation_call_id")
        observation = None
        if observation_id is not None:
            if (
                observation_id
                in {arguments[key] for key in _HTTP_ARGUMENTS if key.endswith("_call_id")}
                or observation_id not in context.evidence_ids
            ):
                return ToolOutput(
                    "Use a distinct successful browser call from this run", is_error=True
                )
            observation = observations.get(context.run_id, observation_id)
            if observation is None:
                return ToolOutput("browser observation missing from this run", is_error=True)
        if observation is None:
            missing.append("같은 표시 경로의 브라우저 실행 관찰")
        else:
            observed_at = _parse_time(observation.get("observed_at"))
            read_at = _sent_at(read)
            if not (
                value is not None
                and observation.get("source_kind") == "browser_runtime"
                and observation.get("observation_kind") == "stored_generic"
                and observation.get("baseline_transaction_id") == arguments["baseline_call_id"]
                and observation.get("write_transaction_id") == arguments["write_call_id"]
                and observation.get("source_transaction_id") == arguments["read_call_id"]
                and observation.get("observed_value") == value
                and observation.get("probe_id") == probe_id
                and _origin(observation.get("display_url")) == _origin(read["request"]["url"])
                and not _url_contains_probe(observation.get("display_url", ""), probe_id)
                and observed_at is not None
                and read_at is not None
                and observed_at > read_at
                and observation.get("response_modified") is False
                and observation.get("devtools_injected") is False
                and observation.get("observation_complete") is True
                and type(observation.get("observation_window_ms")) is int
                and observation["observation_window_ms"] >= 1000
            ):
                missing.append("HTTP 값·표시 출처·시각과 무변조 브라우저 관찰의 연결")
        evidence = (
            EvidenceRef(arguments["baseline_call_id"], "변경 전 조회"),
            EvidenceRef(arguments["write_call_id"], "프로브 쓰기"),
            EvidenceRef(arguments["read_call_id"], "쓰기 후 조회"),
            *((EvidenceRef(observation_id, "브라우저 표시 관찰"),) if observation else ()),
        )
        if missing:
            verdict, code = Verdict.REVIEW, "XSS_EVIDENCE_INCOMPLETE"
            rationale = "저장 전·후 HTTP 기록과 브라우저 실행 관찰의 연결이 불충분합니다."
        else:
            proof = classify_browser_proof(observation)
            verdict, code = proof.verdict, proof.reason_code
            if verdict is Verdict.FAIL:
                rationale = "저장된 프로브의 DOM 생성과 실행이 새로고침 후에도 재현됐습니다."
            elif verdict is Verdict.PASS:
                rationale = (
                    "저장값이 문자 그대로 표시됐고 관찰 시간과 재방문 동안 실행되지 않았습니다."
                )
            else:
                rationale = "표시 방식 또는 프로브 실행 관찰이 불완전하거나 충돌합니다."
                missing.append("표시·실행 여부의 일관된 재현")
        target = observation.get("display_url") if observation else read["request"].get("url", "")
        parts = urlsplit(target)
        target = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        finding = Finding(
            check="xss",
            verdict=verdict,
            title="저장형 XSS 점검",
            target=target,
            rationale=rationale,
            evidence=evidence,
            reason_code=code,
            missing_evidence=tuple(missing),
            limitations=("한 입력값과 한 표시 경로·관찰 시간에 한정한다.",),
            remediation="사용자 입력을 HTML로 해석하지 말고 표시 문맥에 맞게 인코딩한다.",
            next_checks=("동일 입력·표시 경로를 수정 후 재검증",),
        )
        finding = bind_xss_scan_finding(
            finding,
            context,
            variant="stored",
            observed_targets=[read["request"].get("url", ""), target],
        )
        return ToolOutput(json.dumps(asdict(finding), ensure_ascii=False), findings=(finding,))

    return ToolSpec(
        name="xss_verify_stored_generic",
        description=(
            "Verify one arbitrary same-origin stored XSS path from baseline/write/read HTTP "
            "transactions and optional program-owned browser evidence. Missing evidence is REVIEW."
        ),
        parameters={
            "type": "object",
            "properties": {
                **_HTTP_ARGUMENTS,
                "observation_call_id": {"type": "string", "minLength": 1},
            },
            "required": list(_HTTP_ARGUMENTS),
            "additionalProperties": False,
        },
        handler=handler,
    )


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
        return parsed if parsed.tzinfo is not None else None
    except ValueError:
        return None
