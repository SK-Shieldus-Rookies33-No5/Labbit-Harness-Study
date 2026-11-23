"""두 사용자 HAR에서 범용 읽기형 BOLA/IDOR 후보를 찾아 교차 재현한다."""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx

from base_harness.app import Harness, RunOutput
from base_harness.config import HarnessConfig, LoopLimits, PolicyConfig, ToolLimits
from base_harness.model.bola_plan_loop import BolaCaseExecution, BolaPlanLoopClient
from base_harness.policy import ApprovalPrompt
from base_harness.report import write_reports
from base_harness.tools import AuthContextStore
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.bola_discovery import _replay, record_candidates
from base_harness.tools.transactions import PointerError, TransactionStore, resolve_pointer
from base_harness.types import Finding, ToolCall, Verdict

SECRET_HEADERS = {"authorization", "proxy-authorization", "cookie", "x-api-key"}
FORBIDDEN_HEADERS = SECRET_HEADERS | {
    "host",
    "content-length",
    "connection",
    "transfer-encoding",
}
READ_METHODS = {"GET", "HEAD"}


class GenericBolaError(RuntimeError):
    """HAR 형식·인증정보·대상 범위가 안전한 자동 실행 조건을 만족하지 않음."""


@dataclass(frozen=True, slots=True)
class HarBolaOutput:
    run: RunOutput
    candidates_path: Path


@dataclass(frozen=True, slots=True)
class _Observed:
    record: dict[str, Any]
    candidate: dict[str, Any]
    signature: str


@dataclass(frozen=True, slots=True)
class _Case:
    owner: _Observed
    requester: _Observed
    owner_context: str
    requester_context: str
    evidence_mode: str
    object_pointer: str


@dataclass(frozen=True, slots=True)
class _WriteCase:
    """두 사용자의 정상 변경 요청과 읽기 기준선으로 복구 가능한 쓰기 사례."""

    read: _Case
    owner_write: _Observed
    requester_write: _Observed
    state_pointer: str


def run_bola_har_worker(
    *,
    origin: str,
    owner_har: Path,
    requester_har: Path,
    bystander_har: Path | None = None,
    out_dir: Path = Path("runs/bola-har"),
    max_cases: int = 0,
    timeout_s: float = 20.0,
    transport: httpx.BaseTransport | None = None,
    owner_auth_headers: dict[str, str] | None = None,
    requester_auth_headers: dict[str, str] | None = None,
    bystander_auth_headers: dict[str, str] | None = None,
    allowed_url_paths: tuple[str, ...] = (),
    task: str = "",
    progress: Callable[[str], None] | None = None,
    approval_prompt: ApprovalPrompt | None = None,
) -> HarBolaOutput:
    """대응하는 사용자별 HAR 요청에서 GET/HEAD 교차 요청만 자동 실행한다."""
    origin, allowed_host = _validated_origin(origin)
    if max_cases < 0:
        raise GenericBolaError("max_cases는 0 이상이어야 합니다(0은 발견 사례 전체).")
    owner_entries = _har_entries(owner_har, origin)
    requester_entries = _har_entries(requester_har, origin)
    bystander_entries = _har_entries(bystander_har, origin) if bystander_har else []
    owner_headers = dict(owner_auth_headers or _auth_headers(owner_entries))
    requester_headers = dict(requester_auth_headers or _auth_headers(requester_entries))
    bystander_headers = dict(
        bystander_auth_headers or (_auth_headers(bystander_entries) if bystander_entries else {})
    )
    if owner_headers == requester_headers:
        raise GenericBolaError("두 HAR의 인증정보가 같아 서로 다른 사용자를 확인할 수 없습니다.")
    if bystander_headers and bystander_headers in (owner_headers, requester_headers):
        raise GenericBolaError("제3 사용자 인증정보는 소유자·요청자와 달라야 합니다.")

    owner_observed = _observed(owner_entries)
    requester_observed = _observed(requester_entries)
    cases = (
        _paired_cases(owner_observed, requester_observed, "OWNER", "REQUESTER")
        + _paired_cases(requester_observed, owner_observed, "REQUESTER", "OWNER")
    )
    cases = _exclusive_cases(cases, owner_observed, requester_observed)
    if max_cases:
        cases = cases[:max_cases]
    write_cases = _paired_write_cases(cases, owner_observed, requester_observed)
    inventories: dict[str, set[str]] = {"OWNER": set(), "REQUESTER": set()}
    for case in cases:
        inventories[case.owner_context].add(str(case.owner.candidate["value"]))
        inventories[case.requester_context].add(str(case.requester.candidate["value"]))
    owner_ids = frozenset(inventories["OWNER"])
    requester_ids = frozenset(inventories["REQUESTER"])
    auth_store = AuthContextStore()
    auth_store.register(
        "OWNER",
        origin=origin,
        headers=owner_headers,
        principal_id="har-owner",
        owned_object_ids=owner_ids,
        delegated_object_ids=frozenset(),
    )
    auth_store.register(
        "REQUESTER",
        origin=origin,
        headers=requester_headers,
        principal_id="har-requester",
        owned_object_ids=requester_ids,
        delegated_object_ids=frozenset(),
    )
    if bystander_headers:
        auth_store.register(
            "BYSTANDER",
            origin=origin,
            headers=bystander_headers,
            principal_id="har-bystander",
            owned_object_ids=frozenset(),
            delegated_object_ids=frozenset(),
        )
    limits = ToolLimits(timeout_s=timeout_s)
    plan_cases = _plan_cases(cases, write_cases)
    plan_arguments = {
        "origin": origin,
        "with_bystander": bool(bystander_headers),
        "cases": plan_cases,
    }
    executions = _executions(cases, with_bystander=bool(bystander_headers))
    executions.update(_write_executions(write_cases))
    executable_count = len(executions)
    read_calls_per_case = 5 if bystander_headers else 4
    max_tool_calls = (
        len(cases) * read_calls_per_case
        + len(write_cases) * 7
        + executable_count
        + 1
    )
    config = HarnessConfig(
        loop=LoopLimits(
            max_steps=executable_count * 3 + 2,
            max_tool_calls=max_tool_calls,
            repeat_call_limit=max_tool_calls + 1,
        ),
        tools=limits,
        policy=PolicyConfig(allowed_hosts=(allowed_host,), allowed_url_paths=allowed_url_paths),
        log_dir=out_dir,
    )
    store = TransactionStore()
    plan_client = BolaPlanLoopClient(
        plan_arguments=plan_arguments,
        executions=executions,
        progress=progress,
    )
    harness = Harness(
        config,
        model=plan_client,
        tools=default_tools(
            store, limits, auth_store=auth_store, transport=transport, legacy_bola=True
        ),
        store=store,
        auth_store=auth_store,
        approval_prompt=approval_prompt,
    )
    try:
        output = harness.run(
            task
            or "두 사용자 관찰 기록에서 대응하는 Path·Query·Header 객체와 파일 다운로드 "
            "후보를 찾아 읽기형 BOLA/IDOR를 교차 검증한다.",
            out_dir=out_dir,
            include_json_report=False,
        )
        completed_ids = set(plan_client.completed_case_ids)
        executed_read_cases = sum(
            case["case_id"] in completed_ids and case["method"] in READ_METHODS
            for case in plan_cases
        )
        executed_write_cases = sum(
            case["case_id"] in completed_ids and case["method"] not in READ_METHODS
            for case in plan_cases
        )
        coverage = _coverage_finding(
            origin,
            [*owner_observed, *requester_observed],
            cases,
            executed_read_cases=executed_read_cases,
            executable_writes=len(write_cases),
            executed_writes=executed_write_cases,
            declined_writes=len(plan_client.skipped_write_cases),
            loop_stop_message=plan_client.stop_message,
        )
        declined = _declined_write_findings(
            plan_cases, plan_client.skipped_write_cases
        )
        result = replace(
            output.result,
            model="deterministic-bola-har-worker",
            final_text=(
                f"읽기형 후보 {len(cases)}건 중 {executed_read_cases}건을 교차 검증했습니다. "
                "상태 변경형과 대응 기준선이 없는 후보는 실행하지 않았습니다."
            ),
            findings=(*output.result.findings, *declined, coverage),
        )
        reports = write_reports(result, out_dir, include_json=False)
        output = replace(output, result=result, reports=reports)
        candidates_path = out_dir / f"{result.run_id}.candidates.md"
        candidates_path.write_text(
            _candidate_markdown(
                origin,
                executed_read_cases,
                [
                    *(_candidate_info(item, "OWNER") for item in owner_observed),
                    *(_candidate_info(item, "REQUESTER") for item in requester_observed),
                ],
            )
            + "\n",
            encoding="utf-8",
        )
        return HarBolaOutput(output, candidates_path)
    finally:
        auth_store.clear()
        owner_headers.clear()
        requester_headers.clear()
        bystander_headers.clear()


def _executions(
    cases: list[_Case],
    *,
    with_bystander: bool = False,
) -> dict[str, BolaCaseExecution]:
    executions: dict[str, BolaCaseExecution] = {}
    for index, case in enumerate(cases, 1):
        names = ["owner", "own", "cross"] + (["bystander"] if with_bystander else [])
        ids = [f"har-{index}-{name}" for name in names]
        calls = [
            ToolCall(ids[0], "http_request", _request_args(case.owner, case.owner_context)),
            ToolCall(
                ids[1],
                "http_request",
                _request_args(case.requester, case.requester_context),
            ),
            ToolCall(
                ids[2],
                "http_request",
                _request_args(case.owner, case.requester_context),
            ),
        ]
        if with_bystander:
            calls.append(
                ToolCall(ids[3], "http_request", _request_args(case.owner, "BYSTANDER"))
            )
        verify = {
            "operation": "read",
            "transaction_ids": ids,
            "owner_context_id": case.owner_context,
            "requester_context_id": case.requester_context,
            "evidence_mode": case.evidence_mode,
            "location": case.owner.candidate["location"],
            **case.owner.candidate["selector"],
        }
        if case.object_pointer:
            verify["object_pointer"] = case.object_pointer
        if with_bystander:
            verify["bystander_context_id"] = "BYSTANDER"
        executions[f"read-{index}"] = BolaCaseExecution(
            request_calls=tuple(calls),
            verify_call=ToolCall(
                f"har-{index}-verify", "bola_verify_case", verify
            ),
        )
    return executions


def _write_executions(cases: list[_WriteCase]) -> dict[str, BolaCaseExecution]:
    """관찰된 정상 변경 두 건으로 교차 변경·확인·복구 실행을 만든다."""
    executions: dict[str, BolaCaseExecution] = {}
    for index, case in enumerate(cases, 1):
        prefix = f"write-{index}"
        names = ("owner", "own", "cross", "follow", "restore", "restored")
        ids = [f"{prefix}-{name}" for name in names]
        owner_id = case.read.owner.candidate["value"]
        requester_id = case.read.requester.candidate["value"]
        cross = _write_replay_args(
            case.requester_write,
            case.read.requester_context,
            requester_id,
            owner_id,
        )
        restore = _write_replay_args(
            case.owner_write,
            case.read.owner_context,
            owner_id,
            owner_id,
        )
        calls = (
            ToolCall(
                ids[0],
                "http_request",
                _request_args(case.read.owner, case.read.owner_context),
            ),
            ToolCall(
                ids[1],
                "http_request",
                _request_args(case.read.requester, case.read.requester_context),
            ),
            ToolCall(ids[2], "http_send", cross),
            ToolCall(
                ids[3],
                "http_request",
                _request_args(case.read.owner, case.read.owner_context),
            ),
            ToolCall(ids[4], "http_send", restore),
            ToolCall(
                ids[5],
                "http_request",
                _request_args(case.read.owner, case.read.owner_context),
            ),
        )
        verify = {
            "operation": "write",
            "transaction_ids": ids,
            "owner_context_id": case.read.owner_context,
            "requester_context_id": case.read.requester_context,
            "evidence_mode": "json_object",
            "object_pointer": case.read.object_pointer,
            "state_pointer": case.state_pointer,
            "location": case.owner_write.candidate["location"],
            **case.owner_write.candidate["selector"],
        }
        executions[prefix] = BolaCaseExecution(
            request_calls=calls,
            verify_call=ToolCall(f"{prefix}-verify", "bola_verify_case", verify),
        )
    return executions


def _paired_write_cases(
    read_cases: list[_Case],
    owner_observed: list[_Observed],
    requester_observed: list[_Observed],
) -> list[_WriteCase]:
    """정상 변경 요청 두 건과 변경 전 값을 연결할 수 있는 가역 사례만 선택한다."""
    pools = {"OWNER": owner_observed, "REQUESTER": requester_observed}
    found: list[_WriteCase] = []
    seen: set[tuple[str, str, str]] = set()
    for read in read_cases:
        owner_id = str(read.owner.candidate["value"])
        requester_id = str(read.requester.candidate["value"])
        owner_writes = [
            item
            for item in pools[read.owner_context]
            if item.record["request"]["method"] in {"POST", "PUT", "PATCH"}
            and item.candidate["source"] == "request"
            and str(item.candidate["value"]) == owner_id
        ]
        requester_by_signature = {
            item.signature: item
            for item in pools[read.requester_context]
            if item.record["request"]["method"] in {"POST", "PUT", "PATCH"}
            and item.candidate["source"] == "request"
            and str(item.candidate["value"]) == requester_id
        }
        for owner_write in owner_writes:
            requester_write = requester_by_signature.get(owner_write.signature)
            if requester_write is None:
                continue
            state_pointer = _write_state_pointer(
                owner_write.record,
                requester_write.record,
                read.owner.record,
            )
            key = (
                owner_write.record["request"]["method"],
                _endpoint_template(owner_write.record["request"], owner_write.candidate),
                state_pointer,
            )
            if not state_pointer or key in seen:
                continue
            try:
                _write_replay_args(
                    requester_write,
                    read.requester_context,
                    requester_id,
                    owner_id,
                )
                _write_replay_args(owner_write, read.owner_context, owner_id, owner_id)
            except (ValueError, PointerError, KeyError, IndexError):
                continue
            found.append(_WriteCase(read, owner_write, requester_write, state_pointer))
            seen.add(key)
    return found


def _write_replay_args(
    item: _Observed,
    auth_context_id: str,
    original_value: Any,
    replacement: Any,
) -> dict[str, Any]:
    plan = _replay(
        item.record,
        {
            "auth_context_id": auth_context_id,
            "location": item.candidate["location"],
            "original_value": original_value,
            "replacement": replacement,
            **item.candidate["selector"],
        },
    )
    if plan["tool"] != "http_send":
        raise ValueError("write replay must use http_send")
    return plan["arguments"]


def _write_state_pointer(owner_write: dict, requester_write: dict, owner_read: dict) -> str:
    try:
        owner_body = json.loads(owner_write["request"]["body"]["text"])
        requester_body = json.loads(requester_write["request"]["body"]["text"])
        baseline = json.loads(owner_read["response"]["body"]["text"])
    except (json.JSONDecodeError, TypeError, KeyError):
        return ""
    for pointer, owner_value in _scalar_pointers(owner_body):
        try:
            requester_value = resolve_pointer(requester_body, pointer)
            baseline_value = resolve_pointer(baseline, pointer)
        except PointerError:
            continue
        if requester_value != owner_value and baseline_value == owner_value:
            return pointer
    return ""


def _scalar_pointers(document: Any, pointer: str = "") -> list[tuple[str, Any]]:
    if isinstance(document, dict):
        found: list[tuple[str, Any]] = []
        for key, value in document.items():
            token = str(key).replace("~", "~0").replace("/", "~1")
            found.extend(_scalar_pointers(value, f"{pointer}/{token}"))
        return found
    if isinstance(document, list):
        found = []
        for index, value in enumerate(document):
            found.extend(_scalar_pointers(value, f"{pointer}/{index}"))
        return found
    return [(pointer, document)] if pointer and not isinstance(document, (dict, list)) else []


def _plan_cases(cases: list[_Case], write_cases: list[_WriteCase]) -> list[dict[str, Any]]:
    planned: list[dict[str, Any]] = []
    for index, case in enumerate(cases, 1):
        request = case.owner.record["request"]
        planned.append(
            {
                "case_id": f"read-{index}",
                "method": request["method"],
                "endpoint": _endpoint_template(request, case.owner.candidate),
                "location": case.owner.candidate["location"],
                "owner_context_id": case.owner_context,
                "requester_context_id": case.requester_context,
                "evidence_mode": case.evidence_mode,
            }
        )
    for index, case in enumerate(write_cases, 1):
        request = case.owner_write.record["request"]
        planned.append(
            {
                "case_id": f"write-{index}",
                "method": request["method"],
                "endpoint": _endpoint_template(request, case.owner_write.candidate),
                "location": case.owner_write.candidate["location"],
                "owner_context_id": case.read.owner_context,
                "requester_context_id": case.read.requester_context,
                "evidence_mode": "json_object",
            }
        )
    return planned


def _request_args(item: _Observed, auth_context_id: str) -> dict[str, Any]:
    request = item.record["request"]
    headers = {
        header["name"]: header["value"]
        for header in request.get("headers", [])
        if header["name"].lower() not in FORBIDDEN_HEADERS
        and header["name"].lower() in {"accept", "content-type", "x-object-id"}
    }
    return {
        "url": request["url"],
        "method": request["method"],
        "headers": headers,
        "auth_context_id": auth_context_id,
    }


def _observed(entries: list[dict[str, Any]]) -> list[_Observed]:
    found: list[_Observed] = []
    for entry in entries:
        record = _har_record(entry)
        if not 200 <= record["response"]["status"] < 300:
            continue
        for candidate in record_candidates(record):
            found.append(_Observed(record, candidate, _signature(record, candidate)))
    return found


def _paired_cases(
    owners: list[_Observed],
    requesters: list[_Observed],
    owner_context: str,
    requester_context: str,
) -> list[_Case]:
    by_signature: dict[str, list[_Observed]] = {}
    for item in requesters:
        by_signature.setdefault(item.signature, []).append(item)
    found: list[_Case] = []
    seen: set[tuple[str, str]] = set()
    for owner in owners:
        key = (owner.signature, str(owner.candidate["value"]))
        if key in seen or owner.record["request"]["method"] not in READ_METHODS:
            continue
        if owner.candidate["source"] != "request":
            continue
        if owner.candidate["location"] not in {"path", "query", "header"}:
            continue
        requester = next(
            (
                item
                for item in by_signature.get(owner.signature, [])
                if str(item.candidate["value"]) != str(owner.candidate["value"])
            ),
            None,
        )
        if requester is None:
            continue
        mode, pointer = _evidence(owner)
        if not mode:
            continue
        found.append(
            _Case(
                owner,
                requester,
                owner_context,
                requester_context,
                mode,
                pointer,
            )
        )
        seen.add(key)
    return found


def _exclusive_cases(
    cases: list[_Case],
    owner_observed: list[_Observed],
    requester_observed: list[_Observed],
) -> list[_Case]:
    """두 사용자에게 모두 관찰된 공개·공유 가능 값은 소유 객체로 추정하지 않는다."""
    owner_values = {str(item.candidate["value"]) for item in owner_observed}
    requester_values = {str(item.candidate["value"]) for item in requester_observed}
    exclusive = {
        "OWNER": owner_values - requester_values,
        "REQUESTER": requester_values - owner_values,
    }
    return [
        case
        for case in cases
        if str(case.owner.candidate["value"]) in exclusive[case.owner_context]
        and str(case.requester.candidate["value"]) in exclusive[case.requester_context]
    ]


def _signature(record: dict[str, Any], candidate: dict[str, Any]) -> str:
    request = record["request"]
    parts = urlsplit(request["url"])
    location = candidate["location"]
    selector = candidate["selector"]
    if location == "path":
        segments = [segment for segment in parts.path.split("/") if segment]
        segments[selector["path_index"]] = "{object}"
        url = urlunsplit(parts._replace(path="/" + "/".join(segments)))
    elif location == "query":
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        matches = [i for i, pair in enumerate(pairs) if pair[0] == selector["name"]]
        pairs[matches[selector.get("occurrence", 0)]] = (selector["name"], "{object}")
        url = urlunsplit(parts._replace(query=urlencode(pairs)))
    else:
        url = request["url"]
    raw = json.dumps(
        [request["method"], url, location, selector], sort_keys=True, ensure_ascii=False
    )
    return hashlib.sha256(raw.encode()).hexdigest()


def _evidence(item: _Observed) -> tuple[str, str]:
    response = item.record.get("response") or {}
    content_type = _header(response.get("headers", []), "content-type")
    text = response.get("body", {}).get("text", "")
    if "json" in content_type.lower() or text.lstrip().startswith(("{", "[")):
        try:
            document = json.loads(text)
        except json.JSONDecodeError:
            return "", ""
        pointer = _pointer_for_value(document, item.candidate["value"])
        return ("json_object", pointer) if pointer else ("", "")
    if 200 <= response.get("status", 0) < 300:
        return "body_digest", ""
    return "", ""


def _pointer_for_value(document: Any, expected: Any, path: str = "") -> str:
    if str(document) == str(expected) and not isinstance(document, (dict, list)):
        return path
    if isinstance(document, dict):
        for key, value in document.items():
            token = str(key).replace("~", "~0").replace("/", "~1")
            found = _pointer_for_value(value, expected, f"{path}/{token}")
            if found:
                return found
    elif isinstance(document, list):
        for index, value in enumerate(document):
            found = _pointer_for_value(value, expected, f"{path}/{index}")
            if found:
                return found
    return ""


def _candidate_info(item: _Observed, auth_context_id: str) -> dict[str, Any]:
    request = item.record["request"]
    return {
        "method": request["method"],
        "url": request["url"],
        "auth_context_id": auth_context_id,
        "resource_kind": _resource_kind(request["url"], item.candidate),
        "source": item.candidate["source"],
        "location": item.candidate["location"],
        "selector": item.candidate["selector"],
        "value": item.candidate["value"],
        "endpoint_template": _endpoint_template(request, item.candidate),
        "confidence": item.candidate["confidence"],
        "automatic_replay": (
            item.candidate["source"] == "request"
            and item.candidate["location"] in {"path", "query", "header"}
            and request["method"] in READ_METHODS
        ),
        "requires_write_approval": request["method"] not in READ_METHODS,
    }


def _endpoint_template(request: dict[str, Any], candidate: dict[str, Any]) -> str:
    """관찰 요청에서 객체 값 한 곳만 자리표시자로 바꾼 사이트 연결 규칙을 만든다."""
    url = str(request["url"])
    parts = urlsplit(url)
    location = candidate["location"]
    selector = candidate["selector"]
    if candidate["source"] != "request":
        return "응답 단서(요청 Endpoint 연결 필요)"
    if location == "path":
        segments = [segment for segment in parts.path.split("/") if segment]
        index = selector.get("path_index")
        if isinstance(index, int) and 0 <= index < len(segments):
            segments[index] = "{object_id}"
            return urlunsplit(parts._replace(path="/" + "/".join(segments)))
    if location == "query":
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        matches = [i for i, pair in enumerate(pairs) if pair[0] == selector.get("name")]
        occurrence = selector.get("occurrence", 0)
        if isinstance(occurrence, int) and occurrence < len(matches):
            position = matches[occurrence]
            pairs[position] = (pairs[position][0], "{object_id}")
            return urlunsplit(parts._replace(query=urlencode(pairs)))
    if location == "header":
        return f"{url} [Header {selector.get('name', '?')}={{object_id}}]"
    return f"{url} [{location}: 객체 위치 연결 필요]"


def _resource_kind(url: str, candidate: dict[str, Any]) -> str:
    text = " ".join(
        (
            urlsplit(url).path,
            str(candidate.get("selector", {})),
        )
    ).lower()
    groups = (
        ("file_attachment", ("file", "attachment", "download", "document", "image", "media")),
        ("financial", ("account", "transaction", "payment", "transfer", "card", "invoice")),
        ("identity_profile", ("user", "customer", "owner", "profile", "member")),
        ("commerce", ("order", "item", "product", "cart")),
        ("support_messaging", ("inquiry", "ticket", "message", "comment")),
        ("tenant_admin", ("tenant", "organization", "admin", "role", "permission")),
    )
    return next(
        (label for label, words in groups if any(word in text for word in words)), "generic"
    )


def _candidate_markdown(
    origin: str, executed_read_cases: int, candidates: list[dict[str, Any]]
) -> str:
    lines = [
        "# BOLA/IDOR 객체 후보 목록",
        "",
        f"- 대상: `{origin}`",
        f"- 발견 후보: {len(candidates)}건",
        f"- 자동 교차 검증한 읽기형 사례: {executed_read_cases}건",
        "",
        "> 실제로 관찰된 후보만 포함합니다. 변경형 요청은 승인과 복구 정보 없이 "
        "자동 실행하지 않습니다.",
        "",
        "## 자동 생성한 사이트 연결 프로필",
        "",
        "정상 요청에서 Method, Endpoint 형태, 객체 ID 위치를 자동 추출한 결과다. "
        "이 프로필은 재현 요청 연결에 사용되며, 객체가 비공개인지 또는 공유가 허용됐는지는 "
        "의미하지 않는다.",
        "",
        "| Method | Endpoint 템플릿 | ID 위치 | 객체 유형 | 관찰 사용자 | 자동 재현 |",
        "|---|---|---|---|---|---|",
    ]
    profiles: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for item in candidates:
        if item["source"] != "request":
            continue
        key = (
            item["method"],
            item["endpoint_template"],
            item["location"],
            item["resource_kind"],
        )
        profile = profiles.setdefault(
            key,
            {"contexts": set(), "automatic_replay": False},
        )
        profile["contexts"].add(item["auth_context_id"])
        profile["automatic_replay"] |= item["automatic_replay"]
    if profiles:
        for (method, template, location, resource), profile in sorted(profiles.items()):
            contexts = ", ".join(sorted(profile["contexts"]))
            automatic = "가능" if profile["automatic_replay"] else "보류"
            lines.append(
                f"| `{method}` | `{template}` | `{location}` | `{resource}` | "
                f"{contexts} | {automatic} |"
            )
    else:
        lines.append("| - | 요청 측 객체 후보를 찾지 못함 | - | - | - | 보류 |")
    lines.extend(
        [
            "",
            "> Black-box 한계: 소유권·공개·공유·위임 정책은 HTTP 형태만으로 확정할 수 없다. "
            "두 테스트 사용자와 비공개 객체의 소유 관계를 사람이 확인해야 FAIL을 확정한다.",
            "",
            "## 관찰된 객체 후보",
            "",
        ]
    )
    for index, item in enumerate(candidates, 1):
        selector = ", ".join(f"{key}={value}" for key, value in item["selector"].items())
        lines.extend(
            [
                f"## 후보 {index}",
                "",
                f"- 사용자 문맥: `{item['auth_context_id']}`",
                f"- 객체 유형: `{item['resource_kind']}`",
                f"- 발견 위치: `{item['source']}`",
                f"- 요청: `{item['method']} {item['url']}`",
                f"- Endpoint 템플릿: `{item['endpoint_template']}`",
                f"- 식별자 위치: `{item['location']}` ({selector or '선택자 없음'})",
                f"- 관찰 값: `{item['value']}`",
                f"- 신뢰도: `{item['confidence']}`",
                "- 처리: "
                + (
                    "읽기형 자동 재현 대상"
                    if item["automatic_replay"]
                    else (
                        "요청 위치 연결이 필요한 응답 단서"
                        if item["source"] == "response"
                        else "사용자 승인·사후 확인·원상복구가 필요한 변경형 후보"
                    )
                ),
                "",
            ]
        )
    return "\n".join(lines)


def _coverage_finding(
    origin: str,
    observed: list[_Observed],
    cases: list[_Case],
    *,
    executed_read_cases: int = 0,
    executable_writes: int = 0,
    executed_writes: int = 0,
    declined_writes: int = 0,
    loop_stop_message: str = "",
) -> Finding:
    write_count = sum(item.record["request"]["method"] not in READ_METHODS for item in observed)
    if not observed:
        return Finding(
            check="bola",
            verdict=Verdict.REVIEW,
            title="허가 범위에서 BOLA/IDOR 후보를 찾지 못함",
            target=origin,
            rationale=(
                "허가된 URL 경로에서 객체 식별자가 포함된 성공 응답을 한 건도 수집하지 "
                "못해 실제 취약점 검증이 0건으로 종료됐다."
            ),
            remediation=(
                "실제 애플리케이션 경로가 허가 범위에 포함되는지 확인한 뒤 다시 실행한다."
            ),
            reason_code="BOLA_SCOPE_OR_DISCOVERY_EMPTY",
            missing_evidence=(
                "허가 범위 안의 성공 HTTP 응답",
                "사용자별 객체 ID가 포함된 목록 또는 상세 Endpoint",
            ),
            limitations=("취약점이 없다는 의미가 아니라 점검 요청이 실행되지 않은 상태다.",),
            next_checks=(
                "허가 범위가 실제 API 경로를 포함하는지 확인",
                "필요하면 같은 호스트 전체 경로 /**로 명시적 범위 확장 후 재실행",
            ),
        )
    return Finding(
        check="bola",
        verdict=Verdict.REVIEW,
        title="BOLA/IDOR 전체 표면 점검 범위",
        target=origin,
        rationale=(
            f"관찰 후보 {len(observed)}건 중 대응 기준선이 있는 읽기형 {len(cases)}건을 "
            f"계획했고 실제 {executed_read_cases}건을 자동 검증했다. 상태 변경형 후보 "
            f"{write_count}건 중 정확한 정상 요청·사후 조회·복구를 연결한 "
            f"{executable_writes}건을 재계획 대상으로 만들고 실제 {executed_writes}건을 "
            f"검증했다. 사용자 거부 또는 "
            f"정책 차단 {declined_writes}건은 실행하지 않았다. 나머지 대응 기준선이 없는 후보는 "
            f"REVIEW로 보류했다. 루프 종료 사유: {loop_stop_message or '기록 없음'}"
        ),
        remediation=(
            "모든 객체 API에서 서버 측 소유권·위임 권한을 검증하고 상태 변경형은 원상복구 "
            "계획과 사용자 승인을 준비한 뒤 별도 재현한다."
        ),
        reason_code="BOLA_HAR_COVERAGE_PARTIAL",
        missing_evidence=(
            "상태 변경형 후보의 승인·복구 값",
            "탐색에서 나타나지 않은 화면·API의 요청 증거",
        ),
        limitations=(
            "자동 탐색 또는 HAR에 실제로 기록된 요청만 분석한다.",
            "공유·공개·위임 객체는 사전에 후보에서 제외하거나 권한 인벤토리에 표시해야 한다.",
        ),
        next_checks=(
            "후보 Markdown의 POST/PUT/PATCH/DELETE를 검토하고 가역 변경만 승인 재현",
            "두 사용자로 파일 다운로드·문의·이체·카드 등 모든 기능의 경로 추가 탐색",
        ),
    )


def _declined_write_findings(
    plan_cases: list[dict[str, Any]], skipped_case_ids: list[str]
) -> tuple[Finding, ...]:
    by_id = {case["case_id"]: case for case in plan_cases}
    findings: list[Finding] = []
    for case_id in skipped_case_ids:
        case = by_id.get(case_id, {})
        findings.append(
            Finding(
                check="bola",
                verdict=Verdict.REVIEW,
                title="사용자가 상태 변경 BOLA 실행을 승인하지 않음",
                target=str(case.get("endpoint", "승인 거부 write 사례")),
                rationale=(
                    "Planner가 가역 상태 변경 후보를 만들었지만 실행 직전 사용자가 거부했거나 "
                    "Policy Guard가 차단하여 HTTP 변경 요청을 보내지 않았다."
                ),
                remediation=(
                    "승인 여부와 관계없이 서버의 모든 변경 Endpoint에서 객체 소유권·위임 "
                    "권한을 검사한다."
                ),
                reason_code="WRITE_APPROVAL_DECLINED",
                missing_evidence=("비소유자 변경 요청과 변경 후·복구 후 상태 증거",),
                limitations=("사용자 거부로 미실행; 취약점이 없다는 의미가 아님",),
                next_checks=("테스트 계정과 복구 계획을 확인한 뒤 해당 요청만 다시 승인",),
            )
        )
    return tuple(findings)


def _har_entries(path: Path, origin: str) -> list[dict[str, Any]]:
    try:
        entries = json.loads(path.read_text(encoding="utf-8"))["log"]["entries"]
    except (OSError, json.JSONDecodeError, KeyError, TypeError) as exc:
        raise GenericBolaError(f"HAR를 읽을 수 없습니다: {path}: {exc}") from exc
    if not isinstance(entries, list):
        raise GenericBolaError(f"HAR entries가 배열이 아닙니다: {path}")
    return [
        entry
        for entry in entries
        if isinstance(entry, dict)
        and _same_origin(str(entry.get("request", {}).get("url", "")), origin)
    ]


def _auth_headers(entries: list[dict[str, Any]]) -> dict[str, str]:
    for entry in entries:
        request = entry.get("request", {})
        headers = {
            str(item.get("name", "")): str(item.get("value", ""))
            for item in request.get("headers", [])
            if str(item.get("name", "")).lower() in SECRET_HEADERS and str(item.get("value", ""))
        }
        if not any(name.lower() == "cookie" for name in headers):
            pairs = [
                f"{item.get('name')}={item.get('value')}"
                for item in request.get("cookies", [])
                if item.get("name") and item.get("value")
            ]
            if pairs:
                headers["Cookie"] = "; ".join(pairs)
        if headers:
            return headers
    raise GenericBolaError("HAR에서 Authorization, Cookie 또는 API Key를 찾지 못했습니다.")


def _har_record(entry: dict[str, Any]) -> dict[str, Any]:
    request = entry["request"]
    response = entry.get("response", {})
    content = response.get("content", {})
    raw = str(content.get("text", "")).encode()
    if content.get("encoding") == "base64":
        try:
            raw = base64.b64decode(content.get("text", ""), validate=True)
        except ValueError:
            raw = b""
    return {
        "transaction_id": "har",
        "request": {
            "method": str(request.get("method", "GET")).upper(),
            "url": str(request.get("url", "")),
            "headers": _headers(request.get("headers", [])),
            "body": {"text": str(request.get("postData", {}).get("text", ""))},
        },
        "response": {
            "status": int(response.get("status", 0)),
            "headers": _headers(response.get("headers", [])),
            "body": {
                "text": raw.decode("utf-8", errors="replace"),
                "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "truncated": False,
            },
        },
    }


def _headers(items: list[dict[str, Any]]) -> list[dict[str, str]]:
    return [
        {"name": str(item.get("name", "")), "value": str(item.get("value", ""))} for item in items
    ]


def _header(headers: list[dict[str, str]], name: str) -> str:
    return next((item["value"] for item in headers if item["name"].lower() == name), "")


def _validated_origin(origin: str) -> tuple[str, str]:
    value = origin.rstrip("/")
    parsed = urlsplit(value)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise GenericBolaError("origin은 경로 없는 HTTP(S) 주소여야 합니다.")
    default_port = parsed.port is None or (parsed.scheme, parsed.port) in {
        ("http", 80),
        ("https", 443),
    }
    host = parsed.hostname if default_port else f"{parsed.hostname}:{parsed.port}"
    return value, host


def _same_origin(url: str, origin: str) -> bool:
    left, right = urlsplit(url), urlsplit(origin)
    return (left.scheme, left.netloc) == (right.scheme, right.netloc)
