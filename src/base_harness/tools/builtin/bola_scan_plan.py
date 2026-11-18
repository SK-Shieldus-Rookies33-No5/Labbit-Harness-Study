"""탐색된 BOLA 사례를 실행·승인·보류 단계로 분류하는 임시 Plan Tool."""

from __future__ import annotations

import copy
import json
from typing import Any
from urllib.parse import urlsplit

from base_harness.types import ToolContext, ToolOutput, ToolSpec

READ_METHODS = {"GET", "HEAD"}
WRITE_METHODS = {"POST", "PUT", "PATCH"}
MAX_PLAN_CASES = 10_000


def bola_scan_plan_tool() -> ToolSpec:
    """불변 후보 목록과 누적 판정으로 다음 BOLA 사례를 매번 다시 선택한다."""
    planned: dict[str, dict[str, Any]] = {}

    def plan(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        try:
            normalized = _normalize(arguments)
            completed = _completed(arguments, normalized)
            last_result = _last_result(arguments, completed)
        except (KeyError, TypeError, ValueError) as exc:
            return ToolOutput(f"Invalid BOLA scan plan: {exc}", is_error=True)
        existing = planned.get(context.run_id)
        if existing is not None and normalized != existing:
            return ToolOutput(
                "This run already has a different immutable BOLA candidate inventory.",
                is_error=True,
            )
        if existing is None:
            planned[context.run_id] = copy.deepcopy(normalized)
        else:
            normalized = existing

        automatic = [case for case in normalized["cases"] if case["mode"] == "automatic_read"]
        approval = [case for case in normalized["cases"] if case["mode"] == "approval_required"]
        prohibited = [case for case in normalized["cases"] if case["mode"] == "prohibited_delete"]
        remaining_read = [case for case in automatic if case["case_id"] not in completed]
        remaining_write = [case for case in approval if case["case_id"] not in completed]
        remaining = [*remaining_read, *remaining_write]
        interpretation = "초기 계획"
        decision = "continue"
        if last_result:
            verdict = last_result["verdict"]
            if verdict == "ERROR":
                interpretation = "현재 사례 오류를 REVIEW로 분리하고 남은 사례 점검을 계속"
            elif verdict in {"FAIL", "REVIEW"}:
                previous = next(
                    case
                    for case in [*automatic, *approval]
                    if case["case_id"] == last_result["case_id"]
                )
                remaining.sort(
                    key=lambda case: (
                        case["endpoint"] != previous["endpoint"],
                        case["location"] != previous["location"],
                    )
                )
                interpretation = (
                    f"{verdict} 결과를 반영해 같은 Endpoint·식별자 위치의 남은 사례를 우선"
                )
            else:
                interpretation = "PASS 결과를 반영해 아직 실행하지 않은 다음 사례를 선택"
        if decision != "halt" and not remaining:
            decision = "complete"
            interpretation = "모든 자동 읽기 사례의 판정 완료"
        next_case = remaining[0] if decision == "continue" else None
        document = {
                    "profile": "temporary-bola-replan-v2",
                    "origin": normalized["origin"],
                    "with_bystander": normalized["with_bystander"],
                    "phases": [
                        "observe_two_principal_baselines",
                        "cross_apply_one_object_identifier",
                        "optional_bystander_public_resource_control",
                        "deterministic_bola_verify_case",
                        "record_unexecuted_write_candidates_as_review",
                    ],
                    # 전체 사례를 매번 Tool 결과에 다시 싣지 않는다. 대규모 탐색에서는
                    # Tool 출력 상한에 잘려 Planner가 결과를 읽지 못하기 때문이다.
                    "automatic_read_count": len(automatic),
                    "approval_required_write_count": len(approval),
                    "prohibited_delete_count": len(prohibited),
                    "revision": len(completed),
                    "completed_case_ids": completed,
                    "decision": decision,
                    "next_case": next_case,
                    "remaining_count": len(remaining),
                    "last_result_interpretation": interpretation,
                    "instructions": (
                        "Execute only next_case: owner baseline, requester baseline, cross "
                        "request, optional bystander control, then bola_verify_case. Return the "
                        "verdict summary to this planner before selecting another case. "
                        "Do not execute writes without an exact-request "
                        "approval and a deterministic read-back/restore plan. "
                        "Never auto-run DELETE."
                    ),
        }
        # 기존 소규모 호출 계약은 유지하되 대규모 실행에서는 전체 목록을 생략한다.
        if len(normalized["cases"]) <= 100:
            document.update(
                automatic_read_cases=automatic,
                approval_required_write_cases=approval,
                prohibited_delete_cases=prohibited,
                remaining_case_ids=[case["case_id"] for case in remaining],
            )
        return ToolOutput(json.dumps(document, ensure_ascii=False))

    return ToolSpec(
        "bola_scan_plan",
        "Replan the next bounded BOLA case from an immutable observed-case inventory and the "
        "latest verifier result. This is not a top-level Worker dispatcher.",
        {
            "type": "object",
            "properties": {
                "origin": {"type": "string", "format": "uri"},
                "with_bystander": {"type": "boolean", "default": False},
                "cases": {
                    "type": "array",
                    "minItems": 0,
                    "maxItems": MAX_PLAN_CASES,
                    "items": {
                        "type": "object",
                        "properties": {
                            "case_id": {"type": "string", "minLength": 1},
                            "method": {
                                "type": "string",
                                "enum": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"],
                            },
                            "endpoint": {"type": "string", "minLength": 1},
                            "location": {
                                "type": "string",
                                "enum": ["path", "query", "header", "json", "form", "graphql"],
                            },
                            "owner_context_id": {"type": "string", "minLength": 1},
                            "requester_context_id": {"type": "string", "minLength": 1},
                            "evidence_mode": {
                                "type": "string",
                                "enum": ["json_object", "body_digest", "candidate_only"],
                            },
                        },
                        "required": [
                            "case_id",
                            "method",
                            "endpoint",
                            "location",
                            "owner_context_id",
                            "requester_context_id",
                            "evidence_mode",
                        ],
                        "additionalProperties": False,
                    },
                },
                "completed_case_ids": {
                    "type": "array",
                    "maxItems": MAX_PLAN_CASES,
                    "uniqueItems": True,
                    "items": {"type": "string", "minLength": 1},
                    "default": [],
                },
                "last_result": {
                    "type": "object",
                    "properties": {
                        "case_id": {"type": "string", "minLength": 1},
                        "verdict": {
                            "type": "string",
                            "enum": ["PASS", "FAIL", "REVIEW", "ERROR"],
                        },
                        "reason_code": {"type": "string"},
                    },
                    "required": ["case_id", "verdict", "reason_code"],
                    "additionalProperties": False,
                },
            },
            "required": ["origin", "with_bystander", "cases"],
            "additionalProperties": False,
        },
        plan,
        url_params=("origin",),
    )


def _normalize(arguments: dict[str, Any]) -> dict[str, Any]:
    origin = str(arguments["origin"]).rstrip("/")
    parts = urlsplit(origin)
    if parts.scheme not in {"http", "https"} or not parts.netloc or parts.path:
        raise ValueError("origin must be an HTTP(S) origin without a path")
    cases: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in arguments["cases"]:
        case = dict(item)
        case_id = str(case["case_id"])
        if case_id in seen:
            raise ValueError(f"duplicate case_id: {case_id}")
        seen.add(case_id)
        endpoint = str(case["endpoint"])
        endpoint_parts = urlsplit(endpoint.split(" [", 1)[0])
        if endpoint_parts.scheme and (
            endpoint_parts.scheme,
            endpoint_parts.netloc,
        ) != (parts.scheme, parts.netloc):
            raise ValueError(f"case {case_id} endpoint is outside origin")
        method = str(case["method"]).upper()
        if method in READ_METHODS:
            mode = "automatic_read"
        elif method in WRITE_METHODS:
            mode = "approval_required"
        else:
            mode = "prohibited_delete"
        case["method"] = method
        case["mode"] = mode
        cases.append(case)
    return {
        "origin": origin,
        "with_bystander": bool(arguments["with_bystander"]),
        "cases": cases,
    }


def _completed(arguments: dict[str, Any], normalized: dict[str, Any]) -> list[str]:
    completed = [str(item) for item in arguments.get("completed_case_ids", [])]
    executable_ids = {
        case["case_id"]
        for case in normalized["cases"]
        if case["mode"] in {"automatic_read", "approval_required"}
    }
    unknown = [case_id for case_id in completed if case_id not in executable_ids]
    if unknown:
        raise ValueError(f"completed cases are not executable cases: {unknown}")
    return completed


def _last_result(
    arguments: dict[str, Any], completed: list[str]
) -> dict[str, str] | None:
    raw = arguments.get("last_result")
    if raw is None:
        if completed:
            raise ValueError("last_result is required after a completed case")
        return None
    result = {
        "case_id": str(raw["case_id"]),
        "verdict": str(raw["verdict"]),
        "reason_code": str(raw["reason_code"]),
    }
    if not completed or result["case_id"] != completed[-1]:
        raise ValueError("last_result must describe the latest completed case")
    return result
