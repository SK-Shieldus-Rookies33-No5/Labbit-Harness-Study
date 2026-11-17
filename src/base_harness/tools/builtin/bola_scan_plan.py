"""탐색된 BOLA 사례를 실행·승인·보류 단계로 분류하는 임시 Plan Tool."""

from __future__ import annotations

import copy
import json
from typing import Any
from urllib.parse import urlsplit

from base_harness.types import ToolContext, ToolOutput, ToolSpec

READ_METHODS = {"GET", "HEAD"}
WRITE_METHODS = {"POST", "PUT", "PATCH"}


def bola_scan_plan_tool() -> ToolSpec:
    """실행마다 하나의 immutable BOLA 계획을 생성한다."""
    planned: dict[str, dict[str, Any]] = {}

    def plan(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        try:
            normalized = _normalize(arguments)
        except (KeyError, TypeError, ValueError) as exc:
            return ToolOutput(f"Invalid BOLA scan plan: {exc}", is_error=True)
        existing = planned.get(context.run_id)
        if existing is not None and normalized != existing:
            return ToolOutput(
                "This run already has a different immutable BOLA scan plan.",
                is_error=True,
            )
        if existing is None:
            planned[context.run_id] = copy.deepcopy(normalized)
        else:
            normalized = existing

        automatic = [case for case in normalized["cases"] if case["mode"] == "automatic_read"]
        approval = [case for case in normalized["cases"] if case["mode"] == "approval_required"]
        prohibited = [case for case in normalized["cases"] if case["mode"] == "prohibited_delete"]
        return ToolOutput(
            json.dumps(
                {
                    "profile": "temporary-bola-scan-plan-v1",
                    "origin": normalized["origin"],
                    "with_bystander": normalized["with_bystander"],
                    "phases": [
                        "observe_two_principal_baselines",
                        "cross_apply_one_object_identifier",
                        "optional_bystander_public_resource_control",
                        "deterministic_bola_verify_case",
                        "record_unexecuted_write_candidates_as_review",
                    ],
                    "automatic_read_cases": automatic,
                    "approval_required_write_cases": approval,
                    "prohibited_delete_cases": prohibited,
                    "instructions": (
                        "Execute every automatic_read case in order: owner baseline, requester "
                        "baseline, cross request, optional bystander control, then "
                        "bola_verify_case. Do not execute writes without an exact-request "
                        "approval and a deterministic read-back/restore plan. "
                        "Never auto-run DELETE."
                    ),
                },
                ensure_ascii=False,
            )
        )

    return ToolSpec(
        "bola_scan_plan",
        "Create one immutable temporary BOLA execution plan from already observed cases. "
        "This is a bounded Plan Tool, not a top-level Planner or Worker dispatcher.",
        {
            "type": "object",
            "properties": {
                "origin": {"type": "string", "format": "uri"},
                "with_bystander": {"type": "boolean", "default": False},
                "cases": {
                    "type": "array",
                    "minItems": 0,
                    "maxItems": 400,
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
