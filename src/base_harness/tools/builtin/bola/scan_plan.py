"""탐색된 BOLA 사례를 실행·승인·보류 단계로 분류하는 임시 Plan Tool."""

from __future__ import annotations

import json
import re
from threading import Lock
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from jsonschema import Draft202012Validator

from base_harness.prompts import load_prompt
from base_harness.redaction import is_sensitive_name
from base_harness.tools.urls import resolve_http_url
from base_harness.types import CompactionPolicy, ToolContext, ToolOutput, ToolSpec

READ_METHODS = {"GET", "HEAD"}
WRITE_METHODS = {"POST", "PUT", "PATCH"}
MAX_PLAN_CASES = 10_000


def bola_scan_plan_tool() -> ToolSpec:
    """실행마다 하나의 immutable BOLA 계획을 생성한다."""
    lock = Lock()
    planned: dict[str, dict[str, Any]] = {}

    def plan(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        if not validator.is_valid(arguments):
            return ToolOutput("Invalid BOLA scan plan fields", is_error=True)
        try:
            normalized = _normalize(arguments)
        except (KeyError, TypeError, ValueError):
            return ToolOutput("Invalid BOLA origin, endpoint, or case identity", is_error=True)
        completed = arguments.get("completed_case_ids", [])
        last = arguments.get("last_result")
        reportable = {case["case_id"] for case in normalized["cases"] if case["method"] != "DELETE"}
        if not reportable.issuperset(completed) or (
            (last is not None) != bool(completed)
            or (last is not None and last["case_id"] != completed[-1])
        ):
            return ToolOutput("Inconsistent proposed case progress", is_error=True)
        with lock:
            existing = planned.setdefault(context.run_id, normalized)
        if existing != normalized:
            return ToolOutput(
                "This run already has a different immutable BOLA scan plan.", is_error=True
            )

        automatic = [case for case in normalized["cases"] if case["mode"] == "automatic_read"]
        approval = [case for case in normalized["cases"] if case["mode"] == "approval_required"]
        prohibited = [case for case in normalized["cases"] if case["mode"] == "prohibited_delete"]
        completed_set = set(completed)
        remaining_read = [case for case in automatic if case["case_id"] not in completed_set]
        remaining_write = [case for case in approval if case["case_id"] not in completed_set]
        remaining = [*remaining_read, *remaining_write]
        interpretation = "Initial proposed plan"
        if last is not None:
            if last["verdict"] == "ERROR":
                interpretation = "Continue after the reported error"
            elif last["verdict"] in {"FAIL", "REVIEW"}:
                previous = next(
                    case for case in [*automatic, *approval]
                    if case["case_id"] == last["case_id"]
                )
                remaining.sort(
                    key=lambda case: (
                        case["endpoint"] != previous["endpoint"],
                        case["location"] != previous["location"],
                    )
                )
                interpretation = "Prioritize cases sharing the reported endpoint and location"
            else:
                interpretation = "Continue with the next unreported case"
        decision = "continue" if remaining else "complete"
        if decision == "complete":
            interpretation = "No reportable cases remain in the model proposal"
        document = {
            "profile": "temporary-bola-replan-v2",
            "origin": normalized["origin"],
            "with_bystander": normalized["with_bystander"],
            "source_kind": "model_proposal",
            "phases": [
                "observe_two_principal_baselines",
                "cross_apply_one_object_identifier",
                "optional_bystander_public_resource_control",
                "deterministic_bola_verify_case",
                "record_unexecuted_write_candidates_as_review",
            ],
            "automatic_read_count": len(automatic),
            "approval_required_write_count": len(approval),
            "prohibited_delete_count": len(prohibited),
            "revision": len(completed),
            "completed_case_ids": completed,
            "decision": decision,
            "next_case": remaining[0] if remaining else None,
            "remaining_count": len(remaining),
            "last_result_interpretation": interpretation,
            "progress_proposal": {
                "completed_case_ids": completed,
                "last_result": last,
                "revision": len(completed),
                "remaining_count": len(remaining),
                "status": "complete" if decision == "complete" else "incomplete",
            },
            "instructions": (
                "The next case is proposed from model-reported progress. "
                "Verify actual evidence and approval before execution."
            ),
        }
        if len(normalized["cases"]) <= 100:
            document.update(
                automatic_read_cases=automatic,
                approval_required_write_cases=approval,
                prohibited_delete_cases=prohibited,
                remaining_case_ids=[case["case_id"] for case in remaining],
            )
        return ToolOutput(json.dumps(document, ensure_ascii=False), synthetic=True)

    spec = ToolSpec(
        "bola_scan_plan",
        load_prompt("tools/bola_scan_plan/description.md"),
        {
            "type": "object",
            "properties": {
                "origin": {"type": "string", "format": "uri"},
                "with_bystander": {"type": "boolean", "default": False},
                "completed_case_ids": {
                    "type": "array",
                    "uniqueItems": True,
                    "maxItems": MAX_PLAN_CASES,
                    "items": {"type": "string", "minLength": 1, "maxLength": 128},
                },
                "last_result": {
                    "type": "object",
                    "properties": {
                        "case_id": {"type": "string", "minLength": 1, "maxLength": 128},
                        "verdict": {"enum": ["PASS", "FAIL", "REVIEW", "ERROR"]},
                        "reason_code": {"type": "string", "maxLength": 128},
                    },
                    "required": ["case_id", "verdict", "reason_code"],
                    "additionalProperties": False,
                },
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
            },
            "required": ["origin", "with_bystander", "cases"],
            "additionalProperties": False,
        },
        plan,
        url_params=("origin",),
        compaction=CompactionPolicy(
            mode="structured",
            preserve_paths=(
                "/profile",
                "/origin",
                "/decision",
                "/revision",
                "/completed_case_ids",
                "/next_case",
                "/remaining_count",
                "/remaining_case_ids",
            ),
        ),
    )
    validator = Draft202012Validator(spec.parameters)
    return spec


def _normalize(arguments: dict[str, Any]) -> dict[str, Any]:
    raw_origin = arguments["origin"]
    base = resolve_http_url(raw_origin)
    if (
        not base
        or urlsplit(raw_origin).path not in {"", "/"}
        or any(c in raw_origin for c in "?#")
        or urlsplit(base).port == 0
    ):
        raise ValueError("Invalid HTTP origin")
    origin = base.rstrip("/")
    cases: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in arguments["cases"]:
        case = dict(item)
        case_id = str(case["case_id"])
        if case_id in seen:
            raise ValueError("Duplicate case ID")
        seen.add(case_id)
        if any(
            not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", case[key])
            for key in ("case_id", "owner_context_id", "requester_context_id")
        ):
            raise ValueError("Invalid identifier")
        if case["owner_context_id"] == case["requester_context_id"]:
            raise ValueError("The two context IDs must be distinct")
        raw, separator, suffix = case["endpoint"].partition(" [")
        if separator:
            location = case["location"]
            if location == "header":
                match = re.fullmatch(r"Header ([A-Za-z0-9-]+)=\{object_id\}\]", suffix)
                if not match or is_sensitive_name(match[1]):
                    raise ValueError("Invalid header annotation")
            elif (
                location not in {"json", "form", "graphql"}
                or suffix != f"{location}: 객체 위치 연결 필요]"
            ):
                raise ValueError("Invalid endpoint annotation")
        if not (raw.startswith("/") or urlsplit(raw).scheme) or raw.startswith("//") or "#" in raw:
            raise ValueError("Expected an absolute URL or root-relative path")
        endpoint = resolve_http_url(raw, base)
        if not endpoint or urlsplit(endpoint)[:2] != urlsplit(base)[:2]:
            raise ValueError("Endpoint outside origin")
        path = urlsplit(raw).path
        if (
            re.search(r"%(?:2f|25|3f|23|(?![0-9a-f]{2}))", path, re.I)
            or any(part in {".", ".."} for part in unquote(path).split("/"))
            or re.search(r"[\x00-\x1f\x7f]", unquote(path))
        ):
            raise ValueError("Ambiguous endpoint path")
        if any(
            not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", name)
            or is_sensitive_name(name)
            or value != "{object_id}"
            for name, value in parse_qsl(urlsplit(endpoint).query, keep_blank_values=True)
        ):
            raise ValueError("Only public query templates are accepted")
        case["endpoint"] = endpoint + separator + suffix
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
