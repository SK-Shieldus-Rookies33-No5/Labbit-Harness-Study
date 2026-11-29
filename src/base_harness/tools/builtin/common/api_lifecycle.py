"""Compare declared, managed, deployed and observed API routes."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

from base_harness.prompts import load_prompt
from base_harness.tools.transactions import TransactionStore
from base_harness.types import EvidenceRef, Finding, ToolContext, ToolOutput, ToolSpec, Verdict

_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}


def _key(route: dict[str, Any]) -> tuple[str, str]:
    method, path = route["method"].upper(), route["path"]
    if method not in _METHODS or not path.startswith("/") or path.startswith("//") or "?" in path:
        raise ValueError("invalid route")
    return method, path


def _matches_route(template: str, actual: str) -> bool:
    declared = template.strip("/").split("/")
    observed = actual.strip("/").split("/")
    return len(declared) == len(observed) and all(
        part == value or (part.startswith("{") and part.endswith("}"))
        for part, value in zip(declared, observed, strict=True)
    )


def api_verify_lifecycle_tool(store: TransactionStore) -> ToolSpec:
    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        spec_id = args["spec_transaction_id"]
        usage_ids = args["usage_transaction_ids"]
        if (
            spec_id not in context.evidence_ids
            or any(item not in context.evidence_ids for item in usage_ids)
            or len(set([spec_id, *usage_ids])) != len(usage_ids) + 1
        ):
            return ToolOutput("Use unique local evidence IDs from this worker", is_error=True)
        spec_record = store.get(context.run_id, spec_id)
        usage_records = [store.get(context.run_id, item) for item in usage_ids]
        if spec_record is None or any(item is None for item in usage_records):
            return ToolOutput("Stored API lifecycle evidence is missing", is_error=True)
        try:
            for item in [spec_record, *usage_records]:
                if item.get("run_id") != context.run_id or "reference" in item:
                    raise ValueError("different run or reference")
            response = spec_record["response"]
            if (
                response["status"] != 200
                or response["body"]["state"] != "captured"
                or response["body"]["truncated"] is not False
                or spec_record.get("execution", {}).get("error")
            ):
                raise ValueError("incomplete specification")
            spec = json.loads(response["body"]["text"])
            if not (str(spec.get("openapi", "")).startswith("3.") or spec.get("swagger") == "2.0"):
                raise ValueError("not an OpenAPI document")
            spec_routes = {}
            for path, methods in spec["paths"].items():
                for method, operation in methods.items():
                    if method.upper() in _METHODS and isinstance(operation, dict):
                        spec_routes[(method.upper(), path)] = bool(
                            operation.get("deprecated", False)
                        )
            deployed = {_key(item): item for item in args["deployment_history"] if item["active"]}
            managed = {_key(item) for item in args["managed_routes"]}
            if len(deployed) != sum(item["active"] for item in args["deployment_history"]):
                raise ValueError("duplicate deployed route")
            usage: list[tuple[str, str, str]] = []
            origin = urlsplit(spec_record["request"]["url"])
            for record in usage_records:
                request = record["request"]
                parts = urlsplit(request["url"])
                if (parts.scheme, parts.netloc) != (origin.scheme, origin.netloc):
                    raise ValueError("usage outside specification origin")
                if record.get("execution", {}).get("error") or record.get("response") is None:
                    continue
                usage.append((request["method"].upper(), parts.path, record["transaction_id"]))
        except (KeyError, ValueError, TypeError, AttributeError):
            return ToolOutput("Invalid API specification or lifecycle inventories", is_error=True)

        findings = []
        rows = []
        for (method, path), deployment in sorted(deployed.items()):
            key = method, path
            matching_usage = [
                transaction_id for used_method, used_path, transaction_id in usage
                if used_method == method and _matches_route(path, used_path)
            ]
            if deployment.get("retired") is True:
                verdict, code, reason = Verdict.FAIL, "RETIRED_ROUTE_ACTIVE", (
                    "The supplied deployment history marks this route retired, "
                    "but also lists it as active."
                )
            elif spec_routes.get(key) is True:
                verdict, code, reason = Verdict.REVIEW, "DEPRECATED_ROUTE_ACTIVE", (
                    "A route marked deprecated in the captured OpenAPI "
                    "specification remains deployed; a removal policy is needed "
                    "to judge a violation."
                )
            elif key not in managed:
                verdict, code, reason = Verdict.REVIEW, "UNMANAGED_ROUTE", (
                    "The deployed route is absent from the supplied management inventory."
                )
            elif key not in spec_routes:
                verdict, code, reason = Verdict.REVIEW, "UNDOCUMENTED_ROUTE", (
                    "The deployed route is absent from the captured OpenAPI specification."
                )
            elif not matching_usage:
                verdict, code, reason = Verdict.REVIEW, "UNUSED_CANDIDATE", (
                    "No usage was present in the supplied captures; inactivity is not proved."
                )
            else:
                verdict, code, reason = Verdict.PASS, "ACTIVE_MANAGED_ROUTE", (
                    "The deployed route appears in the specification, "
                    "management list, and usage captures."
                )
            target = f"{origin.scheme}://{origin.netloc}{path}"
            finding = Finding(
                check="api-lifecycle", verdict=verdict,
                title=f"API lifecycle: {method} {path}", target=target,
                rationale=reason, reason_code=code,
                evidence=(
                    EvidenceRef(call_id=spec_id, note="captured OpenAPI specification"),
                    *(EvidenceRef(call_id=item, note="matching usage capture")
                      for item in matching_usage),
                ),
                missing_evidence=(
                    ("Complete gateway/server access logs for a defined observation window",)
                    if code == "UNUSED_CANDIDATE" else ()
                ),
                limitations=(
                    "Management and deployment data are supplied under "
                    f"{args['policy_reference']}.",
                    "The tool cannot attest that these inventories are complete or authoritative.",
                ),
            )
            findings.append(finding)
            rows.append({
                "method": method, "path": path, "release_id": deployment["release_id"],
                "verdict": verdict.value, "reason_code": code,
            })
        return ToolOutput(
            json.dumps({"routes": rows, "checked_count": len(rows)}, ensure_ascii=False),
            findings=tuple(findings),
        )

    route_schema = {
        "type": "object",
        "properties": {
            "method": {"type": "string", "enum": sorted(_METHODS)},
            "path": {"type": "string", "pattern": "^/", "maxLength": 300},
        },
        "required": ["method", "path"], "additionalProperties": False,
    }
    return ToolSpec(
        "api_verify_lifecycle", load_prompt("tools/api_verify_lifecycle/description.md"),
        {
            "type": "object",
            "properties": {
                "spec_transaction_id": {"type": "string", "minLength": 1},
                "usage_transaction_ids": {
                    "type": "array", "maxItems": 200, "uniqueItems": True,
                    "items": {"type": "string", "minLength": 1},
                },
                "deployment_history": {
                    "type": "array", "minItems": 1, "maxItems": 200,
                    "items": {
                        "type": "object",
                        "properties": {
                            **route_schema["properties"],
                            "release_id": {"type": "string", "minLength": 1},
                            "active": {"type": "boolean"},
                            "retired": {"type": "boolean"},
                        },
                        "required": ["method", "path", "release_id", "active"],
                        "additionalProperties": False,
                    },
                },
                "managed_routes": {"type": "array", "maxItems": 200, "items": route_schema},
                "policy_reference": {"type": "string", "minLength": 1, "maxLength": 200},
            },
            "required": ["spec_transaction_id", "usage_transaction_ids",
                         "deployment_history", "managed_routes", "policy_reference"],
            "additionalProperties": False,
        },
        handler,
    )
