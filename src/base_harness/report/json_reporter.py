"""공유 스키마 버전 2의 JSON 실행 보고서를 만든다.

버전 2는 판정에 reason_code, missing_evidence, limitations, next_checks를, 증거에 field와
quote를 더했다. 버전 1의 키는 그대로다.

The payload is built from explicit public field lists, so private RunResult data (verifier
attestations, loop-stage assessments, anything added later) never reaches report-v2.
"""

import json
from collections.abc import Mapping
from typing import Any

from base_harness.redaction import public_log_path, sanitize_output
from base_harness.types import EvidenceRef, Finding, RunResult, Verdict, to_jsonable

# report-v2 `run` keys, in their published order (schemas/report-v2.schema.json).
PUBLIC_RUN_FIELDS: tuple[str, ...] = (
    "run_id",
    "task",
    "stop_reason",
    "steps",
    "tool_calls",
    "started_at",
    "ended_at",
    "model",
    "usage",
    "error",
    "log_path",
)
PUBLIC_FINDING_FIELDS: tuple[str, ...] = (
    "check",
    "verdict",
    "title",
    "target",
    "rationale",
    "evidence",
    "remediation",
    "reason_code",
    "missing_evidence",
    "limitations",
    "next_checks",
    "collection",
    "confirmed_impact",
    "potential_impact",
)
PUBLIC_EVIDENCE_FIELDS: tuple[str, ...] = ("call_id", "note", "field", "quote")
_OPTIONAL_TEXT = ("confirmed_impact", "potential_impact")


def public_evidence(ref: EvidenceRef) -> dict[str, Any]:
    return {name: getattr(ref, name) for name in PUBLIC_EVIDENCE_FIELDS}


def public_finding(finding: Finding) -> dict[str, Any]:
    """report-v2 finding object: empty impact texts and a missing collection are omitted.

    The Iter42 supersession stamp (`collection["subject"]`) is host data for the engine's
    run report; report-v2's `$defs.collection` has no place for it, so it is left out here and
    a collection that held nothing else is omitted, as before the stamp existed."""
    payload: dict[str, Any] = {}
    for name in PUBLIC_FINDING_FIELDS:
        value = getattr(finding, name)
        if name == "collection" and isinstance(value, Mapping) and "subject" in value:
            value = {key: item for key, item in value.items() if key != "subject"} or None
        omitted = (name in _OPTIONAL_TEXT and not value) or (
            name == "collection" and value is None
        )
        if name == "evidence":
            payload[name] = [public_evidence(ref) for ref in value]
        elif not omitted:
            payload[name] = to_jsonable(value)
    return payload


def public_run(result: RunResult) -> dict[str, Any]:
    return {name: to_jsonable(getattr(result, name)) for name in PUBLIC_RUN_FIELDS}


class JsonReporter:
    """실행 메타데이터와 판정 근거를 안정된 JSON 구조로 출력한다."""

    def render(self, result: RunResult) -> str:
        payload = {
            "schema_version": 2,
            "run": public_run(result),
            "summary": {
                "total": len(result.findings),
                **{
                    verdict.value: sum(f.verdict == verdict for f in result.findings)
                    for verdict in Verdict
                },
            },
            "findings": [public_finding(finding) for finding in result.findings],
            "final_text": result.final_text,
        }
        safe = sanitize_output(payload)
        safe["run"]["log_path"] = public_log_path(result.log_path)
        return json.dumps(safe, indent=2, ensure_ascii=False)
