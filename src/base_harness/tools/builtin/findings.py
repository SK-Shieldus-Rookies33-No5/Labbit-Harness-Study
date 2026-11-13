"""이번 실행의 증거를 참조하는 구조화 판정만 기록한다."""

from typing import Any

from base_harness.types import EvidenceRef, Finding, ToolContext, ToolOutput, ToolSpec, Verdict


def report_finding_tool() -> ToolSpec:
    """증거 참조와 판정의 일관성을 검사하는 도구를 만든다."""

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        evidence = tuple(
            EvidenceRef(item["call_id"], item.get("note", ""))
            for item in arguments.get("evidence", [])
        )
        for item in evidence:
            if item.call_id not in context.evidence_ids:
                return ToolOutput(
                    f"unknown evidence call_id: {item.call_id}; "
                    "use a successful call from this run",
                    is_error=True,
                )
        verdict = Verdict(arguments["verdict"])
        if verdict in {Verdict.FAIL, Verdict.PASS} and not evidence:
            return ToolOutput(
                f"{verdict} requires evidence; report an unverified finding as REVIEW",
                is_error=True,
            )
        finding = Finding(
            check=arguments["check"],
            verdict=verdict,
            title=arguments["title"],
            target=arguments["target"],
            rationale=arguments["rationale"],
            evidence=evidence,
            remediation=arguments.get("remediation", ""),
        )
        return ToolOutput(
            content=f"finding recorded: {finding.check} [{finding.verdict}] {finding.title}",
            findings=(finding,),
        )

    return ToolSpec(
        name="report_finding",
        description="Record a finding with evidence from successful tool calls in this run.",
        parameters={
            "type": "object",
            "properties": {
                "check": {"type": "string"},
                "verdict": {"type": "string", "enum": ["PASS", "FAIL", "REVIEW"]},
                "title": {"type": "string"},
                "target": {"type": "string"},
                "rationale": {"type": "string"},
                "evidence": {
                    "type": "array",
                    "default": [],
                    "items": {
                        "type": "object",
                        "properties": {
                            "call_id": {"type": "string"},
                            "note": {"type": "string"},
                        },
                        "required": ["call_id"],
                        "additionalProperties": False,
                    },
                },
                "remediation": {"type": "string"},
            },
            "required": ["check", "verdict", "title", "target", "rationale"],
            "additionalProperties": False,
        },
        handler=handler,
    )
