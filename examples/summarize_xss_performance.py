"""Summarize a saved XSS Harness run without sending another request.

Example:
  PYTHONPATH=src .venv/bin/python examples/summarize_xss_performance.py \
    --report-json work/xss-url-checks/<run-dir>/<run-id>.json \
    --transactions work/xss-url-checks/<run-dir>/<run-id>.transactions.jsonl
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from base_harness.report.xss_performance import summarize_xss_run
from base_harness.types import EvidenceRef, Finding, RunResult, StopReason, Verdict


def _run_result(report_path: Path) -> RunResult:
    document = json.loads(report_path.read_text(encoding="utf-8"))
    if document.get("schema_version") != 2 or not isinstance(document.get("run"), dict):
        raise ValueError("expected a Harness report-v2 JSON file")
    run = document["run"]
    findings = tuple(
        Finding(
            check=item["check"],
            verdict=Verdict(item["verdict"]),
            title=item["title"],
            target=item["target"],
            rationale=item["rationale"],
            evidence=tuple(EvidenceRef(**ref) for ref in item.get("evidence", [])),
            remediation=item.get("remediation", ""),
            reason_code=item.get("reason_code", ""),
            missing_evidence=tuple(item.get("missing_evidence", [])),
            limitations=tuple(item.get("limitations", [])),
            next_checks=tuple(item.get("next_checks", [])),
            collection=item.get("collection"),
        )
        for item in document.get("findings", [])
    )
    return RunResult(
        run_id=run["run_id"],
        task=run["task"],
        stop_reason=StopReason(run["stop_reason"]),
        final_text=document.get("final_text", ""),
        findings=findings,
        steps=run["steps"],
        tool_calls=run["tool_calls"],
        started_at=run["started_at"],
        ended_at=run["ended_at"],
        model=run.get("model", ""),
        usage=run.get("usage", {}),
        error=run.get("error", ""),
        log_path=run["log_path"],
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Summarize XSS run artifacts without network access"
    )
    parser.add_argument("--report-json", type=Path, required=True)
    parser.add_argument("--transactions", type=Path, required=True)
    parser.add_argument("--variant", default="default")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = summarize_xss_run(
        _run_result(args.report_json), args.transactions, variant=args.variant
    )
    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")


if __name__ == "__main__":
    main()
