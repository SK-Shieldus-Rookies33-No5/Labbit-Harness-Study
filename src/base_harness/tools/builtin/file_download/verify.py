"""저장된 파일 다운로드 증거를 케이스 계획과 대조해 판정한다."""

from __future__ import annotations

import json
from dataclasses import asdict
from threading import Lock
from typing import Any

from base_harness.prompts import load_prompt
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from .case import TraversalCase, url_key
from .coverage import VerifiedDownloadSurfaces, surface_keys
from .observed import ObservedDownloadCase, evaluate_observed
from .plan import DownloadPlans
from .verifier import evaluate


def file_download_verify_tool(
    store: TransactionStore,
    case: TraversalCase | None = None,
    plans: DownloadPlans | None = None,
    coverage: VerifiedDownloadSurfaces | None = None,
) -> ToolSpec:
    """같은 실행의 모든 관련 HTTP 기록을 순서대로 검증한다."""
    if case is not None and not isinstance(case, TraversalCase):
        raise ValueError("A validated TraversalCase is required")
    plans = plans if plans is not None else DownloadPlans()
    recorded: set[str] = set()
    lock = Lock()

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        selected = case if case is not None else plans.get(context.run_id)
        if selected is None:
            return ToolOutput("Call file_download_plan in this run first", is_error=True)
        allowed_keys = {url_key(url) for url in selected.allowed_urls}
        ids = arguments.get("transaction_ids")
        if (
            set(arguments) != {"transaction_ids"}
            or not isinstance(ids, list)
            or not 1 <= len(ids) <= 32
            or any(not isinstance(cid, str) or not 1 <= len(cid) <= 128 for cid in ids)
            or len(set(ids)) != len(ids)
        ):
            return ToolOutput("Use 1..32 distinct HTTP transaction IDs only", is_error=True)

        records = []
        failed = 0
        try:
            # ids() takes one ordered snapshot. Use original records for exact evidence quotes.
            for cid in store.ids(context.run_id):
                record = store.get(context.run_id, cid)
                if record is None or url_key(record["request"]["url"]) not in allowed_keys:
                    continue
                if record.get("run_id") != context.run_id or record.get("transaction_id") != cid:
                    return ToolOutput("Stored HTTP evidence identity mismatch", is_error=True)
                execution = record.get("execution") or {}
                if (
                    record.get("response") is None
                    or cid not in context.evidence_ids
                    or execution.get("error")
                    or execution.get("timeout")
                ):
                    failed += 1
                else:
                    records.append(record)
            if ids != [r["transaction_id"] for r in records]:
                return ToolOutput(
                    "Include all successful endpoint samples in collection order", is_error=True
                )
            if isinstance(selected, ObservedDownloadCase) and failed == 0:
                expected_urls = [
                    selected.baseline_url,
                    *(request["url"] for request in selected.plan()),
                ]
                observed_urls = [record["request"]["url"] for record in records]
                if observed_urls != expected_urls:
                    mismatch = next(
                        (
                            index for index, (actual, expected) in enumerate(
                                zip(observed_urls, expected_urls, strict=False)
                            ) if actual != expected),
                        min(len(observed_urls), len(expected_urls)),
                    )
                    stopped_early = observed_urls == expected_urls[: len(observed_urls)]
                    return ToolOutput(
                        json.dumps({
                            "error": "incomplete_download_plan",
                            "first_mismatch_evidence_index": mismatch,
                            "observed_http_evidence_count": len(observed_urls),
                            "required_http_evidence_count": len(expected_urls),
                            "missing_http_evidence_count": max(
                                0, len(expected_urls) - len(observed_urls)
                            ),
                            "next_action": (
                                (
                                    "The sequence stopped before the planned end. "
                                    if stopped_early
                                    else "The planned order was broken. "
                                )
                                + "Start a fresh proof worker whose approval covers "
                                "required_http_evidence_count GET calls on this endpoint and "
                                "execute every request, including non-200 probes and restoration."
                            ),
                        }),
                        is_error=True,
                    )
            finding = (
                evaluate_observed(selected, records, failed)
                if isinstance(selected, ObservedDownloadCase)
                else evaluate(selected, records, failed_attempts=failed)
            )
            output = ToolOutput(
                json.dumps(asdict(finding), ensure_ascii=False), findings=(finding,)
            )
        except (KeyError, TypeError, ValueError, AttributeError):
            return ToolOutput("Invalid stored HTTP evidence", is_error=True)
        with lock:
            if context.run_id in recorded:
                return ToolOutput("A finding is already recorded for this run", is_error=True)
            recorded.add(context.run_id)
        if coverage is not None and isinstance(selected, ObservedDownloadCase):
            baseline = store.get(context.run_id, selected.baseline_transaction_id)
            if baseline is not None:
                coverage.mark(
                    store, context.run_id,
                    *surface_keys(baseline, selected.mutation_location, selected.parameter),
                    finding.verdict.value,
                )
        return output

    return ToolSpec(
        name="file_download_verify",
        description=load_prompt("tools/file_download_verify/description.md"),
        parameters={
            "type": "object",
            "properties": {
                "transaction_ids": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 32,
                    "uniqueItems": True,
                    "items": {"type": "string", "minLength": 1, "maxLength": 128},
                }
            },
            "required": ["transaction_ids"],
            "additionalProperties": False,
        },
        handler=handler,
    )
