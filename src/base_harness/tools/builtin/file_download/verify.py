"""저장된 파일 다운로드 증거를 케이스 계획과 대조해 판정한다."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import asdict
from typing import Any

from base_harness.prompts import load_prompt
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from .case import TraversalCase, url_key
from .coverage import VerifiedDownloadSurfaces, surface_keys
from .observed import ObservedDownloadCase, evaluate_observed
from .plan import DownloadCase, DownloadPlans
from .verifier import evaluate

_RETRY_IN_FRESH_WORKER = (
    "Start a fresh proof worker whose approval covers required_http_evidence_count GET calls "
    "on this endpoint and execute every request, including non-200 probes and restoration."
)


def endpoint_records(
    store: TransactionStore,
    run_id: str,
    selected: DownloadCase,
    admitted: Callable[[str, dict[str, Any]], bool],
) -> tuple[list[dict[str, Any]], int] | str:
    """This run's stored attempts on the plan's endpoint URLs, in collection order.

    Returns (successful records, failed attempt count), or a fixed error text when a stored
    record does not carry its own run and transaction ID. An attempt with no response, an
    execution error or timeout, or that `admitted` refuses as evidence of this call counts as
    failed; it is never dropped silently. May raise KeyError / TypeError / ValueError /
    AttributeError on a malformed record (callers answer "Invalid stored HTTP evidence")."""
    allowed_keys = {url_key(url) for url in selected.allowed_urls}
    records = []
    failed = 0
    # ids() takes one ordered snapshot. Use original records for exact evidence quotes.
    for cid in store.ids(run_id):
        record = store.get(run_id, cid)
        if record is None or url_key(record["request"]["url"]) not in allowed_keys:
            continue
        if record.get("run_id") != run_id or record.get("transaction_id") != cid:
            return "Stored HTTP evidence identity mismatch"
        execution = record.get("execution") or {}
        if (
            record.get("response") is None
            or not admitted(cid, record)
            or execution.get("error")
            or execution.get("timeout")
        ):
            failed += 1
        else:
            records.append(record)
    return records, failed


def incomplete_observed_plan(
    selected: ObservedDownloadCase, records: list[dict[str, Any]], *, retry: str = ""
) -> dict[str, Any] | None:
    """The `incomplete_download_plan` error document when the successful endpoint records are
    not exactly the observed GET followed by every planned request; None when they are."""
    expected_urls = [selected.baseline_url, *(request["url"] for request in selected.plan())]
    observed_urls = [record["request"]["url"] for record in records]
    if observed_urls == expected_urls:
        return None
    mismatch = next(
        (
            index for index, (actual, expected) in enumerate(
                zip(observed_urls, expected_urls, strict=False)
            ) if actual != expected),
        min(len(observed_urls), len(expected_urls)),
    )
    stopped_early = observed_urls == expected_urls[: len(observed_urls)]
    return {
        "error": "incomplete_download_plan",
        "first_mismatch_evidence_index": mismatch,
        "observed_http_evidence_count": len(observed_urls),
        "required_http_evidence_count": len(expected_urls),
        "missing_http_evidence_count": max(0, len(expected_urls) - len(observed_urls)),
        "next_action": (
            (
                "The sequence stopped before the planned end. "
                if stopped_early
                else "The planned order was broken. "
            )
            + (retry or _RETRY_IN_FRESH_WORKER)
        ),
    }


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

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        selected = case if case is not None else plans.get(context.run_id)
        if selected is None:
            return ToolOutput("Call file_download_plan in this run first", is_error=True)
        ids = arguments.get("transaction_ids")
        if (
            set(arguments) != {"transaction_ids"}
            or not isinstance(ids, list)
            or not 1 <= len(ids) <= 32
            or any(not isinstance(cid, str) or not 1 <= len(cid) <= 128 for cid in ids)
            or len(set(ids)) != len(ids)
        ):
            return ToolOutput("Use 1..32 distinct HTTP transaction IDs only", is_error=True)

        try:
            collected = endpoint_records(
                store, context.run_id, selected,
                lambda cid, _record: cid in context.evidence_ids,
            )
            if isinstance(collected, str):
                return ToolOutput(collected, is_error=True)
            records, failed = collected
            if ids != [r["transaction_id"] for r in records]:
                return ToolOutput(
                    "Include all successful endpoint samples in collection order", is_error=True
                )
            if isinstance(selected, ObservedDownloadCase) and failed == 0:
                incomplete = incomplete_observed_plan(selected, records)
                if incomplete is not None:
                    return ToolOutput(json.dumps(incomplete), is_error=True)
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
        if not plans.record(context.run_id):
            return ToolOutput("A finding is already recorded for this run", is_error=True)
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
