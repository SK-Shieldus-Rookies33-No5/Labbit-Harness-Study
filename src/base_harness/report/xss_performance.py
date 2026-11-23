"""Measure XSS scan execution from saved Harness artifacts.

These are operational and evidence-linkage metrics. A linked FAIL is not a
human-confirmed true positive; precision and recall require labeled cases.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from base_harness.types import RunResult, Verdict

from .scan import evidence_links

_XSS_CHECKS = {"xss", "stored_xss", "reflected_xss", "dom_xss"}
_BROWSER_TOOLS = {
    "browser_runtime",
    "xss_browser_observe",
    "xss_browser_probe",
    "xss_browser_observe_stored_generic",
}


def _rows(path: Path) -> list[dict[str, Any]]:
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    if not all(isinstance(row, dict) for row in rows):
        raise ValueError("JSONL rows must be objects")
    return rows


def _ratio(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 4) if denominator else None


def _elapsed_ms(started_at: str, ended_at: str) -> int | None:
    try:
        start, end = datetime.fromisoformat(started_at), datetime.fromisoformat(ended_at)
        if start.tzinfo is None or end.tzinfo is None or end < start:
            return None
        return int((end - start).total_seconds() * 1000)
    except (TypeError, ValueError):
        return None


def _fingerprint(check: str, target: str) -> str:
    return hashlib.sha256(f"{check}\x00{target}".encode()).hexdigest()[:20]


def _browser_blocked(data: dict[str, Any]) -> bool:
    content = data.get("content", "")
    if not isinstance(content, str):
        return False
    try:
        detail = json.loads(content)
    except ValueError:
        return "blocked request" in content.lower()
    return isinstance(detail, dict) and detail.get("reason_code") == "XSS_BROWSER_BLOCKED_REQUESTS"


def _linked_runtime(finding_index: int, call_ids: set[str], links: list[dict]) -> bool:
    relevant = [link for link in links if link.get("finding_index") == finding_index]
    if not relevant or any(
        not any(
            link.get("call_id") == call_id and link.get("status") == "linked" for link in relevant
        )
        for call_id in call_ids
    ):
        return False
    return any(
        link.get("call_id") in call_ids
        and link.get("status") == "linked"
        and str(link.get("transactions_path", "")).endswith(".browser-observations.jsonl")
        for link in relevant
    )


def summarize_xss_run(
    result: RunResult, transactions_path: Path, *, variant: str = "default"
) -> dict[str, Any]:
    """Summarize one run without sending requests or trusting model verdicts alone."""
    if not variant or not isinstance(variant, str):
        raise ValueError("variant must be a non-empty string")
    issues: list[str] = []
    events: list[dict[str, Any]] | None
    transactions: list[dict[str, Any]] | None
    try:
        events = [row for row in _rows(Path(result.log_path)) if row.get("run_id") == result.run_id]
    except (OSError, ValueError, TypeError):
        events = None
        issues.append("event_log_unavailable")
    try:
        transactions = [
            row for row in _rows(transactions_path) if row.get("run_id") == result.run_id
        ]
    except (OSError, ValueError):
        transactions = None
        issues.append("transactions_unavailable")

    # evidence_links also validates the verdict event and browser/HTTP artifact chain.
    links, link_issues = evidence_links(result, transactions_path)
    if link_issues:
        issues.append("evidence_links_incomplete")

    network_count = (
        sum(
            isinstance(row.get("request"), dict)
            and isinstance(row.get("transaction_id"), str)
            and "reference" not in row
            for row in transactions
        )
        if transactions is not None
        else None
    )
    non_read_method_count = (
        sum(
            isinstance(row.get("request"), dict)
            and str(row["request"].get("method", "")).upper() not in {"GET", "HEAD", "OPTIONS"}
            and "reference" not in row
            for row in transactions
        )
        if transactions is not None
        else None
    )

    browser_attempts = browser_failures = browser_blocked = None
    candidate_ids: set[str] = set()
    surface_map_calls = 0
    if events is not None:
        calls = {
            data["call_id"]: data.get("name")
            for row in events
            if row.get("event") == "tool_call"
            and isinstance((data := row.get("data")), dict)
            and isinstance(data.get("call_id"), str)
            and data.get("name") in _BROWSER_TOOLS
        }
        results = {
            data["call_id"]: data
            for row in events
            if row.get("event") == "tool_result"
            and isinstance((data := row.get("data")), dict)
            and data.get("call_id") in calls
        }
        browser_attempts = len(calls)
        browser_failures = sum(results.get(call_id, {}).get("status") != "ok" for call_id in calls)
        browser_blocked = sum(_browser_blocked(data) for data in results.values())
        for row in events:
            data = row.get("data")
            if (
                row.get("event") != "tool_result"
                or not isinstance(data, dict)
                or data.get("name") != "xss_surface_map"
                or data.get("status") != "ok"
            ):
                continue
            try:
                content = json.loads(data.get("content", ""))
            except (TypeError, ValueError):
                continue
            if isinstance(content, dict):
                surface_map_calls += 1
                candidate_ids.update(
                    candidate["candidate_id"]
                    for candidate in content.get("candidates", [])
                    if isinstance(candidate, dict)
                    and isinstance(candidate.get("candidate_id"), str)
                )

    linked_fails: set[str] = set()
    linked_passes = 0
    unlinked_definite = 0
    review_reasons: Counter[str] = Counter()
    for index, finding in enumerate(result.findings):
        if finding.check not in _XSS_CHECKS:
            continue
        if finding.verdict is Verdict.REVIEW:
            review_reasons[finding.reason_code or "UNSPECIFIED"] += 1
            continue
        refs = {ref.call_id for ref in finding.evidence}
        if refs and _linked_runtime(index, refs, links):
            if finding.verdict is Verdict.FAIL:
                linked_fails.add(_fingerprint(finding.check, finding.target))
            else:
                linked_passes += 1
        else:
            unlinked_definite += 1
            review_reasons["XSS_REPORT_LINK_UNAVAILABLE"] += 1

    tokens = result.usage.get("total_tokens")
    if type(tokens) is not int or tokens < 0:
        tokens = None
    return {
        "schema_version": "xss-performance-1",
        "variant": variant,
        "run_id": result.run_id,
        "stop_reason": result.stop_reason.value,
        "analysis_status": "partial" if issues else "completed",
        "issues": sorted(set(issues)),
        "http_transactions": network_count,
        "non_read_method_transactions": non_read_method_count,
        "get_side_effects_assessed": False,
        "browser_attempts": browser_attempts,
        "browser_failures": browser_failures,
        "browser_blocked_request_failures": browser_blocked,
        "browser_failure_rate": (
            _ratio(browser_failures, browser_attempts)
            if browser_failures is not None and browser_attempts is not None
            else None
        ),
        "surface_map_calls": surface_map_calls if events is not None else None,
        "surface_candidates_returned": (
            len(candidate_ids) if events is not None and surface_map_calls else None
        ),
        "evidence_linked_fail_count": len(linked_fails),
        "evidence_linked_fail_fingerprints": sorted(linked_fails),
        "evidence_linked_pass_count": linked_passes,
        "unlinked_pass_fail_count": unlinked_definite,
        "effective_review_count": sum(review_reasons.values()),
        "review_reason_codes": dict(sorted(review_reasons.items())),
        "evidence_linked_fail_per_100_http_transactions": (
            round(100 * len(linked_fails) / network_count, 2)
            if network_count and not issues
            else None
        ),
        "elapsed_ms": _elapsed_ms(result.started_at, result.ended_at),
        "total_tokens": tokens,
        "limitations": [
            "Evidence-linked FAIL measures artifact linkage, not a human-confirmed true positive.",
            "Precision and recall require separately labeled human verdicts.",
            "GET may change server state; non-read method count does not prove read-only behavior.",
            "Request efficiency uses captured HTTP transactions, excluding browser asset requests.",
        ],
    }


def aggregate_xss_runs(runs: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Compare variants while deduplicating the same linked finding across runs."""
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for run in runs:
        if run.get("schema_version") != "xss-performance-1":
            raise ValueError("unsupported XSS performance summary")
        grouped[run["variant"]].append(run)
    variants: dict[str, dict[str, Any]] = {}
    for variant, rows in sorted(grouped.items()):
        unique = {item for row in rows for item in row["evidence_linked_fail_fingerprints"]}
        requests = (
            sum(row["http_transactions"] for row in rows)
            if all(row["http_transactions"] is not None for row in rows)
            else None
        )
        browser = (
            sum(row["browser_attempts"] for row in rows)
            if all(row["browser_attempts"] is not None for row in rows)
            else None
        )
        failures = (
            sum(row["browser_failures"] for row in rows)
            if all(row["browser_failures"] is not None for row in rows)
            else None
        )
        reviews = Counter()
        for row in rows:
            reviews.update(row["review_reason_codes"])
        variants[variant] = {
            "runs": len(rows),
            "complete_artifact_runs": sum(row["analysis_status"] == "completed" for row in rows),
            "http_transactions": requests,
            "browser_attempts": browser,
            "browser_failures": failures,
            "browser_failure_rate": (
                _ratio(failures, browser) if failures is not None and browser is not None else None
            ),
            "unique_evidence_linked_fails": len(unique),
            "evidence_linked_fail_per_100_http_transactions": (
                round(100 * len(unique) / requests, 2)
                if requests and all(row["analysis_status"] == "completed" for row in rows)
                else None
            ),
            "effective_review_count": sum(reviews.values()),
            "review_reason_codes": dict(sorted(reviews.items())),
            "total_tokens": (
                sum(row["total_tokens"] for row in rows)
                if all(row["total_tokens"] is not None for row in rows)
                else None
            ),
            "elapsed_ms": (
                sum(row["elapsed_ms"] for row in rows)
                if all(row["elapsed_ms"] is not None for row in rows)
                else None
            ),
        }
    return {
        "schema_version": "xss-performance-aggregate-1",
        "variants": variants,
        "limitations": [
            "Evidence-linked FAIL is not a true-positive label; accuracy needs human labels.",
            "Only saved Harness artifacts count; browser subrequests are outside HTTP totals.",
        ],
    }
