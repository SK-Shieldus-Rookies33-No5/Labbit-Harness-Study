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

from base_harness.types import Finding, RunResult, Verdict

from .scan import evidence_links

_XSS_CHECKS = {"xss", "stored_xss", "reflected_xss", "dom_xss"}
_BROWSER_TOOLS = {
    "browser_runtime",
    "xss_browser_observe",
    "xss_browser_probe",
    "xss_browser_probe_post",
    "xss_browser_observe_stored_generic",
    "xss_browser_observe_admin_stored",
}
_VERIFIER_EVIDENCE_FIELDS = {
    "xss_verify_reflected": (
        "baseline_call_id", "probe_call_id", "observation_call_id",
        "baseline_observation_call_id",
    ),
    "xss_verify_dom": (
        "baseline_call_id", "probe_call_id", "observation_call_id",
    ),
    "xss_verify_stored_generic": (
        "baseline_call_id", "write_call_id", "read_call_id", "observation_call_id",
    ),
    "xss_verify_stored": (
        "baseline_call_id", "write_call_id", "read_call_id", "observation_call_id",
    ),
    "xss_verify_admin_stored": (
        "baseline_call_id", "write_call_id", "read_call_id", "observation_call_id",
    ),
}
_INPUT_LOCATIONS = {"query", "fragment_query", "form_body", "json_body"}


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


def _fingerprint(check: str, target: str, identity: tuple[str, ...] | None = None) -> str:
    # Keep the legacy key for old artifacts without a verifiable input identity.
    value = (
        f"{check}\x00{target}"
        if identity is None
        else json.dumps((check, target, *identity), ensure_ascii=False, separators=(",", ":"))
    )
    return hashlib.sha256(value.encode()).hexdigest()[:20]


def _stored_input_identity(
    events: list[dict[str, Any]], arguments: dict[str, Any]
) -> tuple[str, str, str] | None:
    source_id, probe_id = arguments.get("baseline_call_id"), arguments.get("probe_id")
    matches: set[tuple[str, str, str]] = set()
    for row in events:
        data = row.get("data")
        if (
            row.get("event") != "tool_result"
            or not isinstance(data, dict)
            or data.get("name") != "xss_probe_plan"
            or data.get("status") != "ok"
        ):
            continue
        try:
            plan = json.loads(data.get("content", ""))
        except (TypeError, ValueError):
            continue
        if (
            not isinstance(plan, dict)
            or plan.get("mode") != "stored"
            or plan.get("source_call_id") != source_id
            or not isinstance(plan.get("probes"), list)
            or not any(
                isinstance(probe, dict) and probe.get("probe_id") == probe_id
                for probe in plan["probes"]
            )
        ):
            continue
        input_data = plan.get("input")
        if not isinstance(input_data, dict):
            continue
        method, location, parameter = (
            input_data.get("method"), input_data.get("location"),
            input_data.get("parameter"),
        )
        if (
            isinstance(method, str)
            and method in {"GET", "POST"}
            and isinstance(location, str)
            and location in _INPUT_LOCATIONS
            and isinstance(parameter, str)
            and parameter
        ):
            matches.add((method, location, parameter))
    return next(iter(matches)) if len(matches) == 1 else None


def _verified_input_identity(
    finding: Finding, events: list[dict[str, Any]] | None
) -> tuple[str, ...] | None:
    """Use only a unique successful verifier bound to this finding's evidence IDs."""
    if events is None:
        return None
    evidence_ids = {ref.call_id for ref in finding.evidence}
    successful = {
        data["call_id"]: data.get("name")
        for row in events
        if row.get("event") == "tool_result"
        and isinstance((data := row.get("data")), dict)
        and isinstance(data.get("call_id"), str)
        and data.get("status") == "ok"
    }
    matches: list[tuple[str, dict[str, Any]]] = []
    for row in events:
        data = row.get("data")
        if row.get("event") != "tool_call" or not isinstance(data, dict):
            continue
        name, arguments = data.get("name"), data.get("arguments")
        if (
            not isinstance(name, str)
            or name not in _VERIFIER_EVIDENCE_FIELDS
            or not isinstance(data.get("call_id"), str)
            or successful.get(data["call_id"]) != name
            or not isinstance(arguments, dict)
        ):
            continue
        call_ids = [
            arguments[field] for field in _VERIFIER_EVIDENCE_FIELDS[name]
            if field in arguments
        ]
        if (
            not call_ids
            or any(not isinstance(item, str) or not item for item in call_ids)
            or len(call_ids) != len(set(call_ids))
            or set(call_ids) != evidence_ids
        ):
            continue
        matches.append((name, arguments))
    if len(matches) != 1:
        return None
    name, arguments = matches[0]
    if name == "xss_verify_stored_generic":
        source = _stored_input_identity(events, arguments)
    elif name == "xss_verify_admin_stored":
        plans = set()
        for row in events:
            data = row.get("data")
            if (row.get("event") != "tool_result" or not isinstance(data, dict)
                or data.get("name") != "xss_admin_stored_probe_plan"
                or data.get("status") != "ok"):
                continue
            try:
                plan = json.loads(data.get("content", ""))
            except (TypeError, ValueError):
                continue
            if (isinstance(plan, dict)
                and plan.get("probe_id") == arguments.get("probe_id")
                and plan.get("action") in {
                    "click_payload", "ctrl_z", "attachment_preview",
                }):
                plans.add(plan["action"])
        source = ("POST", "administrator_stored_action", next(iter(plans))) if len(plans) == 1 else None
    elif name == "xss_verify_stored":
        # This verifier accepts only the account nickname JSON POST chain.
        # Use the existing stored input fingerprint family for the same sink.
        source = ("POST", "json_body", "nickname")
        name = "xss_verify_stored_generic"
    else:
        location, parameter = arguments.get("input_location"), arguments.get("parameter")
        if location is None and name == "xss_verify_reflected":
            location = "query"
        if location is None and name == "xss_verify_dom":
            location = "fragment_query"
        source = (
            ("POST" if location in {"form_body", "json_body"} else "GET", location, parameter)
            if isinstance(location, str)
            and location in _INPUT_LOCATIONS
            and isinstance(parameter, str)
            and parameter
            else None
        )
    return (name, *source) if source is not None else None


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
    fingerprint_bases: set[str] = set()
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
                identity = _verified_input_identity(finding, events)
                fingerprint_bases.add("input-v1" if identity is not None else "path-v1")
                linked_fails.add(_fingerprint(
                    finding.check, finding.target, identity,
                ))
            else:
                linked_passes += 1
        else:
            unlinked_definite += 1
            review_reasons["XSS_REPORT_LINK_UNAVAILABLE"] += 1

    tokens = result.usage.get("total_tokens")
    if type(tokens) is not int or tokens < 0:
        tokens = None
    fingerprint_basis = (
        "none" if not fingerprint_bases else
        next(iter(fingerprint_bases)) if len(fingerprint_bases) == 1 else "mixed"
    )
    if fingerprint_basis == "mixed":
        issues.append("fingerprint_basis_incompatible")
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
        "evidence_linked_fail_count": (
            len(linked_fails) if fingerprint_basis != "mixed" else None
        ),
        "evidence_linked_fail_fingerprints": sorted(linked_fails),
        "fingerprint_basis": fingerprint_basis,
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
            "Older artifacts without verified input identity use a path-only fingerprint; "
            "mixed fingerprint bases make aggregate unique counts unavailable.",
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
        basis = run.get("fingerprint_basis", "path-v1")
        if not isinstance(basis, str) or basis not in {
            "none", "path-v1", "input-v1", "mixed",
        }:
            raise ValueError("unsupported XSS fingerprint basis")
        grouped[run["variant"]].append(run)
    variants: dict[str, dict[str, Any]] = {}
    for variant, rows in sorted(grouped.items()):
        unique = {item for row in rows for item in row["evidence_linked_fail_fingerprints"]}
        bases = {
            row.get("fingerprint_basis", "path-v1")
            for row in rows if row["evidence_linked_fail_fingerprints"]
        }
        comparable = len(bases) <= 1 and "mixed" not in bases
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
            "unique_evidence_linked_fails": len(unique) if comparable else None,
            "fingerprint_basis": (
                next(iter(bases)) if comparable and bases else
                "none" if comparable else "incompatible"
            ),
            "issues": [] if comparable else ["fingerprint_basis_incompatible"],
            "evidence_linked_fail_per_100_http_transactions": (
                round(100 * len(unique) / requests, 2)
                if comparable and requests
                and all(row["analysis_status"] == "completed" for row in rows)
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
