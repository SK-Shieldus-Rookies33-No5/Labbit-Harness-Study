"""Merge HTTP/HTML and static JS input leads into a bounded XSS exploration map.

The map is intentionally a *candidate* graph. It never claims that an input reaches
an HTML sink, nor that a GET is safe to repeat or that a vulnerability exists.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec
from base_harness.xss_discovery_followup import has_observed_detail_link

from .discovery import _header, xss_discover_inputs_tool
from .js_discovery import xss_js_discover_inputs_tool
from .linked_candidates import _MAX_HTML_CHARS, _SIDE_EFFECT_PATH, _safe_pairs

_SEARCH_QUERY_NAMES = frozenset(
    {"keyword", "search", "searchterm", "search_term", "query", "q", "term"}
)
_MAX_RECOVERY_ACTIONS = 2


def _id(prefix: str, *parts: str) -> str:
    raw = "\x00".join(parts).encode("utf-8")
    return f"{prefix}_{hashlib.sha256(raw).hexdigest()[:16]}"


def _rank(
    sources: set[str], discovered_by: set[str], evidence_count: int, requires_approval: bool
) -> tuple[int, list[str]]:
    """Rank investigation value, not exploit likelihood."""
    reasons: list[str] = []
    score = 0
    if "request" in sources:
        score += 40
        reasons.append("observed_request")
    if "html_form" in sources:
        score += 25
        reasons.append("html_form")
    if "html_link" in sources:
        score += 15
        reasons.append("html_link")
    if "static_js" in discovered_by:
        score += 10
        reasons.append("static_js_lead")
    if evidence_count > 1:
        score += min(10, (evidence_count - 1) * 5)
        reasons.append("multiple_records")
    if requires_approval:
        score -= 20
        reasons.append("state_change_requires_approval")
    else:
        reasons.append("get_side_effects_unassessed")
    return score, reasons


def _recovery_actions(
    store: TransactionStore,
    run_id: str,
    ordered_ids: list[str],
    http_discovery: dict[str, Any],
) -> list[dict[str, Any]]:
    """Suggest a bounded neutral GET when no detail input appeared in saved HTML.

    This is a request *plan*, not a repeat-safety decision or an HTTP request.
    The original URL and query values remain in the transaction store and are
    never returned in the tool output.
    """
    if http_discovery["candidate_list_capped"]:
        return []  # An omitted link could otherwise look like an empty result.
    issues = http_discovery["issues"]
    actions: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for call_id in ordered_ids:
        if len(actions) >= _MAX_RECOVERY_ACTIONS:
            break
        if any(issue.startswith(f"{call_id}:") for issue in issues):
            continue
        record = store.get(run_id, call_id)
        if record is None or (record.get("request") or {}).get("method") != "GET":
            continue
        request_url = (record.get("request") or {}).get("url")
        response = record.get("response") or {}
        body = response.get("body") or {}
        if (
            not isinstance(request_url, str)
            or not isinstance(response.get("status"), int)
            or not 200 <= response["status"] < 300
            or _header(record, "response", "content-type") != "text/html"
            or body.get("state") != "captured"
            or body.get("truncated") is not False
            or not isinstance(body.get("text"), str)
            or len(body["text"]) > _MAX_HTML_CHARS
        ):
            continue
        try:
            parts = urlsplit(request_url)
            pairs = _safe_pairs(request_url)
        except ValueError:
            continue
        if (
            parts.scheme not in {"http", "https"}
            or not parts.netloc
            or parts.username is not None
            or parts.password is not None
            or parts.fragment
            or "\\" in parts.path
            or ".." in parts.path
            or _SIDE_EFFECT_PATH.search(parts.path)
            or pairs is None
        ):
            continue
        current_url = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        if has_observed_detail_link(body["text"], request_url):
            continue
        for parameter, value in pairs:
            key = (current_url, parameter)
            if not value or parameter.casefold() not in _SEARCH_QUERY_NAMES or key in seen:
                continue
            seen.add(key)
            actions.append(
                {
                    "action": "clear_query_parameter",
                    "source_call_id": call_id,
                    "parameter": parameter,
                    "reason": "no_distinct_html_link_input_observed",
                    "requires_repeat_safe_get": True,
                }
            )
            if len(actions) >= _MAX_RECOVERY_ACTIONS:
                break
    return actions


def xss_surface_map_tool(store: TransactionStore) -> ToolSpec:
    """Read same-run transactions and return deduplicated, ranked input leads."""

    # The public discovery tools stay at 50. An internal 500-candidate budget
    # lets ranking see late, directly observed inputs before emitting at most 50.
    http_discovery = xss_discover_inputs_tool(store, candidate_limit=500)
    js_discovery = xss_js_discover_inputs_tool(store, candidate_limit=500)

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        source_args = {"response_call_ids": arguments["response_call_ids"]}
        source_outputs = [
            ("http_html", http_discovery.handler(source_args, context)),
            ("static_js", js_discovery.handler(source_args, context)),
        ]
        if any(output.is_error for _, output in source_outputs):
            # Do not convert cross-run or unavailable evidence into a seemingly valid map.
            return ToolOutput(
                "same-run HTTP evidence unavailable for XSS surface map", is_error=True
            )
        try:
            documents = [(name, json.loads(output.content)) for name, output in source_outputs]
        except (TypeError, ValueError):
            return ToolOutput("invalid input discovery result", is_error=True)

        merged: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        for origin, document in documents:
            for candidate in document["candidates"]:
                key = tuple(
                    candidate[field] for field in ("method", "url", "location", "parameter")
                )
                item = merged.setdefault(
                    key,
                    {
                        "method": key[0],
                        "url": key[1],
                        "location": key[2],
                        "parameter": key[3],
                        "requires_approval": False,
                        "observed_in": set(),
                        "evidence_call_ids": set(),
                        "discovered_by": set(),
                    },
                )
                item["requires_approval"] |= candidate["requires_approval"]
                item["observed_in"].update(candidate["observed_in"])
                item["evidence_call_ids"].update(candidate["evidence_call_ids"])
                item["discovered_by"].add(origin)

        ordered_ids = list(arguments["response_call_ids"])
        endpoints: dict[tuple[str, str], dict[str, Any]] = {}
        candidates: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []
        for key, item in merged.items():
            method, url, location, parameter = key
            endpoint_id = _id("endpoint", method, url)
            candidate_id = _id("input", *key)
            source_names = item["observed_in"]
            evidence_ids = [
                call_id for call_id in ordered_ids if call_id in item["evidence_call_ids"]
            ]
            score, reasons = _rank(
                source_names, item["discovered_by"], len(evidence_ids), item["requires_approval"]
            )
            endpoints[(method, url)] = {
                "endpoint_id": endpoint_id,
                "method": method,
                "url": url,
                "evidence_call_ids": sorted(
                    set(endpoints.get((method, url), {}).get("evidence_call_ids", []))
                    | set(evidence_ids)
                ),
            }
            candidates.append(
                {
                    "candidate_id": candidate_id,
                    "endpoint_id": endpoint_id,
                    "method": method,
                    "url": url,
                    "location": location,
                    "parameter": parameter,
                    "requires_approval": item["requires_approval"],
                    "get_side_effects_assessed": False,
                    "probe_authorized": False,
                    "probe_permission_status": (
                        "exact_write_approval_required"
                        if item["requires_approval"]
                        else "repeat_safety_unassessed"
                    ),
                    "observed_in": sorted(source_names),
                    "discovered_by": sorted(item["discovered_by"]),
                    "evidence_call_ids": evidence_ids,
                    "priority_score": score,
                    "priority_reasons": reasons,
                    "source_sink_status": "not_established",
                }
            )
            edges.append(
                {
                    "from": candidate_id,
                    "to": endpoint_id,
                    "kind": "input_lead_for_endpoint",
                    "evidence_call_ids": evidence_ids,
                }
            )

        candidates.sort(key=lambda row: (-row["priority_score"], row["candidate_id"]))
        selected = candidates[: arguments.get("limit", 20)]
        selected_ids = {row["candidate_id"] for row in selected}
        edges = [edge for edge in edges if edge["from"] in selected_ids]
        endpoint_ids = {row["endpoint_id"] for row in selected}
        selected_endpoints = sorted(
            (
                endpoint
                for endpoint in endpoints.values()
                if endpoint["endpoint_id"] in endpoint_ids
            ),
            key=lambda row: row["endpoint_id"],
        )
        issues = [
            f"{name}: {issue}" for name, document in documents for issue in document["issues"]
        ]
        capped = any(document["candidate_list_capped"] for _, document in documents)
        recovery_actions = _recovery_actions(store, context.run_id, ordered_ids, documents[0][1])
        return ToolOutput(
            json.dumps(
                {
                    "source_kind": "same_run_saved_http",
                    "analysis_status": "partial" if issues or capped else "completed",
                    "input_call_ids": ordered_ids,
                    "total_merged_candidates": len(candidates),
                    "source_candidate_list_capped": capped,
                    "output_limited": len(candidates) > len(selected),
                    "endpoints": selected_endpoints,
                    "candidates": selected,
                    "edges": edges,
                    "issues": issues,
                    "recovery_actions": recovery_actions,
                    "xss_verdict": "REVIEW",
                    "interpretation": (
                        "Investigation order only. Static JS and HTTP input leads do not prove a "
                        "source-to-sink flow, browser execution, or repeat-safe GET behavior."
                    ),
                },
                ensure_ascii=False,
            )
        )

    return ToolSpec(
        name="xss_surface_map",
        description=(
            "Deduplicate and rank XSS input candidates from same-run HTTP, HTML and static JS "
            "records. Returns evidence-linked endpoint/input leads, never a vulnerability verdict."
        ),
        parameters={
            "type": "object",
            "properties": {
                "response_call_ids": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1},
                    "minItems": 1,
                    "maxItems": 10,
                    "uniqueItems": True,
                },
                "limit": {"type": "integer", "minimum": 1, "maximum": 50},
            },
            "required": ["response_call_ids"],
            "additionalProperties": False,
        },
        handler=handler,
    )
