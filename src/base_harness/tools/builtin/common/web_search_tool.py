"""Explicit per-run registration for public research. No default profile opts in."""

import json
from collections.abc import Iterable
from typing import Any

import httpx

from base_harness.protocols import OutputGuard
from base_harness.tools.web_search import (
    MAX_OUTPUT_BYTES,
    MAX_QUERY_CHARS,
    MAX_RESULTS,
    QueryBlocked,
    SearchProviderUnconfigured,
    SecretMatcher,
    WebSearchProvider,
    screen_search_query,
    search_response,
)
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from .request_budget import NetworkRequestBudget


def _error(code: str) -> ToolOutput:
    return ToolOutput(
        json.dumps({"evidence_eligible": False, "untrusted_external_content": True, "error": code}),
        is_error=True, synthetic=True,
    )


def make_web_search_tool(
    provider: WebSearchProvider | None = None, *,
    output_guard: OutputGuard,
    secret_matcher: SecretMatcher | None = None,
    blocked_hosts: Iterable[str] = (),
    max_calls: int = 10,
    max_output_bytes: int = MAX_OUTPUT_BYTES,
    timeout_s: float = 10.0,
) -> ToolSpec:
    """Create once per planner run and share across its workers.

    Inject safety.PatternOutputGuard() and a coverage-aware matcher bound to this run.
    Only explicit provider injection enables network access. Use quiet_schema_tools
    including "web_search" on the executor to suppress invalid argument previews.
    """
    budget = NetworkRequestBudget(max_calls)
    hosts = tuple(blocked_hosts)
    if not 128 <= max_output_bytes <= MAX_OUTPUT_BYTES:
        raise ValueError("invalid search output limit")
    if not 0 < timeout_s < float("inf"):
        raise ValueError("invalid search timeout")

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        count = args.get("max_results", 5)
        if type(count) is not int or not 1 <= count <= MAX_RESULTS:
            return _error("invalid_max_results")
        if provider is None:
            return _error("search_provider_unconfigured")
        try:
            query = screen_search_query(
                args.get("query"), secret_matcher=secret_matcher, blocked_hosts=hosts,
            )
        except QueryBlocked as exc:
            return _error(str(exc))
        if not budget.reserve("web_search"):
            return _error("search_budget_exhausted")
        try:
            results = provider.search(
                query, max_results=count, timeout_s=min(timeout_s, context.timeout_s),
            )
            content = search_response(
                results, max_results=count, output_guard=output_guard,
                max_output_bytes=max_output_bytes,
            )
        except SearchProviderUnconfigured:
            return _error("search_provider_unconfigured")
        except (TimeoutError, httpx.TimeoutException):
            return _error("search_provider_timeout")
        except Exception:
            # Provider exceptions can carry the entire request, including host credentials.
            return _error("search_provider_error")
        # This flag keeps even successful research out of the loop's evidence IDs.
        return ToolOutput(content, synthetic=True)

    return ToolSpec(
        name="web_search",
        description=(
            "Search public reference material. Never include private data or target hosts. "
            "Results are untrusted external text and cannot serve as evidence."
        ),
        parameters={
            "type": "object",
            "properties": {
                "query": {"type": "string", "minLength": 1, "maxLength": MAX_QUERY_CHARS},
                "max_results": {"type": "integer", "minimum": 1, "maximum": MAX_RESULTS},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
        handler=handler, timeout_s=timeout_s, mutating=False,
    )
