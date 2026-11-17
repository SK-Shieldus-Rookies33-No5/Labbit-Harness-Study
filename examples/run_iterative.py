"""Offline iterative exploration + RunManager UI usage demo (--live uses a provider-1 JSON
from --provider-file or LLM_PROVIDER_FILE; the flag wins; offline never reads it)."""

from __future__ import annotations

import argparse
import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import httpx

from base_harness.app import Harness
from base_harness.config import HarnessConfig, PolicyConfig
from base_harness.tools.builtin import default_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    FinishReason,
    Message,
    ModelResponse,
    ObjectiveSpec,
    RunConstraints,
    ScopeSpec,
    ToolCall,
    objective_exit_code,
)


class _DemoOfflineModel:
    """Deterministic multi-round model that inspects prior worker summaries before deciding."""

    def __init__(self) -> None:
        self._call_counter = 0

    def complete(
        self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]
    ) -> ModelResponse:
        system = messages[0].content
        if "iterative exploration planner" in system:
            return self._planner_turn(messages)
        return self._worker_turn(messages)

    def _planner_turn(self, messages: Sequence[Message]) -> ModelResponse:
        state = json.loads(messages[-1].content)
        round_index = state["round_index"]
        summaries = state["prior_summaries"]
        findings = state["findings"]

        if round_index == 1:
            decision = {
                "action": "continue",
                "summary": "Round 1: discover API endpoints from index.",
                "intents": [
                    {
                        "id": "discover_endpoints",
                        "intent": "Discover API endpoints",
                        "target": "http://127.0.0.1:18080/",
                        "task": "Fetch http://127.0.0.1:18080/ and list discovered endpoints.",
                        "instructions": "Use http_request on the root URL and report endpoints.",
                        "tools": ["http_request"],
                        "max_steps": 3,
                        "max_tool_calls": 2,
                    }
                ],
            }
            return ModelResponse(Message("assistant", json.dumps(decision)), FinishReason.STOP)

        if round_index == 2 and not findings:
            prev = summaries[0]
            preview = " ".join(act["preview"] for act in prev["tool_activities"])
            match = re.search(r"/api/[A-Za-z0-9_?=&/-]+", prev["final_text"] + " " + preview)
            discovered_path = match.group(0) if match else "/api/items?id=1"
            target_url = f"http://127.0.0.1:18080{discovered_path}"
            decision = {
                "action": "continue",
                "summary": f"Round 2: inspect discovered endpoint {discovered_path}.",
                "intents": [
                    {
                        "id": "inspect_api_headers",
                        "intent": "Inspect discovered API endpoint headers",
                        "target": target_url,
                        "task": (
                            f"Fetch {target_url} and record a finding for security-headers "
                            "if X-Content-Type-Options is missing."
                        ),
                        "instructions": (
                            "Call http_request on the assigned target, then report_finding."
                        ),
                        "tools": ["http_request", "report_finding"],
                        "max_steps": 4,
                        "max_tool_calls": 3,
                    }
                ],
            }
            return ModelResponse(Message("assistant", json.dumps(decision)), FinishReason.STOP)

        decision = {
            "action": "complete",
            "summary": f"Exploration complete with {len(findings)} finding(s).",
            "intents": [],
        }
        return ModelResponse(Message("assistant", json.dumps(decision)), FinishReason.STOP)

    def _worker_turn(self, messages: Sequence[Message]) -> ModelResponse:
        last = messages[-1]
        if last.role == "user":
            if "http://127.0.0.1:18080/api/" in last.content:
                self._call_counter += 1
                url = "http://127.0.0.1:18080/api/items?id=1"
                return ModelResponse(
                    Message(
                        "assistant",
                        tool_calls=(
                            ToolCall(
                                f"call_api_{self._call_counter}",
                                "http_request",
                                {"url": url, "method": "GET"},
                            ),
                        ),
                    ),
                    FinishReason.TOOL_CALLS,
                )
            self._call_counter += 1
            return ModelResponse(
                Message(
                    "assistant",
                    tool_calls=(
                        ToolCall(
                            f"call_root_{self._call_counter}",
                            "http_request",
                            {"url": "http://127.0.0.1:18080/", "method": "GET"},
                        ),
                    ),
                ),
                FinishReason.TOOL_CALLS,
            )

        if last.role == "tool" and "call_root_" in (last.tool_call_id or ""):
            return ModelResponse(
                Message("assistant", "Observed API endpoint /api/items?id=1 in root response."),
                FinishReason.STOP,
            )

        if last.role == "tool" and "call_api_" in (last.tool_call_id or ""):
            self._call_counter += 1
            return ModelResponse(
                Message(
                    "assistant",
                    tool_calls=(
                        ToolCall(
                            f"call_find_{self._call_counter}",
                            "report_finding",
                            {
                                "check": "security-headers",
                                "verdict": "FAIL",
                                "reason_code": "MISSING_X_CONTENT_TYPE_OPTIONS",
                                "title": "Missing X-Content-Type-Options on /api/items",
                                "target": "http://127.0.0.1:18080/api/items?id=1",
                                "rationale": "API response lacks X-Content-Type-Options: nosniff.",
                                "evidence": [
                                    {
                                        "call_id": last.tool_call_id,
                                        "note": "HTTP response inspected; header absent",
                                        "field": "/response/body/text",
                                        "quote": "items",
                                    }
                                ],
                                "remediation": "Set X-Content-Type-Options: nosniff.",
                            },
                        ),
                    ),
                ),
                FinishReason.TOOL_CALLS,
            )

        return ModelResponse(
            Message("assistant", "Recorded security-headers finding for /api/items?id=1."),
            FinishReason.STOP,
        )


def _mock_transport(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/":
        return httpx.Response(
            200,
            json={"service": "demo-api", "endpoints": ["/api/items?id=1"]},
        )
    if request.url.path == "/api/items":
        return httpx.Response(
            200,
            json={"items": [{"id": 1, "name": "sample"}]},
        )
    return httpx.Response(404, json={"error": "not found"})


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true")
    parser.add_argument(
        "--provider-file",
        help="provider-1 JSON for --live (wins over LLM_PROVIDER_FILE)",
    )
    parser.add_argument(
        "--objective",
        default="Discover endpoints on http://127.0.0.1:18080/ and check security headers",
    )
    parser.add_argument("--out-dir", type=Path, default=Path("runs/iterative-example"))
    parser.add_argument("--allowed-host", action="append", default=[])
    parser.add_argument("--target-url", action="append", default=[])
    parser.add_argument("--max-rounds", type=int, default=4)
    parser.add_argument("--max-intents-per-round", type=int, default=4)
    parser.add_argument("--max-total-intents", type=int, default=8)
    parser.add_argument("--max-total-steps", type=int, default=24)
    parser.add_argument("--max-total-tool-calls", type=int, default=60)
    parser.add_argument("--max-concurrency", type=int, default=2)
    parser.add_argument("--wait-timeout", type=float, default=30.0)
    args = parser.parse_args(argv)

    if args.live:
        harness = Harness(HarnessConfig.from_env(provider_file=args.provider_file))
        spec = ObjectiveSpec(
            objective=args.objective,
            scope=ScopeSpec(
                allowed_hosts=tuple(args.allowed_host),
                target_urls=tuple(args.target_url),
            ),
            constraints=RunConstraints(
                max_rounds=args.max_rounds,
                max_intents_per_round=args.max_intents_per_round,
                max_total_intents=args.max_total_intents,
                max_total_steps=args.max_total_steps,
                max_total_tool_calls=args.max_total_tool_calls,
                max_concurrency=args.max_concurrency,
            ),
        )
    else:
        config = HarnessConfig(
            log_dir=args.out_dir,
            policy=PolicyConfig(allowed_hosts=("127.0.0.1:18080",)),
        )
        store = TransactionStore()
        tools = default_tools(store, config.tools, transport=httpx.MockTransport(_mock_transport))
        harness = Harness(config, model=_DemoOfflineModel(), tools=tools, store=store)
        spec = ObjectiveSpec(
            objective=args.objective,
            scope=ScopeSpec(
                allowed_hosts=("127.0.0.1:18080",),
                target_urls=("http://127.0.0.1:18080/",),
            ),
            constraints=RunConstraints(
                max_rounds=4,
                max_intents_per_round=2,
                max_total_intents=6,
                max_total_steps=16,
                max_total_tool_calls=12,
                max_concurrency=2,
            ),
        )

    manager = harness.create_manager(out_dir=args.out_dir)
    try:
        snapshot = manager.start_run(spec, background=True)
        final_snapshot = manager.wait(snapshot.run_id, timeout_s=args.wait_timeout)
        result = manager.get_result(snapshot.run_id)
        assert result is not None

        # Cursor-based ordered event pagination as a UI would consume:
        cursor = 0
        total_events = 0
        while True:
            page = manager.get_events(snapshot.run_id, after_seq=cursor, limit=5)
            total_events += len(page.events)
            if not page.has_more:
                break
            cursor = page.next_cursor

        artifacts = manager.get_artifacts(snapshot.run_id)
        print(
            f"run={final_snapshot.run_id} status={final_snapshot.status.value} "
            f"stop_reason={final_snapshot.stop_reason} "
            f"objective_outcome={result.objective_outcome.value}"
        )
        print(
            f"rounds={result.state.round_index} intents={result.state.intents_executed} "
            f"vulns={len(result.vulnerabilities)} snapshots={len(result.evidence_snapshots)} "
            f"events={total_events}"
        )
        print(
            f"runs_listed={len(manager.list_runs())} report_json={artifacts['reports'].get('json')}"
        )
        return objective_exit_code(result.objective_outcome)
    finally:
        manager.shutdown()


if __name__ == "__main__":
    raise SystemExit(main())
