"""Run a repeatable model-free sqlmap baseline over benchmark case fixtures."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from benchmark_capture import JournalStore

from base_harness.app import Harness
from base_harness.config import Approval, HarnessConfig, LoopLimits, PolicyConfig, ToolLimits
from base_harness.model import ScriptedClient
from base_harness.tools.builtin import sqlmap_scan_tool
from base_harness.types import FinishReason, Message, ModelResponse, ToolCall


def options() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--experiment", type=Path, required=True)
    parser.add_argument("--cases", type=Path, required=True)
    parser.add_argument("--sqlmap", type=Path, required=True)
    parser.add_argument("--technique", choices=("error", "boolean"), required=True)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--max-requests", type=int, default=40)
    parser.add_argument("--timeout", type=float, default=180)
    parser.add_argument("--ca-bundle", type=Path)
    return parser.parse_args()


def scripted_scan(arguments: dict) -> ScriptedClient:
    return ScriptedClient(
        [
            ModelResponse(
                Message(
                    "assistant",
                    tool_calls=(
                        ToolCall(
                            "sqli-scan",
                            "sqlmap_sqli_scan",
                            arguments,
                            json.dumps(arguments),
                        ),
                    ),
                ),
                FinishReason.TOOL_CALLS,
                model="deterministic-sqlmap-baseline",
            ),
            ModelResponse(
                Message("assistant", "The deterministic scanner Tool call is complete."),
                FinishReason.STOP,
                model="deterministic-sqlmap-baseline",
            ),
        ]
    )


def main() -> None:
    args = options()
    if args.repeats < 1 or args.max_requests < 1 or args.timeout <= 0:
        raise ValueError("repeats, max-requests, and timeout must be positive")
    experiment = args.experiment.resolve()
    experiment.mkdir(parents=True, exist_ok=False)
    (experiment / "plans").mkdir()
    (experiment / "runs").mkdir()
    cases = json.loads(args.cases.read_text(encoding="utf-8"))
    (experiment / "plans/cases.json").write_text(
        json.dumps(cases, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    config = {
        "schema_version": "sqlmap-baseline-1",
        "created_at": datetime.now(UTC).isoformat(),
        "technique": args.technique,
        "repeats": args.repeats,
        "max_requests": args.max_requests,
        "timeout_s": args.timeout,
        "sqlmap": str(args.sqlmap.resolve()),
        "sqlmap_commit": subprocess.check_output(
            ["git", "-C", str(args.sqlmap.resolve().parent), "rev-parse", "HEAD"], text=True
        ).strip(),
        "cases_sha256": hashlib.sha256(args.cases.read_bytes()).hexdigest(),
        "model_used": False,
        "time_based_enabled": False,
        "ca_bundle": str(args.ca_bundle.resolve()) if args.ca_bundle else "system trust store",
    }
    (experiment / "runner-config.json").write_text(
        json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    summaries = []
    for repeat in range(1, args.repeats + 1):
        for case in cases:
            run_directory = experiment / "runs" / f"{case['id']}-r{repeat}"
            run_directory.mkdir()
            body = urlencode(case["fields"])
            tool_arguments = {
                "url": case["url"],
                "method": "POST",
                "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                "body": body,
                "parameter": case["parameter"],
                "technique": args.technique,
                "level": 1,
                "max_requests": args.max_requests,
            }
            if args.ca_bundle:
                tool_arguments["ca_bundle"] = str(args.ca_bundle.resolve())
            approval = Approval(
                f"sqlmap-{case['id']}-r{repeat}",
                "sqlmap_sqli_scan",
                "POST",
                case["url"],
                expires_at=(datetime.now(UTC) + timedelta(hours=2)).isoformat(),
                note="Explicit bounded benchmark baseline; one generic sqlmap Tool call.",
            )
            (run_directory / "approval.json").write_text(
                json.dumps(asdict(approval), ensure_ascii=False, indent=2), encoding="utf-8"
            )
            target = urlsplit(case["url"])
            port = target.port or (443 if target.scheme == "https" else 80)
            harness_config = HarnessConfig(
                policy=PolicyConfig(
                    allowed_hosts=(f"{target.hostname}:{port}",),
                    allowed_paths=(str(args.ca_bundle.resolve().parent),) if args.ca_bundle else (),
                    approvals=(approval,),
                ),
                # AgentLoop blocks a call when count >= repeat_call_limit - 1, so 2 permits
                # the first deterministic call and blocks an accidental identical retry.
                loop=LoopLimits(max_steps=2, max_tool_calls=1, repeat_call_limit=2),
                tools=ToolLimits(timeout_s=args.timeout + 5),
            )
            store = JournalStore(run_directory)
            tool = sqlmap_scan_tool(
                store,
                executable=args.sqlmap,
                artifact_root=run_directory / "scanner-artifacts",
                max_request_cap=args.max_requests,
                timeout_s=args.timeout,
            )
            started = datetime.now(UTC).isoformat()
            try:
                output = Harness(
                    harness_config,
                    model=scripted_scan(tool_arguments),
                    tools=(tool,),
                    store=store,
                ).run(
                    f"Run the approved generic SQLi {args.technique} scan for {case['url']}",
                    out_dir=run_directory,
                )
                result = asdict(output.result)
            except Exception as exc:
                result = {
                    "stop_reason": "runner_error",
                    "error": f"{type(exc).__name__}: {exc}",
                    "findings": [],
                }
            result.update(
                case_id=case["id"],
                repeat=repeat,
                attempt_started_at=started,
                technique=args.technique,
            )
            (run_directory / "result.json").write_text(
                json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            row = {
                "case": case["id"],
                "repeat": repeat,
                "stop": result["stop_reason"],
                "verdicts": [finding["verdict"] for finding in result["findings"]],
                "reason_codes": [finding["reason_code"] for finding in result["findings"]],
            }
            summaries.append(row)
            print(json.dumps(row), flush=True)

    (experiment / "run-summary.json").write_text(
        json.dumps(summaries, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    hashes = {
        str(path.relative_to(experiment)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in experiment.rglob("*")
        if path.is_file() and path.name != "sha256.json"
    }
    (experiment / "sha256.json").write_text(
        json.dumps(hashes, ensure_ascii=False, indent=2), encoding="utf-8"
    )


if __name__ == "__main__":
    main()
