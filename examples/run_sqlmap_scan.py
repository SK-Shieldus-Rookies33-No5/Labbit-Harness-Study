"""Run one generic, policy-approved sqlmap Tool call and preserve its evidence."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path
from urllib.parse import urlsplit

from base_harness.config import Approval, PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.builtin import sqlmap_scan_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolCall, ToolContext


def arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", required=True)
    parser.add_argument("--method", choices=("GET", "POST"), required=True)
    parser.add_argument("--header", action="append", default=[], metavar="NAME:VALUE")
    parser.add_argument("--body", default="")
    parser.add_argument("--parameter", required=True)
    parser.add_argument("--technique", choices=("boolean", "error"), required=True)
    parser.add_argument("--sensitive-value", action="append", default=[])
    parser.add_argument("--ca-bundle", type=Path)
    parser.add_argument("--max-requests", type=int, default=40)
    parser.add_argument("--timeout", type=float, default=180)
    parser.add_argument("--sqlmap", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    return parser.parse_args()


def headers(values: list[str]) -> dict[str, str]:
    result = {}
    for value in values:
        name, separator, content = value.partition(":")
        if not separator or not name:
            raise ValueError(f"--header must be NAME:VALUE, got {value!r}")
        result[name.strip()] = content.strip()
    return result


def main() -> None:
    args = arguments()
    args.out.mkdir(parents=True, exist_ok=False)
    parts = urlsplit(args.url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    allowed_host = f"{parts.hostname}:{port}"
    tool_args = {
        "url": args.url,
        "method": args.method,
        "headers": headers(args.header),
        "body": args.body,
        "parameter": args.parameter,
        "technique": args.technique,
        "sensitive_values": args.sensitive_value,
        "level": 1,
        "max_requests": args.max_requests,
    }
    if args.ca_bundle:
        tool_args["ca_bundle"] = str(args.ca_bundle.resolve())
    store = TransactionStore()
    tool = sqlmap_scan_tool(
        store,
        executable=args.sqlmap,
        artifact_root=args.out / "artifacts",
        max_request_cap=args.max_requests,
        timeout_s=args.timeout,
    )
    registry = ToolRegistry()
    registry.register(tool)
    policy = PolicyConfig(
        allowed_hosts=(allowed_host,),
        allowed_paths=(str(args.ca_bundle.resolve().parent),) if args.ca_bundle else (),
        approvals=(
            Approval(
                "cli-explicit-scan",
                tool.name,
                args.method,
                args.url,
                note="Explicit run_sqlmap_scan.py invocation",
            ),
        ),
    )
    executor = DefaultToolExecutor(
        registry,
        DefaultPolicyGuard(policy),
        ToolLimits(timeout_s=args.timeout + 5),
    )
    result = executor.execute(
        ToolCall("scan", tool.name, tool_args),
        ToolContext("sqlmap-scan", "scan"),
    )
    store.export("sqlmap-scan", args.out / "transactions.jsonl")
    payload = asdict(result)
    (args.out / "result.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(payload, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
