"""One-shot Planner demo; --live plans and runs registered tools with a real model."""

import argparse
import json
import re
import sys
from getpass import getpass
from pathlib import Path
from urllib.parse import urlsplit

from base_harness.app import Harness
from base_harness.config import HarnessConfig
from base_harness.model import ScriptedClient
from base_harness.types import FinishReason, Message, ModelResponse


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true")
    parser.add_argument(
        "--provider-file",
        help="provider-1 JSON for --live (wins over LLM_PROVIDER_FILE)",
    )
    parser.add_argument(
        "--objective", default="Explain the scope and evidence needed for an API audit"
    )
    parser.add_argument("--out-dir", type=Path, default=Path("runs/planner-example"))
    args = parser.parse_args(argv)
    if args.live:
        config = HarnessConfig.from_env(provider_file=args.provider_file)
        # Planning never executes tools; include the inventory schema so the model can
        # select it. Execution is gated by operator confirmation below.
        planner = Harness(config, allow_bola_inventory_registration=True)
        plan = planner.plan(args.objective)
        for task in plan.tasks:
            print(f"planned {task.id}: tools={','.join(task.tools)}")
        bola_check = bool(re.search(r"\b(?:BOLA|IDOR)\b", args.objective, re.I)) or any(
            name.startswith("bola_") for task in plan.tasks for name in task.tools
        )
        if bola_check:
            if not sys.stdin.isatty():
                print("BOLA 인증 준비에는 대화형 터미널이 필요합니다.", file=sys.stderr)
                return 2
            match = re.search(r"https?://[^\s<>\[\]()\"']+", args.objective)
            if match is None:
                print("BOLA 인증 준비에는 목표에 대상 URL이 필요합니다.", file=sys.stderr)
                return 2
            parts = urlsplit(match.group())
            origin = f"{parts.scheme}://{parts.netloc}"
            print(f"\nBOLA 인증 준비: {origin}")
            confirmed = input("허가된 대상이며 사용자별 비공개 객체임을 확인했나요? [y/N]: ")
            if confirmed.strip().lower() not in {"y", "yes"}:
                print("비공개 객체 확인이 없어 BOLA 작업을 실행하지 않았습니다.", file=sys.stderr)
                return 2
            mode = input("인증 방식 [bearer/cookie]: ").strip().lower()
            if mode not in {"bearer", "cookie"}:
                print("지원하지 않는 인증 방식입니다.", file=sys.stderr)
                return 2
            owner = getpass("OWNER 인증값: ").strip()
            requester = getpass("REQUESTER 인증값: ").strip()
            if not owner or not requester or owner == requester:
                print("서로 다른 두 인증값이 필요합니다.", file=sys.stderr)
                return 2
            header = "Authorization" if mode == "bearer" else "Cookie"
            prefix = "Bearer " if mode == "bearer" else ""
            harness = Harness(config, allow_bola_inventory_registration=True)
            harness.register_auth_context(
                "OWNER", origin=origin, headers={header: prefix + owner}, principal_id="owner"
            )
            harness.register_auth_context(
                "REQUESTER", origin=origin,
                headers={header: prefix + requester}, principal_id="requester",
            )
        else:
            harness = planner
        try:
            output = harness.run_plan(plan, out_dir=args.out_dir)
        finally:
            harness.clear_auth_contexts()
        return _print_output(output)

    # No credentials, network, or tool handlers needed for the default smoke test.
    tasks = [
        {
            "id": name,
            "task": task,
            "instructions": instructions,
            "tools": [],
            "max_steps": 1,
            "max_tool_calls": 0,
        }
        for name, task, instructions in (
            ("scope", "Describe audit scope", "Act as a scope reviewer."),
            ("evidence", "Describe evidence needs", "Act as an evidence reviewer."),
        )
    ]
    model = ScriptedClient(
        [
            ModelResponse(
                Message("assistant", json.dumps({"tasks": tasks})), FinishReason.STOP
            ),
            ModelResponse(
                Message("assistant", "Record authorized hosts and actions."), FinishReason.STOP
            ),
            ModelResponse(
                Message("assistant", "Keep reproducible requests and responses."),
                FinishReason.STOP,
            ),
        ]
    )
    harness = Harness(HarnessConfig(), model=model, tools=[])
    output = harness.run_planned(args.objective, out_dir=args.out_dir)
    return _print_output(output)


def _print_output(output) -> int:
    for task_id, run in output.outputs.items():
        print(f"{task_id}: {run.result.stop_reason.value}: {run.result.final_text}")
        print(f"  events: {run.log_path}")
        print(f"  http: {run.transactions_path}")
        for kind, path in run.reports.items():
            print(f"  report ({kind}): {path}")
    if output.skipped_task_ids:
        print(f"Skipped: {', '.join(output.skipped_task_ids)}")
    return 0 if output.completed else 1


if __name__ == "__main__":
    raise SystemExit(main())
