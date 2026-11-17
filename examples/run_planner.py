"""Offline demo by default; --live uses HarnessConfig.from_env and registered default tools."""

import argparse
import json
from pathlib import Path

from base_harness.app import Harness
from base_harness.config import HarnessConfig
from base_harness.model import ScriptedClient
from base_harness.types import FinishReason, Message, ModelResponse


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true")
    parser.add_argument(
        "--objective", default="Explain the scope and evidence needed for an API audit"
    )
    parser.add_argument("--out-dir", type=Path, default=Path("runs/planner-example"))
    args = parser.parse_args()
    if args.live:
        harness = Harness(HarnessConfig.from_env())
    else:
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
    for task_id, run in output.outputs.items():
        print(f"{task_id}: {run.result.stop_reason.value}: {run.result.final_text}")
        print(f"  events: {run.log_path}")
    if output.skipped_task_ids:
        print(f"Skipped: {', '.join(output.skipped_task_ids)}")
    return 0 if output.completed else 1


if __name__ == "__main__":
    raise SystemExit(main())
