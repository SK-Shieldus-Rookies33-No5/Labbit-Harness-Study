"""Scripted run shared by the ENH-06 recovery tests and the child process they kill.

Round 1 and round 2 each schedule one intent whose worker calls the `probe` tool once; round 3
completes. In `crash` mode the probe of round 2 writes `<root>/marker` and blocks, so the parent
can SIGKILL the process with round 1 committed and round 2 in flight. Nothing here reaches a
network: the model and the tool are local functions.
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any

from base_harness.app import Harness
from base_harness.config import HarnessConfig
from base_harness.types import (
    FinishReason,
    Message,
    ModelResponse,
    ObjectiveSpec,
    RunConstraints,
    ToolCall,
    ToolSpec,
)

RUN_ID = "enh06-run"
BINDING = hashlib.sha256(b"enh06-effective-record").hexdigest()


def spec(max_rounds: int = 5) -> ObjectiveSpec:
    return ObjectiveSpec("Explore the app", constraints=RunConstraints(max_rounds=max_rounds))


def _text(value: str) -> ModelResponse:
    return ModelResponse(Message("assistant", value), FinishReason.STOP)


def _decision(action: str, intents: list[dict[str, Any]] | None = None) -> ModelResponse:
    payload: dict[str, Any] = {"action": action, "summary": action, "intents": intents or []}
    if action != "continue":
        payload["proposed_outcome"] = "achieved"
    return _text(json.dumps(payload))


def intent(intent_id: str) -> dict[str, Any]:
    return {
        "id": intent_id, "intent": f"Explore {intent_id}", "task": f"Execute {intent_id}",
        "instructions": "Call the probe tool once.", "profile_id": "general",
        "max_steps": 3, "max_tool_calls": 2, "target": "",
    }


class Model:
    def __init__(self, last_continue_round: int = 2) -> None:
        self.last_continue_round = last_continue_round
        self.planner_rounds: list[int] = []

    def complete(self, messages, _tools) -> ModelResponse:
        if "iterative exploration planner" in messages[0].content:
            round_index = json.loads(messages[-1].content)["round_index"]
            self.planner_rounds.append(round_index)
            if round_index <= self.last_continue_round:
                return _decision("continue", [intent(f"w{round_index}")])
            return _decision("complete")
        if messages[-1].role == "user":
            call = ToolCall("c1", "probe", {})
            return ModelResponse(Message("assistant", tool_calls=(call,)), FinishReason.TOOL_CALLS)
        return _text("done")


def build_harness(root: Path, *, crash: bool = False, probe=None, model: Model | None = None):
    calls = {"n": 0}

    def default_probe(_args, _ctx) -> str:
        calls["n"] += 1
        if crash and calls["n"] >= 2:
            (root / "marker").write_text("in flight", encoding="utf-8")
            time.sleep(600)
        return "probe ok"

    return Harness(
        HarnessConfig(capture_model_exchanges=False, log_dir=root),
        model=model or Model(),
        tools=[ToolSpec("probe", "Local probe", {"type": "object"}, probe or default_probe)],
    )


if __name__ == "__main__":  # the child process the crash tests kill
    out = Path(sys.argv[1])
    manager = build_harness(out, crash=True).create_manager()
    manager.start_run(spec(), run_id=RUN_ID, recovery_binding=BINDING)
