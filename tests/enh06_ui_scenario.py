"""Scripted UI run shared by the ENH-06 UI recovery tests and the child process they kill.

A UI job is started through `UiJobService.start_job` with a local model. Rounds 1 and 2 each
schedule one intent whose worker answers without a tool call; round 3 completes. In `crash`
mode the worker of round 2 writes `<root>/marker` and blocks, so the parent can SIGKILL the
process with round 1 committed and round 2 in flight. Nothing here reaches a network.
"""

from __future__ import annotations

import json
import sys
import threading
import time
from pathlib import Path
from typing import Any

from base_harness.types import FinishReason, Message, ModelResponse

JOB_ID = "enh06-ui-job"
START_REQUEST_ID = "enh06-ui-start-0001"
OWNER = "local"
# A one-time UI key: it must never reach `experiment.effective.json` (3.6).
UI_SECRET = "sk-enh06-ui-one-time-key-0123456789"


def write_job(experiments_dir: Path, extra: dict[str, Any] | None = None) -> Path:
    """The job file; `extra` adds top-level fields (`auto_criteria`, `coverage_checks`)."""
    experiments_dir.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any] = {
        "schema_version": "experiment-1",
        "name": JOB_ID,
        "objective": "Inspect security headers on {base_url}.",
        "target": {"base_url": "http://127.0.0.1:18080/", "allowed_hosts": ["127.0.0.1:18080"]},
        "budgets": {
            "max_rounds": 5, "max_intents_per_round": 1, "max_total_intents": 4,
            "max_total_steps": 12, "max_total_tool_calls": 6, "max_concurrency": 1,
            "max_no_progress_rounds": 4, "max_planner_steps_per_round": 1,
            "max_planner_tool_calls_per_round": 0,
        },
        "loop": {"max_steps": 2, "max_tool_calls": 2, "repeat_call_limit": 2},
        "timeouts": {
            "run_s": 120, "planner_round_s": 60, "request_s": 5, "finalize_reserve_s": 5,
            "tool_s": 5,
        },
        **(extra or {}),
    }
    path = experiments_dir / f"{JOB_ID}.json"
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _text(value: str) -> ModelResponse:
    return ModelResponse(Message("assistant", value), FinishReason.STOP)


def _decision(action: str, intents: list[dict[str, Any]] | None = None) -> ModelResponse:
    payload: dict[str, Any] = {"action": action, "summary": action, "intents": intents or []}
    if action != "continue":
        payload["proposed_outcome"] = "achieved"
    return _text(json.dumps(payload))


def _intent(intent_id: str) -> dict[str, Any]:
    return {
        "id": intent_id, "intent": f"Explore {intent_id}", "task": f"Execute {intent_id}",
        "instructions": "Answer without calling a tool.", "profile_id": "general",
        "max_steps": 2, "max_tool_calls": 1, "target": "",
    }


class Model:
    """Planner: continue with `w<round>` up to round 2, then complete. Worker: plain text."""

    def __init__(self, *, crash_root: Path | None = None) -> None:
        self.crash_root = crash_root
        self.planner_rounds: list[int] = []
        self._lock = threading.Lock()

    def complete(self, messages, _tools) -> ModelResponse:
        if "iterative exploration planner" in messages[0].content:
            round_index = json.loads(messages[-1].content)["round_index"]
            with self._lock:
                self.planner_rounds.append(round_index)
            if round_index <= 2:
                return _decision("continue", [_intent(f"w{round_index}")])
            return _decision("complete")
        text = "\n".join(str(m.content or "") for m in messages)
        if self.crash_root is not None and "Execute w2" in text:
            (self.crash_root / "marker").write_text("in flight", encoding="utf-8")
            time.sleep(600)
        return _text("done")

    def client(self):
        """A `ScriptedClient` (the one offline model exchange capture accepts) answering
        through `complete`."""
        from base_harness.model.scripted import ScriptedClient

        scripted = ScriptedClient([])
        scripted.complete = self.complete
        return scripted


def service(root: Path, model: Model):
    from base_harness.ui_jobs import UiJobService

    return UiJobService(
        experiments_dir=root / "experiments",
        out_dir=root / "ui-out",
        state_dir=root / "ui-out",
        model_factory=lambda _cfg: model.client(),
    )


if __name__ == "__main__":  # the child process the crash tests kill
    out = Path(sys.argv[1])
    write_job(out / "experiments", json.loads(sys.argv[2]) if len(sys.argv) > 2 else None)
    svc = service(out, Model(crash_root=out))
    status, body = svc.start_job(OWNER, JOB_ID, START_REQUEST_ID, api_key=UI_SECRET)
    (out / "run_id").write_text(body["run_id"] if status == 201 else f"error {body}")
    time.sleep(600)
