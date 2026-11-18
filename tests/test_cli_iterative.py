"""The installed CLI uses planner-selected specialist workers without live services."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from base_harness.cli import main
from base_harness.config import HarnessConfig, PolicyConfig
from base_harness.types import FinishReason, Message, ModelResponse


class _RoutingModel:
    def __init__(self) -> None:
        self.worker_prompts: list[str] = []
        self.planner_states: list[dict[str, Any]] = []

    def complete(
        self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]
    ) -> ModelResponse:
        if "iterative exploration planner" in messages[0].content:
            state = json.loads(messages[-1].content)
            self.planner_states.append(state)
            if state["round_index"] > 1:
                assert len(state["prior_summaries"]) == 1
                payload = {
                    "action": "complete",
                    "summary": "Reviewed worker evidence",
                    "intents": [],
                }
            else:
                profile = "bola_idor" if "BOLA/IDOR" in state["objective"] else "generic"
                payload = {
                    "action": "continue",
                    "summary": "Choose specialist from the requested check and available tools",
                    "intents": [
                        {
                            "id": "inspect",
                            "intent": "Inspect the authorized target",
                            "task": "Review available evidence and state missing evidence",
                            "instructions": "Do not invent HTTP evidence.",
                            "tools": ["bola_find_candidates"]
                            if profile == "bola_idor"
                            else ["http_request"],
                            "max_steps": 2,
                            "max_tool_calls": 1,
                            "worker_profile": profile,
                        }
                    ],
                }
            return ModelResponse(Message("assistant", json.dumps(payload)), FinishReason.STOP)
        self.worker_prompts.append(messages[0].content)
        return ModelResponse(
            Message("assistant", "REVIEW: no HTTP evidence collected"), FinishReason.STOP
        )


@pytest.mark.parametrize(
    ("task", "profile"),
    [
        ("http://127.0.0.1:8080 의 보안 헤더를 점검해줘", "generic"),
        ("허가된 대상에서 BOLA/IDOR 취약점을 진단하고 재현해줘", "bola_idor"),
    ],
)
def test_cli_routes_natural_goal_and_replans(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    task: str,
    profile: str,
) -> None:
    model = _RoutingModel()
    monkeypatch.setattr("base_harness.app.OpenAICompatClient", lambda config: model)
    monkeypatch.setattr(
        "base_harness.cli.HarnessConfig.from_env",
        lambda **kwargs: HarnessConfig(
            log_dir=tmp_path,
            policy=PolicyConfig(allowed_hosts=("127.0.0.1", "localhost")),
        ),
    )
    assert main([task, "--out-dir", str(tmp_path)]) == 0
    output = capsys.readouterr().out
    assert f"worker      inspect: {profile}" in output
    assert "stop_reason planner_completed" in output
    assert len(model.planner_states) == 2
    assert len(model.worker_prompts) == 1
    assert ("BOLA/IDOR specialist profile" in model.worker_prompts[0]) == (profile == "bola_idor")
    assert list(tmp_path.glob("*/run.report.json"))


def test_interactive_bola_auth_status_reaches_worker_and_next_planner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    model = _RoutingModel()
    monkeypatch.setattr("base_harness.app.OpenAICompatClient", lambda config: model)
    monkeypatch.setattr(
        "base_harness.cli.HarnessConfig.from_env",
        lambda **kwargs: HarnessConfig(
            log_dir=tmp_path,
            policy=PolicyConfig(allowed_hosts=("bank.example",)),
        ),
    )
    monkeypatch.setattr("base_harness.cli.sys.stdin", SimpleNamespace(isatty=lambda: True))
    answers = iter(("y", "bearer"))
    monkeypatch.setattr("builtins.input", lambda prompt: next(answers))
    secrets = ("owner-test-secret", "requester-test-secret")
    credentials = iter(secrets)
    monkeypatch.setattr("base_harness.cli.getpass", lambda prompt: next(credentials))

    task = "허가된 https://bank.example 에서 BOLA/IDOR 취약점을 진단해줘"
    assert main([task, "--out-dir", str(tmp_path)]) == 0

    status = "auth_contexts=OWNER,REQUESTER registered in memory"
    assert status in model.worker_prompts[0]
    assert status in model.planner_states[1]["prior_summaries"][0]["final_text"]
    artifacts = "\n".join(
        path.read_text(encoding="utf-8")
        for path in tmp_path.rglob("*")
        if path.is_file() and path.suffix in {".json", ".jsonl", ".md"}
    )
    assert all(secret not in artifacts for secret in secrets)
