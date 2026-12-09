"""The two bank full-checklist intent-lineage experiments run their workers one at a time.

Contract owner: the experiment files themselves, as loaded by run_plan. `max_concurrency` is 1
for both (Iter28: lowered from 2) and both still pass `run-plan check`. If this breaks, a
launch of either experiment is refused, or runs two workers against the bank target at once.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import base_harness.run_plan as exp

EXPERIMENTS = Path(__file__).resolve().parents[1] / "experiments"
NAMES = (
    "bank-full-checklist-basalt-qwen4-intent-lineage.json",
    "bank-full-checklist-gpt-6-2-sol-intent-lineage.json",
)


@pytest.mark.parametrize("name", NAMES)
def test_experiment_passes_check_with_single_worker_concurrency(name: str, capsys) -> None:
    path = EXPERIMENTS / name
    assert json.loads(path.read_text("utf-8"))["budgets"]["max_concurrency"] == 1
    assert exp.main(["check", str(path)]) == 0
    resolved = json.loads(capsys.readouterr().out)
    assert resolved["source"] == str(path)
    config = exp.load_experiment(path)
    assert config.to_dict()["budgets"]["max_concurrency"] == 1


def test_the_two_experiments_differ_only_where_their_providers_do() -> None:
    first, second = (json.loads((EXPERIMENTS / name).read_text("utf-8"))["budgets"]
                     for name in NAMES)
    assert first == second
