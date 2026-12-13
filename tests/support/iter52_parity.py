"""Iter52 default-parity fixture: what the planner builds at `planner_prompt_mode="default"`.

`parity_digests()` returns the SHA-256 of every planner artifact a default run builds for a
fixed set of specs (system prompt, user payload, decision schema, spec JSON and
`spec_shape_digest`), for legacy and intent-lineage runs. It uses only names that exist at
`d3cc6b6` and never passes `planner_prompt_mode`, so the same module runs unchanged on that
commit: `tests/test_iter52_compact_schema.py` pins the values it printed there
(`python -I tests/support/iter52_parity.py` from a `d3cc6b6` worktree with this file copied in).

The capability snapshot is synthetic (`profiles/` and `skills/` written to a temporary root)
and its digest is a constant, so profile or skill edits elsewhere do not move these values;
the planner code, the prompt files and `worker_profiles.planner_profile_field` do.
"""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
from dataclasses import replace
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]

GENERAL = {
    "schema_version": 1, "id": "general", "allowed_tools": None, "skill_paths": [],
    "selection": {
        "purpose": "General web discovery and checks.",
        "deliverable": "A bounded report of what was observed.",
        "prerequisites": "None.",
        "not_for": "Work a specialist card covers.",
    },
}
SQLI = {
    "schema_version": 1, "id": "sqli_proof", "allowed_tools": ["http_request", "sqli_verify"],
    "skill_paths": ["sqli/SKILL.md"],
    "selection": {
        "purpose": "Prove one SQL injection candidate.",
        "deliverable": "A verifier verdict for one input.",
        "prerequisites": "A recorded baseline call of the input.",
        "not_for": "Discovery.",
    },
}
TOOL_NAMES = (
    "http_request", "http_send", "sqli_verify", "browser_login", "api_inventory",
)
FIXED_DIGEST = "0" * 64


def snapshot(root: Path | None = None):
    """The synthetic two-profile capability snapshot, digest fixed."""
    from base_harness.worker_profiles import load_snapshot

    if root is None:
        with tempfile.TemporaryDirectory(prefix="iter52-profiles-") as tmp:
            return snapshot(Path(tmp))
    (root / "profiles" / "workers").mkdir(parents=True, exist_ok=True)
    (root / "skills" / "sqli").mkdir(parents=True, exist_ok=True)
    (root / "skills" / "sqli" / "SKILL.md").write_text("# SQLi\n")
    for profile in (GENERAL, SQLI):
        (root / "profiles" / "workers" / f"{profile['id']}.json").write_text(json.dumps(profile))
    return replace(load_snapshot(root=root), digest=FIXED_DIGEST)


def registry():
    from base_harness.tools import ToolRegistry
    from base_harness.types import ToolSpec

    reg = ToolRegistry()
    reg.register_all([
        ToolSpec(name, name, {"type": "object"}, lambda args, ctx: "ok") for name in TOOL_NAMES
    ])
    return reg


def specs() -> dict[str, Any]:
    """Legacy-mode specs at every opt-in combination the planner prompt branches on."""
    from base_harness.types import ObjectiveSpec, ScopeSpec

    scope = ScopeSpec(allowed_hosts=("bank.example",), target_urls=("https://bank.example/",))
    return {
        "plain": ObjectiveSpec("Assess the bank site", scope=scope),
        "requirements": ObjectiveSpec(
            "Assess the bank site", scope=scope, requirements=("Test login", "Test search"),
        ),
        "core_required": ObjectiveSpec(
            "Assess the bank site", scope=scope, core_compat=True,
            required_work={"login": ("login_a", "login_b")},
        ),
    }


def state():
    from base_harness.types import (
        ExplorationState,
        IntentExecutionSummary,
        IntentTask,
        PlannerAction,
        PlannerDecision,
        StopReason,
    )

    task = IntentTask(id="a1", intent="Map the login form", task="Map the login form",
                      instructions="do", tools=(), max_steps=3, max_tool_calls=2)
    summary = IntentExecutionSummary(
        intent_id="a1", worker_run_id="w-a1", round_index=1, intent="Map the login form",
        target="", stop_reason=StopReason.COMPLETED, final_text="done", steps=1,
        tool_calls=0, progressed=True,
    )
    return ExplorationState(
        run_id="r1", round_index=1,
        decisions=(PlannerDecision(1, PlannerAction.CONTINUE, "go", (task,)),),
        summaries=(summary,),
    )


def legacy_messages(spec, snap, reg, round_state=None):
    from base_harness.config import LoopLimits
    from base_harness.planner.iterative import build_decision_messages, compute_budgets
    from base_harness.types import ExplorationState

    round_state = round_state or ExplorationState(run_id="r1")
    return build_decision_messages(
        spec, round_state, reg, LoopLimits(), round_state.round_index + 1,
        compute_budgets(spec, round_state, None, None, None), snap,
    )


def lineage_run(snap, spec_kwargs: dict[str, Any] | None = None, rounds: int = 3):
    """A real lineage planner/engine run of `rounds` continue rounds; returns the model, whose
    `calls` hold every planner request."""
    sys.path.insert(0, str(ROOT / "tests"))
    import lineage_fakes as fx
    from test_intent_lineage_integration import (
        HOST,
        LINEAGE,
        TARGET,
        RoundPlanner,
        ScriptWorker,
        _intent,
        _registry,
    )

    from base_harness.engine import ExplorationEngine
    from base_harness.planner import Planner
    from base_harness.types import AssurancePolicy, ObjectiveSpec, RunConstraints, ScopeSpec

    model = RoundPlanner({
        r: [_intent(f"fill{r}", target=f"{TARGET}/api/f{r}")] for r in range(1, rounds + 1)
    })
    planner = Planner(model, _registry(), snapshot=snap)
    engine = ExplorationEngine(
        planner, ScriptWorker(), lineage_host=fx.FakeLineageHost(),
        document_reader=lambda _id, _digest: "doc text", assurance_policy=AssurancePolicy(),
    )
    spec = ObjectiveSpec(
        "Assess the target", scope=ScopeSpec(allowed_hosts=(HOST,), target_urls=(TARGET + "/",)),
        constraints=RunConstraints(
            max_rounds=rounds + 2, max_total_steps=400, max_total_intents=200,
            max_total_tool_calls=400, max_intents_per_round=8, max_run_seconds=None,
            context_mode=LINEAGE, max_consecutive_planner_errors=0,
        ),
        **(spec_kwargs or {}),
    )
    engine.run(spec, run_id=fx.RUN_ID, on_event=lambda _event: None)
    return model


def _sha(value: Any) -> str:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def round_requests(model) -> list[tuple[str, str]]:
    """(system, user) of each planner decision request of a `RoundPlanner` run, in order."""
    out = []
    for messages, _tools in model.calls:
        payload = json.loads(messages[-1].content) if messages[-1].content.startswith("{") else {}
        if isinstance(payload, dict) and "round_index" in payload:
            out.append((messages[0].content, messages[-1].content))
    return out


def parity_digests() -> dict[str, str]:
    from base_harness.config import LoopLimits
    from base_harness.engine.checkpoint import spec_shape_digest
    from base_harness.planner.iterative import decision_schema
    from base_harness.types import CONTEXT_MODE_INTENT_LINEAGE, to_jsonable

    snap, reg = snapshot(), registry()
    out: dict[str, str] = {}
    for name, spec in specs().items():
        for label, round_state in (("r1", None), ("r2", state())):
            system, user = (m.content for m in legacy_messages(spec, snap, reg, round_state))
            out[f"legacy.{name}.{label}.system"] = _sha(system)
            out[f"legacy.{name}.{label}.user"] = _sha(user)
        kwargs = {
            **({"requirements": True} if spec.requirements else {}),
            **({"core_compat": True} if spec.core_compat else {}),
        }
        out[f"schema.{name}"] = _sha(decision_schema(reg, LoopLimits(), None, snap, **kwargs))
        out[f"schema.{name}.lineage"] = _sha(decision_schema(
            reg, LoopLimits(), None, snap, context_mode=CONTEXT_MODE_INTENT_LINEAGE, **kwargs,
        ))
        out[f"spec.{name}.json"] = _sha(to_jsonable(spec))
        out[f"spec.{name}.shape"] = spec_shape_digest(spec)
    for index, (system, user) in enumerate(round_requests(lineage_run(snap)), 1):
        out[f"lineage.r{index}.system"] = _sha(system)
        out[f"lineage.r{index}.user"] = _sha(user)
    return out


if __name__ == "__main__":
    sys.path.insert(0, str(ROOT / "src"))
    sys.path.insert(0, str(ROOT))
    print(json.dumps(parity_digests(), indent=1, sort_keys=True))
