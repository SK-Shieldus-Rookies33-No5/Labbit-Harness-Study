"""Deterministic non-contract run used to pin legacy output bytes (contract_checks Phase 1).

Imports only APIs that exist at the pre-contract base commit (main@96e9064), so the same
builder renders the golden bytes there and the current bytes here.
"""

from __future__ import annotations

import csv
import io
import json
import tempfile
from pathlib import Path

from base_harness.engine.runtime import _RunAccumulator
from base_harness.report.exporter import render_report_json, render_report_markdown
from base_harness.report.reporter import (
    ReportHistory,
    _render_revision_json,
    _render_revision_markdown,
)
from base_harness.run_db import NAME, RunDB
from base_harness.settlement import Criteria, Rule, SettlementStore, canonical, digest
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    Finding,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    RunLifecycleStatus,
    Verdict,
    VulnerabilityRecord,
    VulnerabilityStatus,
)

RULE = Rule("table", "csv", allow_empty=True, columns=("name",))


def _vuln(vid: str, verdict: Verdict) -> VulnerabilityRecord:
    return VulnerabilityRecord(
        vulnerability_id=vid, run_id="run", intent_id="inspect", worker_run_id="worker",
        finding=Finding(
            check="api-response-fields", verdict=verdict, title=f"Title {vid}",
            target="https://example.test/api", rationale="Observed behavior",
        ),
        status=VulnerabilityStatus.OPEN,
    )


def legacy_settlement(directory: Path, planner_outcome: str | None = "incomplete") -> dict:
    store = SettlementStore(directory / NAME)
    RunDB(store.path).initialize("run")
    store.start("run", Criteria((RULE,)))
    out = io.StringIO()
    csv.writer(out).writerows([("name",), ("Ada",)])
    data = out.getvalue().encode()
    store.receive(
        "run", "table", origin="run", attempt="worker-table", sha256=digest(data),
        completed=True, data=data,
    )
    return store.settle(
        "run", "completed", "planner_completed", planner_outcome=planner_outcome
    )


def legacy_result(settlement: dict | None = None) -> EngineRunResult:
    objective = ObjectiveSpec("Inspect the API", criteria=Criteria((RULE,)))
    acc = _RunAccumulator("run", objective)
    acc.add_incomplete("inspect", 1, "tool_errors", "non-auth error")
    acc.decisions.append(PlannerDecision(
        1, PlannerAction.COMPLETE, "done", stop_reason="finished",
        proposed_outcome="incomplete",
    ))
    return EngineRunResult(
        run_id="run", objective=objective, status=RunLifecycleStatus.COMPLETED,
        stop_reason=EngineStopReason.PLANNER_COMPLETED, state=acc.build_state(),
        vulnerabilities=(_vuln("v1", Verdict.FAIL), _vuln("v2", Verdict.REVIEW)),
        started_at="2026-12-01T00:00:00+00:00", ended_at="2026-12-01T00:01:00+00:00",
        settlement=settlement,
    )


def legacy_renderings() -> dict[str, str]:
    with tempfile.TemporaryDirectory() as directory:
        decision = legacy_settlement(Path(directory))
    result = legacy_result(decision)
    kwargs = dict(
        result=result, revision=1, created_at="2026-12-01T00:02:00+00:00", note="legacy",
        binding_outcomes=(), vulnerability_outcomes=(), revalidation_entries=(),
        history=ReportHistory(run_id=result.run_id), issues=(), original_evidence={"ids": []},
    )
    return {
        "decision.json": canonical(decision),
        "export.json": render_report_json(result),
        "export.md": render_report_markdown(result),
        "revision.json": _render_revision_json(**kwargs),
        "revision.md": _render_revision_markdown(**kwargs),
    }


if __name__ == "__main__":
    import sys

    target = Path(sys.argv[1])
    target.mkdir(parents=True, exist_ok=True)
    for name, text in legacy_renderings().items():
        (target / name).write_text(text, encoding="utf-8")
    print(json.dumps(sorted(legacy_renderings())))
