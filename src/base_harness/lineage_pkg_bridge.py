"""Adapter bridge between `base_harness` and the `intent-lineage` package (Iter75, Phase 1).

Maps `base_harness` intent tasks, worker summaries, and exploration state onto the
independent `intent_lineage` package (`Lineage`, `Overview`, `Receipt`, `save`, `restore`,
`read_overview`), keeping domain types decoupled from the core lineage library.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any

from intent_lineage import (
    Goal,
    Lineage,
    Overview,
    Page,
    PageTooSmall,
    Receipt,
    Result,
    StaleResult,
    State,
    Ticket,
    export_history,
    read_overview,
    restore,
    save,
)

from base_harness.types import ExplorationState, IntentExecutionSummary, IntentTask

__all__ = [
    "LineagePackageBridge",
    "Overview",
    "Page",
    "PageTooSmall",
    "Receipt",
    "StaleResult",
    "load_receipts",
]


def _clean_text(value: str | None, fallback: str) -> str:
    text = (value or "").strip()
    return text if text else fallback


def _clean_evidence(values: Iterable[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    out: list[str] = []
    for raw in values:
        if not isinstance(raw, str):
            continue
        item = raw.strip()
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return tuple(out)


def _summary_payload(summary: IntentExecutionSummary) -> dict[str, Any]:
    verdicts: dict[str, int] = {}
    for finding in summary.findings:
        verdict = getattr(finding, "verdict", None)
        key = str(getattr(verdict, "value", verdict) or "UNKNOWN")
        verdicts[key] = verdicts.get(key, 0) + 1
    stop_reason = getattr(summary.stop_reason, "value", str(summary.stop_reason))
    return {
        "intent_id": summary.intent_id,
        "worker_run_id": summary.worker_run_id,
        "stop_reason": stop_reason,
        "steps": int(summary.steps),
        "tool_calls": int(summary.tool_calls),
        "finding_count": len(summary.findings),
        "verdict_counts": dict(sorted(verdicts.items())),
        "discovered_assets_count": len(summary.discovered_assets),
        "progressed": bool(summary.progressed),
        "error": summary.error or "",
    }


def load_receipts(receipts_path: Path) -> list[Receipt]:
    """Load newline-delimited JSON `Receipt` records from `receipts_path`."""
    path = Path(receipts_path)
    if not path.exists():
        return []
    receipts: list[Receipt] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        data = json.loads(stripped)
        receipts.append(Receipt(**data))
    return receipts


class LineagePackageBridge:
    """Bridge from `base_harness` runtime objects to `intent_lineage.Lineage`."""

    def __init__(self, scope: str, *, lineage: Lineage | None = None) -> None:
        self._lineage = lineage if lineage is not None else Lineage(scope)
        self._tickets: dict[str, Ticket] = {}

    @property
    def lineage(self) -> Lineage:
        return self._lineage

    def known_keys(self) -> set[str]:
        return {row.key for row in self._lineage.overview().rows}

    def state(self, intent_id: str) -> State:
        return self._lineage.state(intent_id)

    def declare_intent(
        self, task: IntentTask, *, extra_needs: Sequence[str] = (),
    ) -> Goal:
        """Declare or update an `IntentTask` goal in `Lineage`."""
        key = _clean_text(task.id, "intent")
        description = _clean_text(task.task, _clean_text(task.intent, key))
        known = self.known_keys()
        candidate_needs = [
            *task.depends_on,
            *task.prior_intent_refs,
            *extra_needs,
        ]
        needs: list[str] = []
        seen: set[str] = set()
        for dep in candidate_needs:
            if not isinstance(dep, str):
                continue
            dep_key = dep.strip()
            if dep_key and dep_key != key and dep_key in known and dep_key not in seen:
                seen.add(dep_key)
                needs.append(dep_key)
        return self._lineage.set_goal(key, description, needs=needs)

    def begin_intent(self, intent_id: str) -> Ticket:
        """Issue and cache a `Ticket` for an active worker intent."""
        ticket = self._lineage.begin(intent_id)
        self._tickets[intent_id] = ticket
        return ticket

    def record_summary(self, summary: IntentExecutionSummary) -> Result:
        """Record a completed `IntentExecutionSummary` into `Lineage`."""
        key = _clean_text(summary.intent_id, "intent")
        if key not in self.known_keys():
            description = _clean_text(summary.intent, key)
            self._lineage.set_goal(key, description)
        ticket = self._tickets.pop(key, None)
        if ticket is None:
            ticket = self._lineage.begin(key)
        evidence = _clean_evidence((*summary.evidence_ids, *summary.transaction_ids))
        if not evidence:
            evidence = (f"worker:{summary.worker_run_id or key}",)
        return self._lineage.record(ticket, _summary_payload(summary), evidence=evidence)

    def withdraw_intent(self, intent_id: str) -> Goal:
        """Withdraw an intent from active working memory while preserving history."""
        self._tickets.pop(intent_id, None)
        return self._lineage.withdraw(intent_id)

    def sync_state(self, state: ExplorationState) -> int:
        """Idempotently mirror `state.decisions` and `state.summaries` into `Lineage`."""
        for decision in state.decisions:
            for task in decision.intents:
                self.declare_intent(task)
        recorded = 0
        for summary in state.summaries:
            key = _clean_text(summary.intent_id, "intent")
            payload = _summary_payload(summary)
            evidence = _clean_evidence((*summary.evidence_ids, *summary.transaction_ids))
            if not evidence:
                evidence = (f"worker:{summary.worker_run_id or key}",)
            if key in self.known_keys():
                current = self._lineage.state(key).current
                if (
                    current is not None
                    and current.value == payload
                    and current.evidence == evidence
                ):
                    continue
            self.record_summary(summary)
            recorded += 1
        return recorded

    def overview(self) -> Overview:
        """Frozen, read-only working-memory overview of active intents."""
        return self._lineage.overview()

    def overview_pages(self, *, max_bytes: int = 8192) -> list[dict[str, Any]]:
        """Serialize the frozen overview into byte-bounded JSON pages."""
        view = self.overview()
        pages: list[dict[str, Any]] = []
        offset: int | None = 0
        while offset is not None:
            page = view.page(max_bytes=max_bytes, offset=offset)
            pages.append(json.loads(page.data.decode("utf-8")))
            offset = page.next_offset
        return pages

    def export_history(self) -> bytes:
        """Deterministic public history bytes for digest/audit checks."""
        return export_history(self._lineage)

    def save_archive(
        self, db_path: Path, *, receipts_path: Path | None = None,
    ) -> Receipt:
        """Append current lineage state to SQLite and optionally log its `Receipt`."""
        target = Path(db_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        receipt = save(self._lineage, target)
        if receipts_path is not None:
            rpath = Path(receipts_path)
            rpath.parent.mkdir(parents=True, exist_ok=True)
            with rpath.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(asdict(receipt), ensure_ascii=False) + "\n")
        return receipt

    @classmethod
    def from_archive(
        cls, db_path: Path, receipt: Receipt | None = None,
    ) -> LineagePackageBridge:
        """Restore a `LineagePackageBridge` from a saved SQLite archive (optionally at receipt)."""
        restored = restore(Path(db_path), receipt)
        return cls(restored.scope, lineage=restored)

    @staticmethod
    def read_archive_overview(
        db_path: Path, receipt: Receipt | None = None,
    ) -> Overview:
        """Read a frozen `Overview` directly from SQLite without restoring full history."""
        return read_overview(Path(db_path), receipt)
