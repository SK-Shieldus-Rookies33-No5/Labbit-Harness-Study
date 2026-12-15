"""Adapter bridge between `base_harness` and the `intent-lineage` package (Iter75, Phase 1).

Maps `base_harness` intent tasks, worker summaries, and exploration state onto the
independent `intent_lineage` package (`Lineage`, `Overview`, `Receipt`, `save`, `restore`,
`read_overview`), keeping domain types decoupled from the core lineage library.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Mapping, Sequence
from contextlib import closing
from dataclasses import asdict
from pathlib import Path
from typing import Any

from intent_lineage import (
    Focus,
    FocusTooSmall,
    Goal,
    Lineage,
    Overview,
    Page,
    PageTooSmall,
    Receipt,
    Result,
    Selection,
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
    "LINEAGE_ARCHIVE_FILENAME",
    "LINEAGE_RECEIPTS_FILENAME",
    "Focus",
    "FocusTooSmall",
    "LineageArchiveSink",
    "LineagePackageBridge",
    "Overview",
    "Page",
    "PageTooSmall",
    "Receipt",
    "Selection",
    "StaleResult",
    "build_planner_focus",
    "build_planner_overview",
    "load_receipts",
    "verify_lineage_archive",
]

LINEAGE_ARCHIVE_FILENAME = "lineage_core.sqlite3"
LINEAGE_RECEIPTS_FILENAME = "lineage_receipts.jsonl"
DEFAULT_OVERVIEW_MAX_BYTES = 8192


def _clean_text(value: str | None, fallback: str) -> str:
    text = (value or "").strip()
    return text if text else fallback


def _clean_evidence(values: Iterable[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    for raw in values:
        if not isinstance(raw, str):
            continue
        item = raw.strip()
        if item:
            seen.add(item)
    return tuple(sorted(seen))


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
    # JSON strings can contain Unicode separators such as U+2028. Only physical
    # newlines delimit JSONL records.
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                receipts.append(Receipt(**json.loads(line)))
    return receipts


class LineagePackageBridge:
    """Bridge from `base_harness` runtime objects to `intent_lineage.Lineage`."""

    def __init__(self, scope: str, *, lineage: Lineage | None = None) -> None:
        self._lineage = lineage if lineage is not None else Lineage(scope)
        self._tickets: dict[str, Ticket] = {}
        self._active_keys: set[str] = {row.key for row in self._lineage.overview().rows}

    @property
    def lineage(self) -> Lineage:
        return self._lineage

    def known_keys(self) -> set[str]:
        return set(self._active_keys)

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
        goal = self._lineage.set_goal(key, description, needs=needs)
        self._active_keys.add(key)
        return goal

    def begin_intent(self, intent_id: str) -> Ticket:
        """Issue and cache a `Ticket` for an active worker intent."""
        ticket = self._lineage.begin(intent_id)
        self._tickets[intent_id] = ticket
        return ticket

    def record_summary(self, summary: IntentExecutionSummary) -> Result:
        """Record a completed `IntentExecutionSummary` into `Lineage`."""
        key = _clean_text(summary.intent_id, "intent")
        if key not in self._active_keys:
            description = _clean_text(summary.intent, key)
            self._lineage.set_goal(key, description)
            self._active_keys.add(key)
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
        goal = self._lineage.withdraw(intent_id)
        self._active_keys.discard(intent_id)
        return goal

    @staticmethod
    def _topo_order_tasks(tasks: Sequence[IntentTask]) -> list[IntentTask]:
        by_key: dict[str, IntentTask] = {}
        order: list[str] = []
        for task in tasks:
            key = _clean_text(task.id, "intent")
            if key not in by_key:
                order.append(key)
            by_key[key] = task
        visited: set[str] = set()
        visiting: set[str] = set()
        result: list[IntentTask] = []

        def visit(key: str) -> None:
            if key in visiting:
                # Reject the batch before declaring a partial graph. Otherwise the
                # first sync drops a back edge and a replay fails on that same edge.
                raise ValueError(f"cyclic goal dependency at {key!r}")
            if key in visited:
                return
            visiting.add(key)
            task = by_key[key]
            for dep in (*task.depends_on, *task.prior_intent_refs):
                if isinstance(dep, str):
                    dep_key = dep.strip()
                    if dep_key in by_key and dep_key != key:
                        visit(dep_key)
            visiting.remove(key)
            visited.add(key)
            result.append(task)

        for key in order:
            visit(key)
        return result

    def sync_state(self, state: ExplorationState) -> int:
        """Idempotently mirror `state.decisions` and `state.summaries` into `Lineage`."""
        all_tasks = [task for decision in state.decisions for task in decision.intents]
        for task in self._topo_order_tasks(all_tasks):
            self.declare_intent(task)
        recorded = 0
        for summary in state.summaries:
            key = _clean_text(summary.intent_id, "intent")
            payload = _summary_payload(summary)
            evidence = _clean_evidence((*summary.evidence_ids, *summary.transaction_ids))
            if not evidence:
                evidence = (f"worker:{summary.worker_run_id or key}",)
            if key in self._active_keys:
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

    def focus(self, keys: Iterable[str]) -> Focus:
        """Frozen, read-only focus view over the requested active intent keys."""
        return self._lineage.focus(keys)

    def render_focus(
        self,
        keys: Iterable[str],
        *,
        limit: int = DEFAULT_OVERVIEW_MAX_BYTES,
        snapshot_last: bool = True,
    ) -> str:
        """Render a `Focus` view within `limit` bytes, keeping `snapshot` last by default."""
        return self.focus(keys).render(limit=limit, snapshot_last=snapshot_last)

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


def _lineage_from_ledger(payload: Mapping[str, Any]) -> tuple[Lineage, list[str]] | None:
    """Build an ephemeral `Lineage` and ordered intent keys from a verified decide payload."""
    ledger = payload.get("intent_ledger")
    if not isinstance(ledger, list) or not ledger:
        return None
    scope = str(payload.get("run_id") or "planner")
    if not scope.strip():
        scope = "planner"
    lineage = Lineage(scope)
    seen: set[str] = set()
    ordered_keys: list[str] = []
    for item in ledger:
        if not isinstance(item, Mapping):
            continue
        if "folded_round" in item and isinstance(item.get("intents"), list):
            for sub in item["intents"]:
                if not isinstance(sub, Mapping):
                    continue
                iid = sub.get("id")
                if not isinstance(iid, str) or not iid.strip() or iid in seen:
                    continue
                key = iid.strip()
                seen.add(key)
                ordered_keys.append(key)
                desc = _clean_text(str(sub.get("subject") or ""), key)
                lineage.set_goal(key, desc)
                ticket = lineage.begin(key)
                lineage.record(
                    ticket,
                    {
                        "end": sub.get("end"),
                        "pass": sub.get("pass", 0),
                        "fail": sub.get("fail", 0),
                        "review": sub.get("review", 0),
                        "folded": True,
                    },
                    evidence=(f"folded:{key}",),
                )
            continue
        iid = item.get("id")
        if not isinstance(iid, str) or not iid.strip() or iid in seen:
            continue
        key = iid.strip()
        seen.add(key)
        ordered_keys.append(key)
        desc = _clean_text(str(item.get("subject") or item.get("profile") or ""), key)
        lineage.set_goal(key, desc)
        ticket = lineage.begin(key)
        lineage.record(
            ticket,
            {
                "round": item.get("round"),
                "end": item.get("end"),
                "clean": item.get("clean"),
            },
            evidence=(f"ledger:{key}",),
        )
    if not ordered_keys:
        return None
    return lineage, ordered_keys


def build_planner_overview(
    payload: Mapping[str, Any], *, max_bytes: int = DEFAULT_OVERVIEW_MAX_BYTES,
) -> dict[str, Any] | None:
    """Build a byte-bounded `intent_lineage.Overview` JSON view from a verified decide payload.

    Reads only the already-filtered `intent_ledger` rows so excluded or tombstoned records
    never enter the overview. Returns None when no readable intent rows exist.
    """
    built = _lineage_from_ledger(payload)
    if built is None:
        return None
    lineage, _ordered_keys = built
    view = lineage.overview()
    # Reserve space for pretty-JSON separators and wrapper fields (`truncated`, `max_bytes`)
    # so the final serialized bytes inside the planner request never exceed `max_bytes`.
    budget = max_bytes
    while budget >= 64:
        try:
            page = view.page(max_bytes=budget, offset=0)
        except PageTooSmall:
            return None
        decoded = json.loads(page.data.decode("utf-8"))
        decoded["truncated"] = page.next_offset is not None
        decoded["max_bytes"] = max_bytes
        encoded_size = len(json.dumps(decoded, ensure_ascii=False).encode("utf-8"))
        if encoded_size <= max_bytes:
            return decoded
        overflow = encoded_size - max_bytes
        next_budget = budget - max(overflow, 64)
        if next_budget >= budget:
            return None
        budget = next_budget
    return None


def build_planner_focus(
    payload: Mapping[str, Any],
    *,
    max_bytes: int = DEFAULT_OVERVIEW_MAX_BYTES,
    snapshot_last: bool = True,
) -> dict[str, Any] | None:
    """Build a byte-bounded `intent_lineage.Focus` JSON view from a verified decide payload.

    Uses `Focus.render(..., snapshot_last=True)` (intent-lineage v0.8.1+) so the changing
    top-level `snapshot` fingerprint is placed after `rows` for prefix-cache stability.
    When all ledger keys do not fit in `max_bytes`, retains the largest recent suffix of
    keys in chronological order that fits strictly within `max_bytes`.
    """
    if max_bytes < 64:
        return None
    built = _lineage_from_ledger(payload)
    if built is None:
        return None
    lineage, ordered_keys = built

    def _try_render(keys: list[str]) -> dict[str, Any] | None:
        focus_view = lineage.focus(keys)
        budget = max_bytes
        while budget >= 64:
            try:
                rendered = focus_view.render(limit=budget, snapshot_last=snapshot_last)
            except FocusTooSmall:
                return None
            decoded = json.loads(rendered)
            encoded_size = len(json.dumps(decoded, ensure_ascii=False).encode("utf-8"))
            if encoded_size <= max_bytes:
                return decoded
            overflow = encoded_size - max_bytes
            next_budget = budget - max(overflow, 64)
            if next_budget >= budget:
                return None
            budget = next_budget
        return None

    full = _try_render(ordered_keys)
    if full is not None:
        return full

    # Binary-search the largest recent suffix of keys that fits within `max_bytes`.
    lo, hi = 1, len(ordered_keys) - 1
    best: dict[str, Any] | None = None
    while lo <= hi:
        mid = (lo + hi) // 2
        candidate = _try_render(ordered_keys[-mid:])
        if candidate is not None:
            best = candidate
            lo = mid + 1
        else:
            hi = mid - 1
    return best


class LineageArchiveSink:
    """Round-boundary SQLite archive sink backed by `intent_lineage` (Iter76/77).

    Supports crash-safe resume: `open_or_restore` reloads the existing `lineage_core.sqlite3`
    archive when present so resumed runs append seamlessly to the same receipt chain.
    """

    def __init__(
        self,
        run_id: str,
        run_dir: Path,
        *,
        bridge: LineagePackageBridge | None = None,
    ) -> None:
        self.run_id = run_id
        self.run_dir = Path(run_dir)
        self.db_path = self.run_dir / "private" / LINEAGE_ARCHIVE_FILENAME
        self.receipts_path = self.run_dir / "private" / LINEAGE_RECEIPTS_FILENAME
        self._bridge = bridge if bridge is not None else LineagePackageBridge(run_id)
        self._last_saved_history: bytes | None = None

    @property
    def bridge(self) -> LineagePackageBridge:
        return self._bridge

    @classmethod
    def open_or_restore(cls, run_id: str, run_dir: Path) -> LineageArchiveSink:
        """Open an existing `lineage_core.sqlite3` archive on resume, or start a new one."""
        if not isinstance(run_id, str) or not run_id.strip():
            raise ValueError("run_id must be a non-empty string")
        db_path = Path(run_dir) / "private" / LINEAGE_ARCHIVE_FILENAME
        if db_path.exists():
            restored = LineagePackageBridge.from_archive(db_path)
            if restored.lineage.scope != run_id:
                raise ValueError(
                    f"lineage archive scope mismatch: expected {run_id!r}, "
                    f"got {restored.lineage.scope!r}"
                )
            sink = cls(run_id, run_dir, bridge=restored)
            sink._last_saved_history = restored.export_history()
            return sink
        return cls(run_id, run_dir)

    def checkpoint_state(self, state: ExplorationState) -> Receipt | None:
        """Mirror `state` and append a new SQLite receipt when history changed."""
        self._bridge.sync_state(state)
        current_history = self._bridge.export_history()
        if self._last_saved_history == current_history:
            return None
        receipt = self._bridge.save_archive(self.db_path, receipts_path=self.receipts_path)
        self._last_saved_history = current_history
        return receipt


def verify_lineage_archive(run_dir: Path) -> dict[str, Any]:
    """Verify `private/lineage_core.sqlite3` and its receipts using low-RAM `read_overview`."""
    base = Path(run_dir) / "private"
    db_path = base / LINEAGE_ARCHIVE_FILENAME
    receipts_path = base / LINEAGE_RECEIPTS_FILENAME
    if not db_path.exists():
        return {"present": False, "ok": True, "receipt_count": 0}
    try:
        receipts = load_receipts(receipts_path)
        if not receipts:
            return {
                "present": True,
                "ok": False,
                "receipt_count": 0,
                "error": "missing or empty receipts file",
            }
        latest = read_overview(db_path)
        prev_count = -1
        for receipt in receipts:
            if receipt.scope != latest.scope:
                return {
                    "present": True,
                    "ok": False,
                    "error": f"receipt scope mismatch: {receipt.scope!r} != {latest.scope!r}",
                }
            if receipt.count <= prev_count:
                return {
                    "present": True,
                    "ok": False,
                    "error": "receipts are not strictly increasing by event count",
                }
            prev_count = receipt.count
            read_overview(db_path, receipt)
        with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)) as conn:
            editions = conn.execute(
                "SELECT event_count, checksum FROM editions ORDER BY serial"
            ).fetchall()
        expected_editions = [(r.count, r.sha256) for r in receipts]
        if editions != expected_editions:
            return {
                "present": True,
                "ok": False,
                "receipt_count": len(receipts),
                "error": "receipts do not match SQLite archive editions",
            }
        return {
            "present": True,
            "ok": True,
            "receipt_count": len(receipts),
            "latest_receipt": asdict(receipts[-1]),
            "scope": latest.scope,
            "active_count": len(latest.rows),
            "counts": dict(latest.counts),
        }
    except Exception as exc:  # pragma: no cover - defensive audit boundary
        return {
            "present": True,
            "ok": False,
            "error": str(exc),
        }
