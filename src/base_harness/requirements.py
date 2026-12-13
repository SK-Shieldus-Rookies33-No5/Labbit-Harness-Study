"""Run-level requirement catalog (`U1..Un`) and its closure tracker (Iter49 Track B).

The operator declares the run's requirements once (`RunSpec`/`ObjectiveSpec.requirements`).
The host issues them as `U1`, `U2`, ... at run start; the planner cannot redefine an ID or its
text. Planner intents link to open requirements (`IntentTask.requirement_ids`) and a decision
closes them (`PlannerDecision.requirement_closures`) by citing completed worker reports that
were linked to the requirement. Status is derived solely from recorded closures and only ever
moves from `open` to closed, so it can be rebuilt from the persisted decisions alone.

A run without requirements uses `NoopRequirementTracker`: it validates nothing and adds no
payload keys, so such a run keeps its bytes. The design follows the intent-lineage reference
(`contracts.register_requirements`, `requirement_state`, `_closures`), adapted for security
assessments: besides `satisfied`, a verified final REVIEW (`final_review`) or a check that does
not apply to the target (`not_applicable`) is a valid terminal outcome, still backed by
completed reports and a reason.

This module imports nothing from `base_harness` at run time (`types.ObjectiveSpec` validates
its requirement texts through it).
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from base_harness.types import PlannerDecision

MAX_REQUIREMENTS = 256
MAX_REQUIREMENT_CHARS = 8000
MAX_CLOSURE_REASON_CHARS = 600
# Total UTF-8 bytes of one catalog as a JSON list. The effective config of a UI job (which
# holds the catalog) must stay well inside the 256 KiB record limit of `ui_jobs` recovery.
MAX_REQUIREMENTS_TOTAL_BYTES = 64 * 1024
CLOSURE_STATUSES: tuple[str, ...] = ("satisfied", "final_review", "not_applicable")
OPEN_STATUS = "open"
# Wire keys of one `requirement_closures` item; exactly these, no more.
CLOSURE_KEYS: tuple[str, ...] = ("id", "status", "reports", "reason")
REQUIREMENT_ID_PATTERN = r"^U[1-9][0-9]{0,2}$"

_EMPTY: Mapping[str, tuple[str, ...]] = MappingProxyType({})
_CONTINUE, _COMPLETE, _ABORT = "continue", "complete", "abort"


class RequirementError(ValueError):
    """An invalid requirement catalog or a recorded closure history that does not replay."""


def normalize_requirement_texts(requirements: Any) -> tuple[str, ...]:
    """The validated, stripped requirement texts of a declaration (empty allowed).

    Each entry is a string that is non-blank after stripping and at most
    `MAX_REQUIREMENT_CHARS` long; entries are unique after stripping and at most
    `MAX_REQUIREMENTS` are allowed. Raises `RequirementError`.
    """
    if isinstance(requirements, (str, bytes)) or not isinstance(requirements, Sequence):
        raise RequirementError("requirements must be a sequence of strings")
    if len(requirements) > MAX_REQUIREMENTS:
        raise RequirementError(f"at most {MAX_REQUIREMENTS} requirements are allowed")
    texts: list[str] = []
    for index, value in enumerate(requirements):
        if not isinstance(value, str) or not value.strip():
            raise RequirementError(f"requirement {index + 1} must be a non-empty string")
        text = value.strip()
        if len(text) > MAX_REQUIREMENT_CHARS:
            raise RequirementError(
                f"requirement {index + 1} exceeds {MAX_REQUIREMENT_CHARS} characters"
            )
        texts.append(text)
    if len(set(texts)) != len(texts):
        raise RequirementError("requirements must be unique")
    # Measured as the JSON list the effective record writes (escapes included), so control
    # characters cannot inflate an accepted catalog past the bound.
    encoded = json.dumps(texts, ensure_ascii=False).encode("utf-8")
    if len(encoded) > MAX_REQUIREMENTS_TOTAL_BYTES:
        raise RequirementError(
            f"requirements exceed {MAX_REQUIREMENTS_TOTAL_BYTES} bytes as UTF-8 JSON in total"
        )
    return tuple(texts)


@dataclass(frozen=True, slots=True)
class Requirement:
    """One host-issued requirement. `id` is `U<n>` in declaration order."""

    id: str
    text: str


@dataclass(frozen=True, slots=True)
class RequirementClosure:
    """A recorded, validated closure of one requirement."""

    id: str
    status: str
    reports: tuple[str, ...]
    reason: str

    def __post_init__(self) -> None:
        if self.status not in CLOSURE_STATUSES:
            raise RequirementError(f"unknown closure status for {self.id}")
        if not self.reports or not self.reason:
            raise RequirementError(f"closure of {self.id} needs reports and a reason")

    def to_payload(self) -> dict[str, Any]:
        return {"reports": list(self.reports), "reason": self.reason}


def _action(decision: PlannerDecision) -> str:
    action = decision.action
    return str(getattr(action, "value", action))


class NoopRequirementTracker:
    """The tracker of a run without requirements: inactive, validates nothing, adds nothing."""

    active = False

    def register_requirements(self, requirements: Sequence[str]) -> tuple[Requirement, ...]:
        if normalize_requirement_texts(requirements):
            raise RequirementError("NoopRequirementTracker holds no requirements")
        return ()

    def catalog(self) -> tuple[Requirement, ...]:
        return ()

    def state(self) -> tuple[dict[str, Any], ...]:
        return ()

    def validate_decision(
        self, decision: PlannerDecision, *,
        completed_intent_ids: Mapping[str, tuple[str, ...]],
        blocked_intent_ids: Mapping[str, tuple[str, ...]] = _EMPTY,
        check_intents: bool = True,
    ) -> list[str]:
        return []

    def closure_errors(
        self, decision: PlannerDecision, *,
        completed_intent_ids: Mapping[str, tuple[str, ...]],
        blocked_intent_ids: Mapping[str, tuple[str, ...]] = _EMPTY,
    ) -> list[str]:
        return []

    def apply_decision(self, decision: PlannerDecision) -> None:
        return None

    def restore_from_decisions(self, decisions: Sequence[PlannerDecision]) -> None:
        return None

    def static_payload_view(self) -> list[dict[str, str]]:
        return []

    def progress_payload_view(self) -> dict[str, dict[str, Any]]:
        return {}


class CatalogRequirementTracker:
    """The `U1..Un` catalog of one run and the closures its decisions recorded.

    `validate_decision` checks a decision against the current (pre-decision) state and returns
    every violation; `apply_decision` records a validated decision's closures. State is never
    written by workers: `restore_from_decisions` rebuilds it from the persisted decisions in
    order, so a run restored from SQLite reaches the same state.
    """

    def __init__(self, requirements: Sequence[str] = ()) -> None:
        self._catalog: tuple[Requirement, ...] = ()
        self._closures: dict[str, RequirementClosure] = {}
        if requirements:
            self.register_requirements(requirements)

    # ------------------------------------------------------------------ catalog

    @property
    def active(self) -> bool:
        return bool(self._catalog)

    def register_requirements(self, requirements: Sequence[str]) -> tuple[Requirement, ...]:
        """Issue `U1..Un` once; a second registration is refused (IDs are run-fixed)."""
        if self._catalog:
            raise RequirementError("requirements are issued once per run")
        texts = normalize_requirement_texts(requirements)
        self._catalog = tuple(
            Requirement(id=f"U{index}", text=text) for index, text in enumerate(texts, 1)
        )
        return self._catalog

    def catalog(self) -> tuple[Requirement, ...]:
        return self._catalog

    def _known(self) -> frozenset[str]:
        return frozenset(item.id for item in self._catalog)

    def open_ids(self) -> tuple[str, ...]:
        return tuple(item.id for item in self._catalog if item.id not in self._closures)

    def state(self) -> tuple[dict[str, Any], ...]:
        """Every requirement with its derived status and closure (None while open)."""
        out = []
        for item in self._catalog:
            closure = self._closures.get(item.id)
            out.append({
                "id": item.id,
                "text": item.text,
                "status": OPEN_STATUS if closure is None else closure.status,
                "closure": None if closure is None else closure.to_payload(),
            })
        return tuple(out)

    # ------------------------------------------------------------------ validation

    def _closure_errors(
        self, closures: Any, open_ids: set[str], known: frozenset[str],
        completed: Mapping[str, tuple[str, ...]], blocked_requirements: set[str],
    ) -> tuple[list[str], set[str]]:
        """Errors of `closures` and the IDs they validly close (removed from `open_ids`)."""
        errors: list[str] = []
        closed: set[str] = set()
        if isinstance(closures, (str, bytes)) or not isinstance(closures, Sequence):
            return ["requirement_closures must be a list"], closed
        seen: set[str] = set()
        for index, item in enumerate(closures):
            where = f"requirement_closures[{index}]"
            if not isinstance(item, Mapping) or set(item) != set(CLOSURE_KEYS):
                errors.append(f"{where} must have exactly the keys {', '.join(CLOSURE_KEYS)}")
                continue
            rid = item["id"]
            if not isinstance(rid, str) or rid not in known:
                errors.append(f"{where} names an unknown requirement")
                continue
            if rid in seen:
                errors.append(f"{where} closes {rid} twice in one decision")
                continue
            seen.add(rid)
            problems: list[str] = []
            if rid not in open_ids:
                problems.append(f"{rid} is already closed")
            elif rid in blocked_requirements:
                problems.append(f"{rid} has blocked linked work")
            if item["status"] not in CLOSURE_STATUSES:
                problems.append(f"status must be one of {', '.join(CLOSURE_STATUSES)}")
            reason = item["reason"]
            if not isinstance(reason, str) or not reason.strip():
                problems.append("reason must be non-empty")
            elif len(reason) > MAX_CLOSURE_REASON_CHARS:
                problems.append(f"reason exceeds {MAX_CLOSURE_REASON_CHARS} characters")
            reports = item["reports"]
            if (
                isinstance(reports, (str, bytes)) or not isinstance(reports, Sequence)
                or not reports or not all(isinstance(r, str) for r in reports)
            ):
                problems.append(f"closing {rid} needs a non-empty list of completed report IDs")
            elif len(set(reports)) != len(reports):
                problems.append("reports repeat an intent")
            else:
                # Positions only: a report ID is model text and is never echoed back.
                unlinked = [n for n, r in enumerate(reports) if rid not in completed.get(r, ())]
                if unlinked:
                    problems.append(
                        f"reports must be completed intents linked to {rid}: "
                        + ", ".join(f"reports[{n}]" for n in unlinked)
                    )
            if problems:
                errors.append(f"{where}: " + "; ".join(problems))
                continue
            closed.add(rid)
        return errors, closed

    def validate_decision(
        self, decision: PlannerDecision, *,
        completed_intent_ids: Mapping[str, tuple[str, ...]],
        blocked_intent_ids: Mapping[str, tuple[str, ...]] = _EMPTY,
        check_intents: bool = True,
    ) -> list[str]:
        """Every requirement violation of `decision` against the current state.

        `completed_intent_ids` maps each completed worker report (intent ID) to the requirement
        IDs its intent was linked to; `blocked_intent_ids` does the same for intents whose work
        is blocked. Only a completed report linked to a requirement may close it, and a
        requirement with blocked linked work stays open. `check_intents=False` (the engine
        backstop) checks closures and the complete gate only, not intent links.

        Error texts never echo model-supplied IDs: intents and reports are named by position,
        requirements only by catalog `U<n>` IDs.
        """
        closures = getattr(decision, "requirement_closures", ())
        intents = decision.intents
        if not self._catalog:
            if closures or any(getattr(i, "requirement_ids", ()) for i in intents):
                return ["this run declares no requirements"]
            return []
        known = self._known()
        open_ids = set(self.open_ids())
        blocked = {
            rid for rids in blocked_intent_ids.values() for rid in rids if isinstance(rid, str)
        }
        errors, closed = self._closure_errors(
            closures, open_ids, known, completed_intent_ids, blocked,
        )
        remaining = open_ids - closed
        action = _action(decision)
        if action == _CONTINUE and check_intents:
            # Intents are named by position: an intent ID is model text and is never echoed.
            for position, item in enumerate(intents):
                where = f"intents[{position}]"
                ids = getattr(item, "requirement_ids", ())
                if not ids:
                    errors.append(f"{where} needs requirement_ids naming open requirements")
                    continue
                if len(set(ids)) != len(ids):
                    errors.append(f"{where} repeats a requirement ID")
                unknown = [rid for rid in ids if rid not in known]
                if unknown:
                    errors.append(f"{where} names unknown requirements")
                shut = sorted(
                    (rid for rid in set(ids) if rid in known and rid not in remaining),
                    key=_id_order,
                )
                if shut:
                    errors.append(
                        f"{where} names closed requirements: {', '.join(shut)}"
                    )
        elif action == _COMPLETE and remaining:
            errors.append("unmet requirements: " + ", ".join(sorted(remaining, key=_id_order)))
        return errors

    def closure_errors(
        self, decision: PlannerDecision, *,
        completed_intent_ids: Mapping[str, tuple[str, ...]],
        blocked_intent_ids: Mapping[str, tuple[str, ...]] = _EMPTY,
    ) -> list[str]:
        """The errors of `decision.requirement_closures` alone (no intent links, no complete
        gate): what may never be recorded, whatever the decision's action."""
        closures = getattr(decision, "requirement_closures", ())
        if not self._catalog:
            return ["this run declares no requirements"] if closures else []
        blocked = {
            rid for rids in blocked_intent_ids.values() for rid in rids if isinstance(rid, str)
        }
        errors, _closed = self._closure_errors(
            closures, set(self.open_ids()), self._known(), completed_intent_ids, blocked,
        )
        return errors

    # ------------------------------------------------------------------ recording

    def apply_decision(self, decision: PlannerDecision) -> None:
        """Record the closures of an accepted decision. A closure that names an unknown or
        already closed requirement means the history does not replay: it raises."""
        pending: dict[str, RequirementClosure] = {}
        for item in getattr(decision, "requirement_closures", ()):
            if not isinstance(item, Mapping) or set(item) != set(CLOSURE_KEYS):
                raise RequirementError("recorded closure has an invalid shape")
            rid = item["id"]
            if rid not in self._known() or rid in self._closures or rid in pending:
                raise RequirementError(f"recorded closure of {rid!r} does not replay")
            pending[rid] = RequirementClosure(
                id=rid, status=item["status"], reports=tuple(item["reports"]),
                reason=item["reason"],
            )
        self._closures.update(pending)

    def restore_from_decisions(self, decisions: Sequence[PlannerDecision]) -> None:
        """Rebuild the closure state from the persisted decisions, in order."""
        self._closures = {}
        for decision in decisions:
            self.apply_decision(decision)

    # ------------------------------------------------------------------ payload views

    def static_payload_view(self) -> list[dict[str, str]]:
        """The run-invariant catalog (prompt prefix)."""
        return [{"id": item.id, "text": item.text} for item in self._catalog]

    def progress_payload_view(self) -> dict[str, dict[str, Any]]:
        """The per-round status of every requirement (prompt suffix).

        A closure shows its status and report IDs only: the closure reason is unscreened
        planner text and stays in `state()`, out of every prompt."""
        return {
            item.id: {
                "status": OPEN_STATUS if item.id not in self._closures
                else self._closures[item.id].status,
                "closure": None if item.id not in self._closures
                else {"reports": list(self._closures[item.id].reports)},
            }
            for item in self._catalog
        }


def _id_order(rid: str) -> tuple[int, str]:
    return (int(rid[1:]) if rid[1:].isdigit() else 0, rid)


def report_links(
    decisions: Sequence[Any], summaries: Sequence[Any], incomplete_work: Sequence[Any],
    round_index: int,
) -> tuple[dict[str, tuple[str, ...]], dict[str, tuple[str, ...]]]:
    """(completed, blocked) intent IDs of a run, each mapped to its linked requirement IDs.

    Completed: a worker report that ended `completed` without a worker error and without
    blocking incomplete work (every reason but the settlement-time `required_work_unfinished`).
    Blocked: an intent of the latest round (`round_index`) with such blocking work; earlier
    blocked work no longer holds a requirement open. The planner and the engine both use this.
    """
    links = {
        intent.id: tuple(intent.requirement_ids)
        for decision in decisions for intent in decision.intents
        if getattr(intent, "requirement_ids", ())
    }
    blocking = [w for w in incomplete_work if w.reason != "required_work_unfinished"]
    incomplete = frozenset(w.intent_id for w in blocking)
    completed = {
        s.intent_id: links[s.intent_id]
        for s in summaries
        if s.intent_id in links
        and str(getattr(s.stop_reason, "value", s.stop_reason)) == "completed"
        and not s.error and s.intent_id not in incomplete
    }
    blocked = {
        w.intent_id: links[w.intent_id]
        for w in blocking
        if w.intent_id in links and w.round_index == round_index
    }
    return completed, blocked


def requirement_tracker(
    requirements: Sequence[str],
) -> NoopRequirementTracker | CatalogRequirementTracker:
    """The tracker of a run: Noop without requirements, a fresh catalog otherwise."""
    texts = normalize_requirement_texts(requirements)
    return CatalogRequirementTracker(texts) if texts else NoopRequirementTracker()
