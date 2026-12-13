"""Compatibility adapter for the intent-lineage-core document protocol (Iteration 50).

The reference is `intent-lineage-core` at `6005402` (`planner_protocol.md`,
`document_questions.py`, `document_decisions.py`, `document_access.py`,
`document_folding.py`, `document_projection.py`, `document_settlement.py`). This module restates
its five contracts on base-harness types, without importing the reference package:

1. Task goal vs identifier (`CoreTaskAssignment`): an intent ID such as `r1t1` or `task_1` is a
   reference, never the goal a worker is asked to reach.
2. Worker proposal vs planner intent (`WorkerProposal`, `ProposalReview`, `ProposalLedger`): a
   worker may only propose. A proposal becomes work only through a planner review that names
   intents the planner itself issued in a `continue` decision.
3. Assigned vs actually accessed resources (`AccessLedger`, `ResourceAccess`): a resource counts
   as read only after a successful read returned its exact assigned content. Evidence may cite
   only read resources, at a verified line, offset and digest.
4. Investigation questions `Q1..Qn` (`InvestigationQuestion`, `QuestionLedger`,
   `QuestionSettlement`): dynamic questions with a criterion, checks, per-question
   evidence-backed answers and a SHA-256 bound settlement. They are a separate layer from the
   fixed operator run requirements `U1..Un` (`base_harness.requirements`): nothing here reads or
   writes `IntentTask.requirement_ids` or a requirement tracker.
5. Budgeted answer projection (`stage_answers`, `restore_answers`, `BudgetedAnswerProjector`):
   folds completed answered rounds of the planner-visible history with Iteration 49's
   `StablePrefixProjector`, keeps the original answers out of band by digest and restores one
   folded round per turn through a verified `recall`.

Every check fails closed with `CoreCompatError` (a `ValueError`); `validate_*` methods instead
return the list of violations, like `CatalogRequirementTracker.validate_decision`. Violation
texts name model-supplied values by position, never by echoing them.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import sqlite3
from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import closing
from dataclasses import asdict, dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any

from base_harness.planner.projection import (
    LedgerProjector,
    StablePrefixProjector,
    canonical_json,
    round_digest,
)
from base_harness.types import IntentTask

__all__ = [
    "ANSWER_REF_KEY",
    "JUDGMENT_STATUSES",
    "PROPOSAL_VERDICTS",
    "AccessLedger",
    "AnswerBudgetError",
    "BudgetedAnswerProjector",
    "CoreCompatError",
    "CoreTaskAssignment",
    "InvestigationQuestion",
    "ProposalLedger",
    "ProposalReview",
    "QuestionAnswer",
    "QuestionEvidence",
    "QuestionJudgment",
    "QuestionLedger",
    "QuestionSettlement",
    "ResourceAccess",
    "WorkerProposal",
    "answer_cards",
    "draft_status",
    "from_intent_task",
    "is_placeholder_goal",
    "restore_answers",
    "stage_answers",
    "to_intent_task",
]


class CoreCompatError(ValueError):
    """A core-compatibility contract was violated. Raised instead of degrading silently."""


class AnswerBudgetError(CoreCompatError):
    """The protected (unfoldable) answer history does not fit the byte budget."""


# --------------------------------------------------------------------------- shared checks

MAX_ID_CHARS = 64
MAX_GOAL_CHARS = 4096
MAX_INSTRUCTIONS_CHARS = 16_384
MAX_TEXT_CHARS = 640  # document_questions.text() default
MAX_CHECK_CHARS = 240
MAX_CHECKS = 5
MAX_QUESTIONS = 12
MAX_EVIDENCE = 8
MAX_FINDING_CHARS = 200_000

_INTENT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
_PROPOSAL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}")
_RESOURCE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}")
_QUESTION_ID = re.compile(r"Q[1-9][0-9]{0,3}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
# The Iteration 50 brief's placeholder pattern, plus document_decisions.meaningful_task's wider
# one (`draft 2`, `#3`, `작업 1`, a bare number).
_PLACEHOLDERS = (
    re.compile(r"(?:task|r\d+t)_?\d+", re.IGNORECASE),
    re.compile(r"(?:task|draft|작업|과제|r[0-9]+t)?[ _#-]*[0-9]+[.)]?", re.IGNORECASE),
)

ACTIONS = ("continue", "complete", "abort")
PROPOSAL_VERDICTS = ("adopt", "reframe", "reject", "defer")
JUDGMENT_STATUSES = ("resolved", "unresolved", "blocked")
QUESTION_STATUSES = ("open", "excluded", *JUDGMENT_STATUSES)


def _require(ok: bool, message: str) -> None:
    if not ok:
        raise CoreCompatError(message)


def _ident(value: Any, name: str, pattern: re.Pattern[str] = _INTENT_ID) -> str:
    _require(
        type(value) is str and pattern.fullmatch(value) is not None,
        f"{name} must be a non-empty alphanumeric identifier ([A-Za-z0-9_-], bounded)",
    )
    return value


def _text(value: Any, name: str, *, limit: int | None, empty: bool = False) -> str:
    _require(type(value) is str, f"{name} must be a string")
    _require(empty or bool(value.strip()), f"{name} must not be blank")
    _require(limit is None or len(value) <= limit, f"{name} exceeds {limit} characters")
    return value


def _str_tuple(owner: Any, attr: str) -> tuple[Any, ...]:
    """Freeze a list-valued field into a tuple in place (frozen dataclass)."""
    value = getattr(owner, attr)
    if type(value) is not tuple:
        _require(isinstance(value, (list, tuple)), f"{attr} must be a tuple")
        value = tuple(value)
        object.__setattr__(owner, attr, value)
    return value


def _unique_ids(values: tuple[Any, ...], name: str, pattern: re.Pattern[str]) -> None:
    for position, value in enumerate(values):
        _ident(value, f"{name}[{position}]", pattern)
    _require(len(set(values)) == len(values), f"{name} holds a duplicate")


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _digest(value: Any) -> str:
    return _sha256_text(canonical_json(value))


def _size(value: Any) -> int:
    """UTF-8 bytes of `value` serialized as the planner request does (projection._size)."""
    return len(json.dumps(value, ensure_ascii=False).encode("utf-8"))


def _q_order(question_id: str) -> int:
    return int(question_id[1:])


# --------------------------------------------------------------------------- axis 1: goal vs ID


def is_placeholder_goal(goal: str, task_id: str = "") -> bool:
    """True when `goal` is an identifier, not a goal: the task's own ID or a bare `task_1`,
    `r1t2`, `draft 3`, `#4` style number."""
    stripped = goal.strip()
    if not stripped or (task_id and stripped.casefold() == task_id.casefold()):
        return True
    return any(p.fullmatch(stripped) for p in _PLACEHOLDERS)


@dataclass(frozen=True, slots=True)
class CoreTaskAssignment:
    """One planner-issued task: `id` is a reference, `goal` the result the worker must reach.

    `question_ids` names investigation questions (`Q<n>`); it is never a requirement link
    (`U<n>`). `manuscript` marks the draft task (`draft_id` in the core protocol).
    """

    id: str
    goal: str
    instructions: str = ""
    assigned_resources: tuple[str, ...] = ()
    question_ids: tuple[str, ...] = ()
    manuscript: bool = False
    depends_on: tuple[str, ...] = ()
    prior_intent_refs: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _ident(self.id, "task id")
        _text(self.goal, "goal", limit=MAX_GOAL_CHARS)
        _require(
            not is_placeholder_goal(self.goal, self.id),
            "goal must state the result to reach, not a task identifier such as task_1 or r1t1",
        )
        _text(self.instructions, "instructions", limit=MAX_INSTRUCTIONS_CHARS, empty=True)
        _require(type(self.manuscript) is bool, "manuscript must be a bool")
        for attr, pattern in (
            ("assigned_resources", _RESOURCE_ID), ("question_ids", _QUESTION_ID),
            ("depends_on", _INTENT_ID), ("prior_intent_refs", _INTENT_ID),
        ):
            _unique_ids(_str_tuple(self, attr), attr, pattern)
        _require(
            self.id not in self.depends_on and self.id not in self.prior_intent_refs,
            "a task cannot depend on or refer to itself",
        )
        _require(
            not self.manuscript or bool(self.question_ids),
            "a manuscript task must answer at least one question",
        )


def to_intent_task(
    assignment: CoreTaskAssignment, *, profile_id: str, tools: Sequence[str] = (),
    max_steps: int = 8, max_tool_calls: int = 8,
) -> IntentTask:
    """The base-harness `IntentTask` of `assignment`. The goal fills both `intent` and `task`
    (the planner parser mirrors one into the other); resources, questions and the manuscript
    flag stay with the adapter. `requirement_ids` is left empty: questions are not `U<n>`."""
    _ident(profile_id, "profile_id")
    tool_names = tuple(tools)
    _unique_ids(tool_names, "tools", _INTENT_ID)
    for name, value in (("max_steps", max_steps), ("max_tool_calls", max_tool_calls)):
        _require(type(value) is int and value >= 0, f"{name} must be a non-negative integer")
    _require(max_steps >= 1, "max_steps must be positive")
    return IntentTask(
        id=assignment.id, intent=assignment.goal, task=assignment.goal,
        instructions=assignment.instructions, tools=tool_names, max_steps=max_steps,
        max_tool_calls=max_tool_calls, profile_id=profile_id,
        depends_on=assignment.depends_on, prior_intent_refs=assignment.prior_intent_refs,
    )


def from_intent_task(
    intent: IntentTask, *, assigned_resources: Sequence[str] = (),
    question_ids: Sequence[str] = (), manuscript: bool = False,
) -> CoreTaskAssignment:
    """The core assignment of a base-harness intent. The goal is `task`, or `intent` when
    `task` is blank; a placeholder goal is rejected like any other assignment."""
    _require(isinstance(intent, IntentTask), "expected an IntentTask")
    goal = intent.task if type(intent.task) is str and intent.task.strip() else intent.intent
    return CoreTaskAssignment(
        id=intent.id, goal=goal, instructions=intent.instructions,
        assigned_resources=tuple(assigned_resources), question_ids=tuple(question_ids),
        manuscript=manuscript, depends_on=tuple(intent.depends_on),
        prior_intent_refs=tuple(intent.prior_intent_refs),
    )


# --------------------------------------------------------------------------- axis 2: proposals


@dataclass(frozen=True, slots=True)
class WorkerProposal:
    """A worker's suggestion. It is data for the planner, never a task: nothing turns it into
    an intent except a planner review naming intents the planner issued."""

    id: str
    origin_intent_id: str
    issue: str
    suggestion: str

    def __post_init__(self) -> None:
        _ident(self.id, "proposal id", _PROPOSAL_ID)
        _ident(self.origin_intent_id, "origin_intent_id")
        _text(self.issue, "issue", limit=MAX_TEXT_CHARS)
        _text(self.suggestion, "suggestion", limit=MAX_TEXT_CHARS)


@dataclass(frozen=True, slots=True)
class ProposalReview:
    proposal_id: str
    verdict: str
    reason: str
    intent_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _ident(self.proposal_id, "proposal_id", _PROPOSAL_ID)
        _require(self.verdict in PROPOSAL_VERDICTS, "unknown proposal verdict")
        _text(self.reason, "reason", limit=MAX_TEXT_CHARS)
        _unique_ids(_str_tuple(self, "intent_ids"), "intent_ids", _INTENT_ID)

    @property
    def binding_ids(self) -> tuple[str, ...]:
        """IDs in the issuing ledger's namespace, before any adapter conversion."""
        return self.intent_ids


_SETTLED_PROPOSAL = {"adopt": "adopted", "reframe": "reframed", "reject": "rejected"}


class ProposalLedger:
    """Worker proposals and their planner reviews. Pending proposals must each be reviewed
    exactly once per decision; `defer` keeps a proposal pending."""

    def __init__(self) -> None:
        self._proposals: dict[str, WorkerProposal] = {}
        self._state: dict[str, dict[str, Any]] = {}

    def submit(self, proposal: WorkerProposal) -> None:
        _require(isinstance(proposal, WorkerProposal), "expected a WorkerProposal")
        _require(proposal.id not in self._proposals, "duplicate proposal id")
        self._proposals[proposal.id] = proposal
        self._state[proposal.id] = {"status": "pending", "intent_ids": (), "reason": ""}

    def proposal(self, proposal_id: str) -> WorkerProposal:
        return self._proposals[proposal_id]

    def status(self, proposal_id: str) -> str:
        return str(self._state[proposal_id]["status"])

    def bound_intents(self, proposal_id: str) -> tuple[str, ...]:
        return tuple(self._state[proposal_id]["intent_ids"])

    def pending(self) -> tuple[WorkerProposal, ...]:
        return tuple(
            p for pid, p in self._proposals.items() if self._state[pid]["status"] == "pending"
        )

    def pending_view(self) -> list[dict[str, str]]:
        """The planner's `pending_proposals` rows (`origin` is what the projector pins)."""
        return [
            {"id": p.id, "origin": p.origin_intent_id, "issue": p.issue,
             "suggestion": p.suggestion}
            for p in self.pending()
        ]

    def _review_plan(
        self, reviews: Sequence[Any], *, action: str, issued_intent_ids: Collection[str],
        replay: bool = False,
    ) -> tuple[list[str], list[ProposalReview]]:
        """Validate the entire batch before committing any transition.

        Replay does not know the historical disclosure screen. Unavailable proposals (screened
        or queued) and bindings to work that did not run cannot settle, but their reviews still
        have to satisfy the shape, uniqueness and action rules.
        """
        if action not in ACTIONS:
            return ["unknown decision action"], []
        if isinstance(issued_intent_ids, (str, bytes)) or not isinstance(
            issued_intent_ids, Collection,
        ):
            return ["issued_intent_ids must be a collection of intent IDs"], []
        errors: list[str] = []
        transitions: list[ProposalReview] = []
        pending = {p.id for p in self.pending()}
        issued = set(issued_intent_ids)
        seen: set[str] = set()
        for position, review in enumerate(reviews):
            where = f"reviews[{position}]"
            if not isinstance(review, ProposalReview):
                errors.append(f"{where} is not a ProposalReview")
                continue
            pid = review.proposal_id
            if pid in seen:
                errors.append(f"{where} reviews a proposal a second time")
                continue
            seen.add(pid)
            linked = review.verdict in ("adopt", "reframe")
            if linked and not review.intent_ids:
                errors.append(f"{where}: {review.verdict} must name the intents it became")
            elif not linked and review.intent_ids:
                errors.append(f"{where}: {review.verdict} must not name intents")
            elif linked and action != "continue":
                errors.append(f"{where}: {review.verdict} is only allowed on continue")
            elif review.verdict == "defer" and action == "complete":
                errors.append(f"{where}: defer is not allowed on complete")
            elif pid not in pending:
                if not replay or pid in self._proposals:
                    errors.append(f"{where} names an unknown or already settled proposal")
            elif not issued.issuperset(review.intent_ids):
                if not replay:
                    errors.append(f"{where}: intent_ids must name intents issued in this decision")
            else:
                transitions.append(review)
        if not replay:
            for pid in sorted(pending - seen):
                errors.append(f"pending proposal {pid} has no review")
        return errors, transitions

    def validate_reviews(
        self, reviews: Sequence[Any], *, action: str, issued_intent_ids: Collection[str],
    ) -> list[str]:
        """Empty means the reviews may be applied to the current pending set."""
        errors, _ = self._review_plan(reviews, action=action, issued_intent_ids=issued_intent_ids)
        return errors

    def apply_reviews(
        self, reviews: Sequence[ProposalReview], *, action: str,
        issued_intent_ids: Collection[str] = (),
    ) -> None:
        """Record a live decision atomically after validating every pending proposal."""
        self._apply_reviews(reviews, action=action, issued_intent_ids=issued_intent_ids,
                            replay=False)

    def _apply_reviews(
        self, reviews: Sequence[ProposalReview], *, action: str,
        issued_intent_ids: Collection[str], replay: bool,
    ) -> None:
        errors, transitions = self._review_plan(
            reviews, action=action, issued_intent_ids=issued_intent_ids, replay=replay,
        )
        _require(not errors, "invalid proposal reviews: " + "; ".join(errors))
        for review in transitions:
            self._state[review.proposal_id] = {
                "status": _SETTLED_PROPOSAL.get(review.verdict, "pending"),
                "intent_ids": review.binding_ids,
                "reason": review.reason,
            }


# --------------------------------------------------------------------------- axis 3: access


@dataclass(frozen=True, slots=True)
class QuestionEvidence:
    """A cited line. `offset` is the character offset of the line in the resource text and
    `sha256` the digest of the whole resource text (document_questions.locate)."""

    source: str
    line: int
    quote: str
    offset: int
    sha256: str

    def __post_init__(self) -> None:
        _ident(self.source, "evidence source", _RESOURCE_ID)
        _require(type(self.line) is int and self.line >= 1, "evidence line must be >= 1")
        _text(self.quote, "evidence quote", limit=None)
        _require(type(self.offset) is int and self.offset >= 0, "evidence offset must be >= 0")
        _require(
            type(self.sha256) is str and _SHA256.fullmatch(self.sha256) is not None,
            "evidence sha256 must be a lowercase hex SHA-256 digest",
        )


@dataclass(frozen=True, slots=True)
class ResourceAccess:
    """One read attempt. `accessed` is true only for a successful read that returned the exact
    assigned content; `sha256` is then that content's digest, otherwise empty."""

    resource_id: str
    tool_name: str
    ok: bool
    accessed: bool
    sha256: str = ""
    reason: str = ""


class AccessLedger:
    """One assignment's reads. Ownerless ledgers support standalone document inspection."""

    def __init__(
        self, assigned: Mapping[str, str], *, reader_tools: Collection[str] | None = None,
        run_id: str | None = None, intent_id: str | None = None,
    ) -> None:
        if run_id is not None or intent_id is not None:
            _ident(run_id, "run_id", _RESOURCE_ID)
            _ident(intent_id, "intent_id")
        self._run_id = run_id
        self._intent_id = intent_id
        _require(isinstance(assigned, Mapping), "assigned must map resource IDs to text")
        copied: dict[str, str] = {}
        for key, value in assigned.items():
            _ident(key, "assigned resource id", _RESOURCE_ID)
            _require(type(value) is str, "assigned resource content must be text")
            copied[key] = value
        self._assigned = MappingProxyType(copied)
        self._digests = {k: _sha256_text(v) for k, v in copied.items()}
        self._reader_tools = None if reader_tools is None else frozenset(reader_tools)
        self._accessed: dict[str, str] = {}
        self._log: list[ResourceAccess] = []

    @property
    def run_id(self) -> str | None:
        return self._run_id

    @property
    def intent_id(self) -> str | None:
        return self._intent_id

    def verify_answer(self, answer: QuestionAnswer, *, run_id: str | None) -> None:
        _require(
            run_id is not None and self.run_id == run_id and self.intent_id == answer.intent_id,
            "access ledger owner does not match the answering run and intent",
        )
        self.verify_evidence_access(answer.evidence)

    @property
    def assigned(self) -> Mapping[str, str]:
        return self._assigned

    @property
    def accessed(self) -> Mapping[str, str]:
        """Resource ID -> SHA-256 of the content the worker actually received."""
        return MappingProxyType(dict(self._accessed))

    @property
    def log(self) -> tuple[ResourceAccess, ...]:
        return tuple(self._log)

    def record_access(
        self, resource_id: str, *, tool_name: str, ok: bool, returned_content: str | None = None,
    ) -> ResourceAccess:
        reason = ""
        if type(ok) is not bool or not ok:
            reason = "read failed"
        elif type(resource_id) is not str or resource_id not in self._assigned:
            reason = "resource not assigned"
        elif self._reader_tools is not None and tool_name not in self._reader_tools:
            reason = "tool is not a reader"
        elif type(returned_content) is not str:
            reason = "no content returned"
        elif returned_content != self._assigned[resource_id]:
            reason = "returned content differs from the assigned resource"
        accessed = not reason
        record = ResourceAccess(
            resource_id=resource_id if type(resource_id) is str else "",
            tool_name=tool_name if type(tool_name) is str else "",
            ok=ok is True, accessed=accessed,
            sha256=self._digests[resource_id] if accessed else "", reason=reason,
        )
        if accessed:
            self._accessed[resource_id] = record.sha256
        self._log.append(record)
        return record

    def locate(self, source: str, line: int) -> QuestionEvidence:
        """Evidence for `line` of a read resource, built from the assigned text."""
        _require(source in self._accessed, "evidence must cite a resource that was read")
        body = self._assigned[source]
        lines = body.splitlines(keepends=True)
        _require(type(line) is int and 1 <= line <= len(lines), "evidence line out of range")
        return QuestionEvidence(
            source=source, line=line, quote=body.splitlines()[line - 1],
            offset=sum(map(len, lines[: line - 1])), sha256=self._digests[source],
        )

    def verify_evidence_access(self, evidence: Sequence[QuestionEvidence]) -> None:
        """Fail closed unless every item cites a read resource at a matching line, quote,
        offset and digest."""
        _require(isinstance(evidence, (list, tuple)), "evidence must be a sequence")
        for position, item in enumerate(evidence):
            where = f"evidence[{position}]"
            _require(isinstance(item, QuestionEvidence), f"{where} is not QuestionEvidence")
            _require(item.source in self._assigned, f"{where} cites an unassigned resource")
            _require(
                item.source in self._accessed,
                f"{where} cites an assigned resource that was never successfully read",
            )
            body = self._assigned[item.source]
            _require(
                self._accessed[item.source] == self._digests[item.source] == item.sha256,
                f"{where} digest does not match the resource that was read",
            )
            lines = body.splitlines(keepends=True)
            _require(1 <= item.line <= len(lines), f"{where} line outside the resource")
            quote = body.splitlines()[item.line - 1]
            _require(bool(quote.strip()), f"{where} cites an empty line")
            _require(item.quote == quote, f"{where} quote differs from the cited line")
            _require(
                item.offset == sum(map(len, lines[: item.line - 1])),
                f"{where} offset does not match the cited line",
            )


# --------------------------------------------------------------------------- axis 4: questions


@dataclass(frozen=True, slots=True)
class InvestigationQuestion:
    """A dynamic investigation question `Q<n>`. Not a run requirement (`U<n>`)."""

    id: str
    ask: str
    criterion: str
    origins: tuple[str, ...] = ()
    checks: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _ident(self.id, "question id", _QUESTION_ID)
        _text(self.ask, "ask", limit=MAX_GOAL_CHARS)
        _text(self.criterion, "criterion", limit=MAX_TEXT_CHARS)
        _unique_ids(_str_tuple(self, "origins"), "origins", _PROPOSAL_ID)
        checks = _str_tuple(self, "checks")
        _require(len(checks) <= MAX_CHECKS, f"at most {MAX_CHECKS} checks")
        for position, check in enumerate(checks):
            _text(check, f"checks[{position}]", limit=MAX_CHECK_CHARS)
        _require(len(set(checks)) == len(checks), "duplicate check")


@dataclass(frozen=True, slots=True)
class QuestionAnswer:
    """One task's answer to one question: a finding with verified evidence, or no evidence
    and an explicit `gap` or `blocked_by`."""

    question_id: str
    intent_id: str
    round_index: int
    finding: str
    evidence: tuple[QuestionEvidence, ...]
    gap: str = ""
    blocked_by: str = ""

    def __post_init__(self) -> None:
        _ident(self.question_id, "question_id", _QUESTION_ID)
        _ident(self.intent_id, "intent_id")
        _require(
            type(self.round_index) is int and self.round_index >= 1, "round_index must be >= 1",
        )
        _text(self.finding, "finding", limit=MAX_FINDING_CHARS, empty=True)
        _text(self.gap, "gap", limit=MAX_TEXT_CHARS, empty=True)
        _text(self.blocked_by, "blocked_by", limit=MAX_TEXT_CHARS, empty=True)
        evidence = _str_tuple(self, "evidence")
        _require(len(evidence) <= MAX_EVIDENCE, f"at most {MAX_EVIDENCE} evidence items")
        _require(
            all(isinstance(e, QuestionEvidence) for e in evidence), "evidence items must be typed",
        )
        _require(
            bool(evidence and self.finding.strip())
            or (not evidence and bool(self.gap.strip() or self.blocked_by.strip())),
            "answer requires a finding with evidence or an explicit gap/blocked_by",
        )

    @property
    def eligible(self) -> bool:
        """May resolve its question: verified evidence, no gap, not blocked."""
        return bool(self.evidence) and not self.gap.strip() and not self.blocked_by.strip()

    @property
    def status(self) -> str:
        """document_decisions.project_turn's per-answer eligibility label."""
        if self.blocked_by.strip():
            return "blocked"
        if self.gap.strip():
            return "unresolved_gap"
        if not self.evidence:
            return "no_verified_source"
        return "eligible"


@dataclass(frozen=True, slots=True)
class QuestionJudgment:
    question_id: str
    status: str
    by: str
    reason: str

    def __post_init__(self) -> None:
        _ident(self.question_id, "question_id", _QUESTION_ID)
        _require(self.status in JUDGMENT_STATUSES, "unknown judgment status")
        _text(self.reason, "judgment reason", limit=MAX_TEXT_CHARS)
        if self.status == "resolved":
            _ident(self.by, "judgment by")
        else:
            _require(self.by == "", "only a resolved judgment cites by")


@dataclass(frozen=True, slots=True)
class QuestionSettlement:
    """The settlement record of one `complete`. The digests bind the selected report's
    answers, the active questions, the cited evidence and the judgments."""

    report_id: str
    passed: bool
    errors: tuple[str, ...]
    report_sha256: str
    questions_sha256: str
    evidence_sha256: str
    judgments_sha256: str

    def to_record(self) -> dict[str, Any]:
        return {**asdict(self), "errors": list(self.errors)}


def draft_status(answers: Iterable[QuestionAnswer]) -> str:
    """Worst status of a task's answers, in the order blocked, gap, unsourced, eligible."""
    order = ("blocked", "unresolved_gap", "no_verified_source", "eligible")
    statuses = [a.status for a in answers]
    if not statuses:
        return "no_visible_answer"
    return min(statuses, key=order.index)


_RECORD_VERSION = 1
_TABLE = "core_question_records"
_META = "core_question_meta"


class QuestionLedger:
    """Questions `Q1..Qn`, their verified answers and planner judgments.

    State changes only through `open_question`, `record_answer` (verified against the task's
    `AccessLedger`), `exclude` and `apply_judgments`; `to_records`/`from_records` and the
    SQLite pair rebuild the same state.
    """

    def __init__(self, *, run_id: str | None = None) -> None:
        self._run_id = None if run_id is None else _ident(run_id, "run_id", _RESOURCE_ID)
        self._access_verified = True
        self._questions: dict[str, InvestigationQuestion] = {}
        self._status: dict[str, dict[str, str]] = {}
        self._answers: dict[tuple[str, str], QuestionAnswer] = {}

    @property
    def run_id(self) -> str | None:
        return self._run_id

    @property
    def access_verified(self) -> bool:
        """False for a structural restore without the answering tasks' read ledgers."""
        return self._access_verified

    # -------------------------------------------------------------- questions

    def open_question(self, question: InvestigationQuestion) -> None:
        _require(isinstance(question, InvestigationQuestion), "expected an InvestigationQuestion")
        _require(len(self._questions) < MAX_QUESTIONS, f"at most {MAX_QUESTIONS} questions")
        _require(
            question.id == f"Q{len(self._questions) + 1}",
            "questions open in order Q1, Q2, ...",
        )
        _require(question.id != "Q1" or not question.origins, "Q1 is the objective question")
        self._questions[question.id] = question
        self._status[question.id] = {"status": "open", "by": "", "reason": ""}

    def exclude(self, question_id: str, reason: str) -> None:
        _require(question_id in self._questions, "unknown question")
        _require(
            bool(self._questions[question_id].origins),
            "cannot exclude a required objective question",
        )
        _text(reason, "reason", limit=MAX_TEXT_CHARS)
        self._status[question_id] = {"status": "excluded", "by": "", "reason": reason}

    def questions(self) -> tuple[InvestigationQuestion, ...]:
        return tuple(self._questions.values())

    def status(self, question_id: str) -> Mapping[str, str]:
        return MappingProxyType(dict(self._status[question_id]))

    def active_ids(self) -> tuple[str, ...]:
        return tuple(q for q in self._questions if self._status[q]["status"] != "excluded")

    # -------------------------------------------------------------- answers

    def record_answer(self, answer: QuestionAnswer, *, access: AccessLedger) -> None:
        """Record `answer` after verifying its evidence against the answering task's reads."""
        _require(isinstance(answer, QuestionAnswer), "expected a QuestionAnswer")
        _require(isinstance(access, AccessLedger), "expected the task's AccessLedger")
        _require(answer.question_id in self._questions, "answer to an unknown question")
        _require(
            self._status[answer.question_id]["status"] != "excluded",
            "answer to an excluded question",
        )
        key = (answer.question_id, answer.intent_id)
        _require(key not in self._answers, "duplicate answer of one task to one question")
        access.verify_answer(answer, run_id=self.run_id)
        self._require_consistent_evidence(answer.evidence)
        self._answers[key] = answer

    def _require_consistent_evidence(self, evidence: Sequence[QuestionEvidence]) -> None:
        """One content per source ID across the whole ledger: every recorded citation of a
        source carries one digest, and every cited line one quote and offset. Two tasks that
        received different texts under the same ID cannot both be recorded (the reload
        check in `from_records` is the same rule, so a saved ledger always reloads)."""
        digests: dict[str, str] = {}
        lines: dict[tuple[str, int], tuple[str, int]] = {}
        for item in (e for a in self._answers.values() for e in a.evidence):
            digests.setdefault(item.source, item.sha256)
            lines.setdefault((item.source, item.line), (item.quote, item.offset))
        for item in evidence:
            _require(
                digests.setdefault(item.source, item.sha256) == item.sha256,
                "evidence disagrees with a recorded source digest",
            )
            _require(
                lines.setdefault((item.source, item.line), (item.quote, item.offset))
                == (item.quote, item.offset),
                "evidence disagrees with a recorded cited line",
            )

    def answers(self) -> tuple[QuestionAnswer, ...]:
        return tuple(self._answers.values())

    def answer(self, question_id: str, intent_id: str) -> QuestionAnswer | None:
        return self._answers.get((question_id, intent_id))

    def eligible_answers(self) -> dict[str, tuple[str, ...]]:
        """Question ID -> intent IDs whose answer to it may resolve it."""
        out: dict[str, tuple[str, ...]] = {q: () for q in self.active_ids()}
        for (q, intent), answer in self._answers.items():
            if q in out and answer.eligible:
                out[q] = (*out[q], intent)
        return out

    def drafts(self) -> tuple[str, ...]:
        """Tasks that answered every active question (any eligibility), in answer order."""
        active = set(self.active_ids())
        by_intent: dict[str, set[str]] = {}
        for q, intent in self._answers:
            by_intent.setdefault(intent, set()).add(q)
        return tuple(i for i, qs in by_intent.items() if active and active <= qs)

    def draft_eligibility(self) -> dict[str, str]:
        return {
            intent: draft_status(
                a for (q, i), a in self._answers.items() if i == intent and q in self.active_ids()
            )
            for intent in self.drafts()
        }

    def eligible_drafts(self) -> tuple[str, ...]:
        return tuple(i for i, s in self.draft_eligibility().items() if s == "eligible")

    # -------------------------------------------------------------- judgments

    def validate_judgments(
        self, judgments: Sequence[Any], *, action: str, report_id: str = "",
    ) -> list[str]:
        """Every violation of `judgments` for a decision with `action`. On `complete` every
        active question needs a `resolved` judgment citing an eligible answer of `report_id`."""
        if action not in ACTIONS:
            return ["unknown decision action"]
        errors: list[str] = []
        judged: dict[str, QuestionJudgment] = {}
        for position, item in enumerate(judgments):
            where = f"judgments[{position}]"
            if not isinstance(item, QuestionJudgment):
                errors.append(f"{where} is not a QuestionJudgment")
                continue
            if item.question_id not in self._questions:
                errors.append(f"{where} judges an unknown question")
                continue
            if item.question_id in judged:
                errors.append(f"{where} judges {item.question_id} a second time")
                continue
            judged[item.question_id] = item
            if self._status[item.question_id]["status"] == "excluded":
                errors.append(f"{where} judges excluded question {item.question_id}")
            elif item.status == "resolved":
                answer = self._answers.get((item.question_id, item.by))
                if answer is None:
                    errors.append(f"{where}: by must name an answer to {item.question_id}")
                elif not answer.eligible:
                    errors.append(
                        f"{where}: the cited answer to {item.question_id} is {answer.status}"
                        " and cannot resolve it",
                    )
        if action == "complete":
            if not report_id:
                errors.append("complete requires report_id")
            if not self.active_ids():
                errors.append("complete requires at least one active question")
            for q in self.active_ids():
                item = judged.get(q)
                if item is None or item.status != "resolved":
                    errors.append(f"complete requires a resolved judgment of {q}")
                elif report_id and item.by != report_id:
                    errors.append(f"{q} must be resolved by the selected report")
        return errors

    def apply_judgments(
        self, judgments: Sequence[QuestionJudgment], *, action: str, report_id: str = "",
    ) -> None:
        errors = self.validate_judgments(judgments, action=action, report_id=report_id)
        _require(not errors, "invalid judgments: " + "; ".join(errors))
        for item in judgments:
            self._status[item.question_id] = {
                "status": item.status, "by": item.by, "reason": item.reason,
            }

    def settle(
        self, judgments: Sequence[QuestionJudgment], *, report_id: str,
    ) -> QuestionSettlement:
        """The deterministic settlement of a `complete` selecting `report_id`. Pure: the
        ledger is not changed. `passed` is false whenever a judgment check fails."""
        errors = self.validate_judgments(judgments, action="complete", report_id=report_id)
        active = self.active_ids()
        report = [
            asdict(a) for q in active if (a := self._answers.get((q, report_id))) is not None
        ]
        cited = [
            asdict(e)
            for j in sorted(
                (j for j in judgments if isinstance(j, QuestionJudgment)),
                key=lambda j: _q_order(j.question_id),
            )
            if j.status == "resolved" and (a := self._answers.get((j.question_id, j.by)))
            for e in a.evidence
        ]
        ordered = sorted(
            (asdict(j) for j in judgments if isinstance(j, QuestionJudgment)),
            key=lambda j: (_q_order(j["question_id"]), canonical_json(j)),
        )
        return QuestionSettlement(
            report_id=report_id, passed=not errors, errors=tuple(errors),
            report_sha256=_digest(report),
            questions_sha256=_digest([asdict(self._questions[q]) for q in active]),
            evidence_sha256=_digest(cited),
            judgments_sha256=_digest(ordered),
        )

    # -------------------------------------------------------------- planner view

    def history_packets(self) -> list[dict[str, Any]]:
        """Planner-visible round packets of the recorded answers (core `question_view`
        history shape). Sources are `source:line` locators; offsets and digests stay here."""
        rounds: dict[int, dict[str, dict[str, Any]]] = {}
        for answer in self._answers.values():
            task = rounds.setdefault(answer.round_index, {}).setdefault(
                answer.intent_id, {"id": answer.intent_id, "stop": "completed", "answers": {}},
            )
            row: dict[str, Any] = {
                "finding": answer.finding,
                "sources": list(dict.fromkeys(f"{e.source}:{e.line}" for e in answer.evidence)),
            }
            if answer.gap:
                row["gap"] = answer.gap
            if answer.blocked_by:
                row["blocked_by"] = answer.blocked_by
            task["answers"][answer.question_id] = row
        return [
            {"round": rnd, "intents": list(rounds[rnd].values())} for rnd in sorted(rounds)
        ]

    def planner_view(self, *, round_index: int, pending_proposals: Sequence[Mapping[str, Any]] = (),
                     ) -> dict[str, Any]:
        return {
            "round_index": round_index,
            "question_ledger": {q: dict(self._status[q]) for q in self._questions},
            "drafts": list(self.eligible_drafts()),
            "pending_proposals": [dict(p) for p in pending_proposals],
        }

    # -------------------------------------------------------------- persistence

    def to_records(self) -> dict[str, Any]:
        """JSON-native records (lists, not tuples): what a store writes and reads back."""
        records = {
            "version": _RECORD_VERSION,
            "questions": [asdict(q) for q in self._questions.values()],
            "status": {q: dict(s) for q, s in self._status.items()},
            "answers": [asdict(a) for a in self._answers.values()],
        }
        loaded: dict[str, Any] = json.loads(json.dumps(records, ensure_ascii=False))
        return loaded

    @classmethod
    def from_records(
        cls, records: Mapping[str, Any], *, access: Mapping[str, AccessLedger] | None = None,
        run_id: str | None = None,
    ) -> QuestionLedger:
        """Rebuild a ledger, re-validating every record as if it were new.

        Questions reopen in order through `open_question`; every answer and evidence item is
        rebuilt through its validating constructor; evidence must agree across answers (one
        digest per source, one quote and offset per cited line); every status row must be one
        the ledger itself could have produced (an excluded question has origins, a resolved
        one cites an eligible answer, only resolved cites `by`). When `access` (intent ID ->
        that task's `AccessLedger`) is given, every answer's evidence is verified against it
        again. Supply the trusted run ID separately because v1 records do not contain it.
        Any violation raises `CoreCompatError`.
        """
        _require(isinstance(records, Mapping), "records must be a mapping")
        _require(records.get("version") == _RECORD_VERSION, "unknown question record version")
        _require(
            set(records) == {"version", "questions", "status", "answers"},
            "unexpected question record fields",
        )
        _require(access is None or isinstance(access, Mapping), "access must be a mapping")

        def listed(value: Any, name: str) -> list[Any]:
            _require(type(value) is list, f"{name} must be a list")
            return value

        def row_of(value: Any, fields: set[str], name: str) -> Mapping[str, Any]:
            _require(isinstance(value, Mapping) and set(value) == fields, f"invalid {name} record")
            return value

        ledger = cls(run_id=run_id)
        ledger._access_verified = access is not None
        try:
            for raw in listed(records["questions"], "questions"):
                row = row_of(raw, {"id", "ask", "criterion", "origins", "checks"}, "question")
                ledger.open_question(InvestigationQuestion(**{
                    **row, "origins": tuple(listed(row["origins"], "origins")),
                    "checks": tuple(listed(row["checks"], "checks")),
                }))
            for raw in listed(records["answers"], "answers"):
                row = row_of(raw, {
                    "question_id", "intent_id", "round_index", "finding", "evidence", "gap",
                    "blocked_by",
                }, "answer")
                evidence = tuple(
                    QuestionEvidence(**row_of(
                        e, {"source", "line", "quote", "offset", "sha256"}, "evidence",
                    ))
                    for e in listed(row["evidence"], "evidence")
                )
                answer = QuestionAnswer(**{**row, "evidence": evidence})
                _require(answer.question_id in ledger._questions, "answer to unknown question")
                key = (answer.question_id, answer.intent_id)
                _require(key not in ledger._answers, "duplicate answer record")
                ledger._require_consistent_evidence(evidence)
                if access is not None:
                    task_access = access.get(answer.intent_id)
                    _require(
                        isinstance(task_access, AccessLedger),
                        "no access ledger for a restored answer",
                    )
                    assert task_access is not None
                    task_access.verify_answer(answer, run_id=ledger.run_id)
                ledger._answers[key] = answer
            status = records["status"]
            _require(
                isinstance(status, Mapping) and set(status) == set(ledger._questions),
                "status records do not match the questions",
            )
            for q, raw in status.items():
                row = row_of(raw, {"status", "by", "reason"}, "question status")
                state, by, reason = row["status"], row["by"], row["reason"]
                _require(
                    state in QUESTION_STATUSES and type(by) is str and type(reason) is str,
                    "invalid question status record",
                )
                if state == "open":
                    _require(by == "" and reason == "", "an open question has no judgment")
                else:
                    _text(reason, "status reason", limit=MAX_TEXT_CHARS)
                if state == "excluded":
                    _require(
                        bool(ledger._questions[q].origins) and by == "",
                        "cannot exclude a required objective question",
                    )
                if state == "resolved":
                    answer = ledger._answers.get((q, by))
                    _require(
                        answer is not None and answer.eligible,
                        "resolved without eligible answer",
                    )
                elif state != "open":
                    _require(by == "", "only a resolved judgment cites by")
                ledger._status[q] = {"status": state, "by": by, "reason": reason}
        except (KeyError, TypeError) as exc:
            raise CoreCompatError("malformed question records") from exc
        return ledger

    def save_sqlite(self, path: str | Path) -> str:
        """Write the records and their digest to `path` in one transaction (replacing any
        earlier save). Returns the records digest."""
        records = self.to_records()
        rows = [("questions", canonical_json(records["questions"])),
                ("status", canonical_json(records["status"])),
                ("answers", canonical_json(records["answers"]))]
        digest = _digest(records)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute(
                f"CREATE TABLE IF NOT EXISTS {_TABLE}(kind TEXT PRIMARY KEY, body TEXT NOT NULL)"
            )
            db.execute(
                f"CREATE TABLE IF NOT EXISTS {_META}(key TEXT PRIMARY KEY, value TEXT NOT NULL)"
            )
            db.execute(f"DELETE FROM {_TABLE}")
            db.execute(f"DELETE FROM {_META}")
            db.executemany(f"INSERT INTO {_TABLE}(kind, body) VALUES (?, ?)", rows)
            db.executemany(
                f"INSERT INTO {_META}(key, value) VALUES (?, ?)",
                [("version", str(_RECORD_VERSION)), ("records_sha256", digest)],
            )
            if self.run_id is not None:
                # Keep v1 answer records and their public digest byte-for-byte compatible.
                db.executemany(
                    f"INSERT INTO {_META}(key, value) VALUES (?, ?)",
                    [("run_id", self.run_id), ("run_sha256", _digest([self.run_id, digest]))],
                )
        return digest

    @classmethod
    def load_sqlite(
        cls, path: str | Path, *, access: Mapping[str, AccessLedger] | None = None,
        run_id: str | None = None,
    ) -> QuestionLedger:
        """Open `path` read-only and rebuild the ledger through `from_records`, failing closed
        on a digest mismatch. The digest is unkeyed (it detects corruption, not a forger who
        rewrites it), so the records are fully re-validated as well."""
        uri = f"{Path(path).resolve().as_uri()}?mode=ro"
        try:
            with closing(sqlite3.connect(uri, uri=True)) as db:
                body = dict(db.execute(f"SELECT kind, body FROM {_TABLE}").fetchall())
                meta = dict(db.execute(f"SELECT key, value FROM {_META}").fetchall())
        except sqlite3.Error as exc:
            raise CoreCompatError("question ledger database is unreadable") from exc
        _require(set(body) == {"questions", "status", "answers"}, "question records incomplete")
        _require(meta.get("version") == str(_RECORD_VERSION), "unknown question record version")
        try:
            records = {"version": _RECORD_VERSION, **{k: json.loads(v) for k, v in body.items()}}
        except ValueError as exc:
            raise CoreCompatError("question records are not JSON") from exc
        _require(meta.get("records_sha256") == _digest(records), "question records digest mismatch")
        if "run_id" in meta or "run_sha256" in meta:
            saved_run = meta.get("run_id")
            _require(
                saved_run is not None
                and meta.get("run_sha256") == _digest([saved_run, meta["records_sha256"]]),
                "question ledger run digest mismatch",
            )
            _require(run_id is None or run_id == saved_run, "question ledger owner mismatch")
            run_id = saved_run
        return cls.from_records(records, access=access, run_id=run_id)


# --------------------------------------------------------------------------- axis 5: projection

ANSWER_REF_KEY = "answer_sha256"
FOLDED_ANSWERS_KEY = "folded_answers"
RECALLED_ANSWERS_KEY = "recalled_answers"
_FOLD_NOTE = (
    "Completed answer findings of this round are stored out of band and bound by sha256."
    " Omitted is not the same as not performed: do not repeat the same work only because the"
    " text is not shown."
)


def _intents(packet: Mapping[str, Any]) -> Iterator[Mapping[str, Any]]:
    tasks = packet.get("intents", [])
    _require(isinstance(tasks, list), "packet intents must be a list")
    for task in tasks:
        _require(isinstance(task, Mapping), "packet intent must be an object")
        yield task


def _answers_of(task: Mapping[str, Any]) -> Mapping[str, Any]:
    answers = task.get("answers", {})
    _require(
        isinstance(answers, Mapping) and all(isinstance(a, Mapping) for a in answers.values()),
        "answers must map question IDs to objects",
    )
    return answers


def _unaliased(question_packets: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """A JSON round-trip copy of the packets. Unlike `copy.deepcopy`, which keeps shared
    references shared, every task and answer gets its own fresh dict, so a write into one
    answer can never change another one. Non-JSON packets fail closed."""
    _require(
        isinstance(question_packets, (list, tuple))
        and all(isinstance(p, Mapping) for p in question_packets),
        "packets must be a list of objects",
    )
    try:
        out = json.loads(json.dumps([dict(p) for p in question_packets], ensure_ascii=False))
    except (TypeError, ValueError) as exc:
        raise CoreCompatError("packets must be JSON values") from exc
    return out  # type: ignore[no-any-return]


def stage_answers(
    question_packets: Sequence[Mapping[str, Any]], *, min_bytes: int = 0,
) -> tuple[list[dict[str, Any]], dict[tuple[int, str, str, str], str]]:
    """Un-aliased copies of the packets with every finding longer than `min_bytes` replaced
    by `{"answer_sha256": digest}`, and the out-of-band store that `restore_answers` needs.
    The input packets are not mutated."""
    _require(type(min_bytes) is int and min_bytes >= 0, "min_bytes must be >= 0")
    staged: dict[tuple[int, str, str, str], str] = {}
    out = _unaliased(question_packets)
    for packet in out:
        rnd = packet.get("round")
        _require(type(rnd) is int, "packet round must be an integer")
        for task in _intents(packet):
            for q, answer in _answers_of(task).items():
                value = answer.get("finding")
                if type(value) is str and value and len(value.encode("utf-8")) > min_bytes:
                    digest = _sha256_text(value)
                    key = (rnd, str(task.get("id")), q, digest)
                    _require(key not in staged, "two answers share one staging key")
                    staged[key] = value
                    answer["finding"] = {ANSWER_REF_KEY: digest}  # type: ignore[index]
    return out, staged


def restore_answers(
    question_packets: Sequence[Mapping[str, Any]],
    staged: Mapping[tuple[int, str, str, str], str],
) -> list[dict[str, Any]]:
    """Un-aliased copies of the packets with every staged reference restored.

    Two phases: every `(round, intent, question, answer_sha256)` reference is validated
    against `staged` before any text is written. Every entry of `staged` must be consumed
    exactly once by its own reference: fails closed on a missing entry, a malformed or
    repeated reference, a digest mismatch, and a staged entry whose reference was deleted or
    replaced inline. The input packets are not mutated."""
    _require(isinstance(staged, Mapping), "staged must be the store from stage_answers")
    out = _unaliased(question_packets)
    writes: list[tuple[dict[str, Any], str]] = []
    consumed: set[tuple[Any, ...]] = set()
    for packet in out:
        rnd = packet.get("round")
        _require(type(rnd) is int, "packet round must be an integer")
        for task in _intents(packet):
            for q, answer in _answers_of(task).items():
                ref = answer.get("finding")
                if not isinstance(ref, Mapping):
                    continue
                digest = ref.get(ANSWER_REF_KEY)
                _require(
                    set(ref) == {ANSWER_REF_KEY} and type(digest) is str,
                    "malformed staged answer reference",
                )
                key = (rnd, str(task.get("id")), q, digest)
                _require(key not in consumed, "staged answer reference repeated")
                value = staged.get(key)  # type: ignore[call-overload]
                _require(
                    type(value) is str and _sha256_text(value) == digest,
                    "missing or mismatched staged answer",
                )
                consumed.add(key)
                writes.append((answer, value))  # type: ignore[arg-type]
    _require(
        consumed == set(staged),
        "a staged answer reference was deleted or replaced inline",
    )
    for answer, value in writes:
        answer["finding"] = value
    return out


def answer_cards(packet: Mapping[str, Any]) -> Iterator[dict[str, Any]]:
    """Ledger cards of a packet's planner-visible answers (document_folding.answer_cards).

    `shareable` applies only to these answer copies; private engine records, detail text and
    tool history are never read. A task without any finding yields no card."""
    rnd = packet.get("round")
    _require(type(rnd) is int, "packet round must be an integer")
    for task in _intents(packet):
        answers = _answers_of(task)
        if not any(type(a.get("finding")) is str and a.get("finding") for a in answers.values()):
            continue
        yield {
            "id": task.get("id"),
            "round": rnd,
            "profile": "document",
            "subject": ",".join(answers),
            "end": task.get("stop", ""),
            "clean": task.get("stop") == "completed" and all(
                a.get("sources") and not a.get("gap") and not a.get("blocked_by")
                for a in answers.values()
            ),
            "vis": "shareable",
            "skip": "",
            "outcomes": [],
            "answers": copy.deepcopy(dict(answers)),
        }


def _without_findings(packet: Mapping[str, Any], marker: Mapping[str, Any]) -> dict[str, Any]:
    reduced = copy.deepcopy(dict(packet))
    for task in reduced.get("intents", ()):
        for answer in task.get("answers", {}).values():
            if answer.get("finding"):
                del answer["finding"]
    reduced[FOLDED_ANSWERS_KEY] = {
        "round": marker["folded_round"], "sha256": marker["sha256"], "note": _FOLD_NOTE,
    }
    return reduced


@dataclass
class _Turn:
    round_index: int
    projected: dict[str, Any]  # the native projector's view of this turn's cards
    output_sha256: str  # digest of the history `project` returned
    packet_sha256: dict[int, str]  # full-packet digest of every input round
    originals: dict[int, dict[str, Any]] = field(default_factory=dict)
    recalled: bool = False


class BudgetedAnswerProjector:
    """Fold completed answered rounds of the planner history under a byte budget.

    The folding decision is `StablePrefixProjector`'s (default: protect the newest round, as
    in the core reference): only rounds whose answer cards are all clean and unpinned fold, a
    folded round stays folded with the same marker bytes, and the full answers are kept out of
    band, restorable once per turn by `recall`.
    """

    def __init__(self, projector: StablePrefixProjector | None = None) -> None:
        if projector is None:
            projector = StablePrefixProjector(protect_recent_rounds=1)
        _require(
            isinstance(projector, LedgerProjector) and hasattr(projector, "folded"),
            "expected a StablePrefixProjector",
        )
        _require(hasattr(projector, "__dict__"), "projector state must be restorable")
        self.projector = projector
        self._turn: _Turn | None = None
        # Full-packet digest of every round ever folded: such a round may later be shown
        # unfolded (pinned again) but never with different content.
        self._folded_packets: dict[int, str] = {}

    @staticmethod
    def pins(view: Mapping[str, Any], cards: Sequence[Mapping[str, Any]]) -> set[str]:
        """Intent IDs that keep their full answers: drafts, origins of pending proposals,
        judgment `by` references and the latest clean answer of each open question."""
        pins = {d for d in view.get("drafts", ()) if type(d) is str}
        for row in view.get("pending_proposals", ()):
            origin = row.get("origin") or row.get("origin_intent_id")
            if type(origin) is str and origin:
                pins.add(origin)
        latest: dict[str, str] = {}
        for card in cards:
            if card["clean"]:
                for q in card["answers"]:
                    latest[q] = card["id"]
        for q, state in (view.get("question_ledger") or {}).items():
            if not isinstance(state, Mapping):
                continue
            if type(state.get("by")) is str and state["by"]:
                pins.add(state["by"])
            if state.get("status") == "open" and q in latest:
                pins.add(latest[q])
        return pins

    def project(
        self, question_packets: Sequence[Mapping[str, Any]], view: Mapping[str, Any], *,
        threshold_bytes: int, system_bytes: int = 0,
    ) -> list[dict[str, Any]]:
        """The history with folded rounds' findings replaced by a digest marker. Nothing
        folds while the history fits `threshold_bytes`; past it every eligible round folds in
        one batch. Raises `AnswerBudgetError` when the result still does not fit."""
        _require(
            type(threshold_bytes) is int and threshold_bytes >= 1,
            "threshold_bytes must be positive",
        )
        _require(type(system_bytes) is int and system_bytes >= 0, "system_bytes must be >= 0")
        round_index = view.get("round_index")
        _require(type(round_index) is int, "view round_index must be an integer")
        packets = [copy.deepcopy(dict(p)) for p in question_packets]
        rounds = [p.get("round") for p in packets]
        _require(
            all(type(r) is int for r in rounds) and rounds == sorted(set(rounds)),  # type: ignore[type-var]
            "packets need unique integer rounds in ascending order",
        )
        _require(
            not any(FOLDED_ANSWERS_KEY in p or RECALLED_ANSWERS_KEY in p for p in packets),
            "project takes the full history, not a projected one",
        )
        cards = [card for packet in packets for card in answer_cards(packet)]
        by_round = {p["round"]: p for p in packets}
        packet_sha256 = {rnd: _digest(p) for rnd, p in by_round.items()}
        for rnd, digest in self._folded_packets.items():
            _require(
                packet_sha256.get(rnd) == digest,
                "a previously folded round changed or disappeared",
            )
        pins = self.pins(view, cards)
        full = {"intent_ledger": cards}
        excess = system_bytes + _size(packets) - threshold_bytes
        ledger_bytes = _size(full)
        limit = ledger_bytes if excess <= 0 else max(1, ledger_bytes - excess)
        # The native projector caches markers and its turn as it goes; a failed call below
        # restores that state so nothing of a rejected projection survives.
        snapshot = copy.deepcopy(vars(self.projector))
        try:
            projected = self.projector.project(
                full, current_round=round_index, pinned_ids=pins, threshold_bytes=limit,
            )
            markers = {
                row["folded_round"]: row for row in projected.get("intent_ledger", ())
                if isinstance(row, Mapping) and type(row.get("folded_round")) is int
            }
            out: list[dict[str, Any]] = []
            originals: dict[int, dict[str, Any]] = {}
            for packet in packets:
                marker = markers.get(packet["round"])
                if marker is None:
                    out.append(packet)
                    continue
                _require(
                    marker["sha256"] == round_digest(answer_cards(packet)),
                    "folded answer digest mismatch",
                )
                reduced = _without_findings(packet, marker)
                if _size(reduced) < _size(packet):
                    originals[packet["round"]] = packet
                    out.append(reduced)
                else:
                    out.append(packet)
            if system_bytes + _size(out) > threshold_bytes:
                raise AnswerBudgetError("protected answer history exceeds the byte budget")
        except BaseException:
            state = vars(self.projector)
            state.clear()
            state.update(snapshot)
            raise
        self._folded_packets.update(
            {rnd: packet_sha256[rnd] for rnd in markers if rnd in packet_sha256},
        )
        self._turn = _Turn(
            round_index=round_index, projected=projected, output_sha256=_digest(out),
            packet_sha256=packet_sha256, originals=originals,
        )
        return copy.deepcopy(out)

    def preserved(self) -> dict[int, str]:
        """Round -> digest of the originals preserved out of band for the latest turn."""
        if self._turn is None:
            return {}
        return {rnd: round_digest(answer_cards(p)) for rnd, p in self._turn.originals.items()}

    def recall(
        self, projected_history: Sequence[Mapping[str, Any]], round_index: int, *,
        full_history: Sequence[Mapping[str, Any]] | None = None,
        budget_bytes: int | None = None, system_bytes: int = 0,
    ) -> list[dict[str, Any]]:
        """`projected_history` with one folded round restored to its original answers.

        Fails closed on an unknown or unfolded round, a second recall in the same turn (also
        through an earlier or chained view), a marker or original that does not match the
        folded digest, and a result past `budget_bytes`. The original comes from
        `full_history` when given (e.g. rebuilt from the ledger), else from the out-of-band
        copy kept by `project`.
        """
        _require(type(round_index) is int, "round_index must be an integer")
        _require(budget_bytes is None or (type(budget_bytes) is int and budget_bytes >= 0),
                 "budget_bytes must be a non-negative integer")
        _require(type(system_bytes) is int and system_bytes >= 0, "system_bytes must be >= 0")
        turn = self._turn
        _require(turn is not None and not turn.recalled, "unknown or repeated recall")
        assert turn is not None
        _require(
            isinstance(projected_history, (list, tuple))
            and all(isinstance(p, Mapping) for p in projected_history),
            "projected history must be a list of packets",
        )
        history = [copy.deepcopy(dict(p)) for p in projected_history]
        # Only the exact history this turn's `project` returned: not an altered, earlier,
        # later or already recalled view.
        _require(_digest(history) == turn.output_sha256, "unknown or repeated recall")
        position = next(
            (i for i, p in enumerate(history)
             if p.get("round") == round_index and isinstance(p.get(FOLDED_ANSWERS_KEY), Mapping)),
            None,
        )
        _require(position is not None, "unknown or repeated recall")
        assert position is not None
        shown = history[position][FOLDED_ANSWERS_KEY].get("sha256")
        if full_history is not None:
            _require(
                isinstance(full_history, (list, tuple))
                and all(isinstance(p, Mapping) for p in full_history),
                "full history must be a list of packets",
            )
            original = next(
                (copy.deepcopy(dict(p)) for p in full_history if p.get("round") == round_index),
                None,
            )
        else:
            original = copy.deepcopy(turn.originals.get(round_index))
        _require(original is not None, "recalled round has no preserved original")
        assert original is not None
        _require(
            _digest(original) == turn.packet_sha256.get(round_index),
            "recalled round does not match the packet that was folded",
        )
        cards = list(answer_cards(original))
        _require(
            bool(cards) and round_digest(cards) == shown,
            "recalled round does not match its folded digest",
        )
        original[RECALLED_ANSWERS_KEY] = {"round": round_index, "sha256": shown}
        history[position] = original
        if budget_bytes is not None and system_bytes + _size(history) > budget_bytes:
            raise AnswerBudgetError("recalled round exceeds input budget")
        # The native projector re-verifies the marker it made and spends its one recall.
        self.projector.recall(turn.projected, {"intent_ledger": cards}, round_index)
        turn.recalled = True
        return history
