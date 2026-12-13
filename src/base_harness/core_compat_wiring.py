"""Run wiring of the Iteration 50 core-compatibility adapter and the Iteration 49 ledger
projector (Iteration 51).

Everything here is inert unless the run opts in on its `ObjectiveSpec`:

- `ledger_projection="stable_prefix"` selects `StablePrefixProjector` for the planner view of the
  lineage intent ledger (`ledger_projector_for`); its fold threshold is
  `ledger_fold_threshold_bytes` or, when that is None, derived from the planner input budget
  (`ledger_threshold_bytes`).
- `core_compat=True` turns on three checks shared by the planner (validation, retry prompt) and
  the engine (backstop, whatever planner produced the decision):

  1. Goal vs ID (`placeholder_task_errors`): an intent whose goal is its own ID or a bare
     `task_1` / `r1t1` style placeholder is refused.
  2. Worker proposals vs planner intents (`proposal_ledger`, `proposal_review_errors`): worker
     proposals (`IntentExecutionSummary.proposals`) become `core_compat.WorkerProposal`s with
     host-assigned IDs `P1..Pn`; every pending one must be reviewed in each decision
     (`PlannerDecision.proposal_reviews`), and `complete` is refused while one is pending or
     deferred. A review binds a proposal to intents only inside the proposal ledger: it never
     adds the proposal's origin to `IntentTask.prior_intent_refs` and never grants disclosure of
     the origin's results (the intent-lineage-core fd27ccb lesson).
  3. Questions, access and answer budgets (`CoreCompatState`): an optional, caller-owned holder
     on which an experiment can attach a `QuestionLedger` (`Q1..Qn`), an `AccessLedger` and a
     `BudgetedAnswerProjector`. Run requirements `U1..Un` (`base_harness.requirements`) stay a
     separate layer: nothing here reads or writes them.

The proposal ledger is never persisted on its own: it is replayed from the recorded decisions and
summaries (`proposal_ledger`), the same history the checkpoint store keeps, so a resumed run
derives the same pending set and the same `P<n>` IDs. Diagnostics name positions and
host-assigned IDs only, never a model- or worker-supplied value.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from base_harness.core_compat import (
    MAX_TEXT_CHARS,
    PROPOSAL_VERDICTS,
    AccessLedger,
    BudgetedAnswerProjector,
    CoreCompatError,
    ProposalLedger,
    ProposalReview,
    QuestionLedger,
    WorkerProposal,
    is_placeholder_goal,
)
from base_harness.intent_context import SHARING_PROFILES
from base_harness.planner.projection import (
    LedgerProjector,
    SlidingWindowProjector,
    StablePrefixProjector,
)
from base_harness.types import (
    IntentExecutionSummary,
    IntentTask,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
)

__all__ = [
    "DEFAULT_FOLD_THRESHOLD_BYTES",
    "MAX_PROPOSALS_PER_SUMMARY",
    "MAX_PROPOSAL_REVIEWS",
    "PROPOSAL_ID_PATTERN",
    "CoreCompatState",
    "ledger_projector_for",
    "ledger_threshold_bytes",
    "placeholder_task_errors",
    "proposal_eligible",
    "proposal_ledger",
    "proposal_review_errors",
    "proposal_reviews_of",
    "screen_proposals",
]

# Fallback fold threshold of a stable_prefix run whose planner model declares no context window.
DEFAULT_FOLD_THRESHOLD_BYTES = 192 * 1024
# A derived threshold folds once the request uses half of the planner input budget, leaving the
# other half for the round's growth before the reactive compaction would have to cut anything.
_BYTES_PER_TOKEN = 3  # context_compaction.estimate_wire_tokens
_THRESHOLD_SHARE = 2
MAX_PROPOSALS_PER_SUMMARY = 4
MAX_PROPOSAL_REVIEWS = 64
PROPOSAL_ID_PATTERN = r"^P[1-9][0-9]{0,5}$"
_REVIEW_KEYS = frozenset({"proposal_id", "verdict", "reason", "intent_ids"})


# --------------------------------------------------------------------------- ledger projection


def ledger_projector_for(spec: ObjectiveSpec) -> LedgerProjector:
    """The planner's ledger projector for `spec`: `StablePrefixProjector` for a stable_prefix run
    (its threshold is passed per call, see `ledger_threshold_bytes`), else the sliding window
    (the Planner default, `fold_planner_ledger` byte for byte)."""
    if spec.ledger_projection == "stable_prefix":
        return StablePrefixProjector(threshold_bytes=spec.ledger_fold_threshold_bytes)
    return SlidingWindowProjector()


def ledger_threshold_bytes(spec: ObjectiveSpec, input_budget_tokens: int | None) -> int | None:
    """The `threshold_bytes` the planner passes to `LedgerProjector.project`, or None.

    None for a sliding_window run (the window reads no threshold, so its call is unchanged). A
    stable_prefix run uses `ledger_fold_threshold_bytes` when set, else half the planner input
    budget in bytes, else `DEFAULT_FOLD_THRESHOLD_BYTES` when the model declares no window.
    """
    if spec.ledger_projection != "stable_prefix":
        return None
    if spec.ledger_fold_threshold_bytes is not None:
        return spec.ledger_fold_threshold_bytes
    if type(input_budget_tokens) is int and input_budget_tokens > 0:
        return max(1, input_budget_tokens * _BYTES_PER_TOKEN // _THRESHOLD_SHARE)
    return DEFAULT_FOLD_THRESHOLD_BYTES


# --------------------------------------------------------------------------- axis 1: goal vs ID


def placeholder_task_errors(
    intents: Sequence[IntentTask], *, position: Any = None,
) -> list[str]:
    """One error per intent whose goal (`task`, or `intent` when `task` is blank) is its own ID
    or a bare placeholder (`core_compat.is_placeholder_goal`). By position only; `position`
    maps an index to the rendered position (the planner's salvage offset)."""
    render = position if callable(position) else (lambda index: index)
    errors: list[str] = []
    for index, item in enumerate(intents):
        task = item.task if type(item.task) is str else ""
        goal = task if task.strip() else (item.intent if type(item.intent) is str else "")
        intent_id = item.id if type(item.id) is str else ""
        if is_placeholder_goal(goal, intent_id):
            errors.append(
                f"intents[{render(index)}].task must state the result the worker has to reach,"
                " not an intent identifier or a placeholder such as task_1 or r1t1"
            )
    return errors


# --------------------------------------------------------------------------- axis 2: proposals


def proposal_eligible(intent: IntentTask | None) -> bool:
    """Whether a proposal of the worker that ran `intent` may reach the planner at all.

    Only an intent of a sharing profile without private inputs qualifies: the prose of a
    private producer (a profile outside `SHARING_PROFILES`, or one that read supplied
    documents) is never surfaced through a proposal."""
    return (
        intent is not None and intent.profile_id in SHARING_PROFILES and not intent.inputs
    )


def screen_proposals(raw: Any) -> tuple[dict[str, str], ...]:
    """The well-formed proposal rows of a worker summary, at most `MAX_PROPOSALS_PER_SUMMARY`:
    mappings with a non-blank `issue` and `suggestion` of at most `MAX_TEXT_CHARS` characters
    each, stripped. Anything else is dropped (a worker cannot fail the run with a proposal)."""
    if not isinstance(raw, (list, tuple)):
        return ()
    kept: list[dict[str, str]] = []
    for row in raw:
        if len(kept) >= MAX_PROPOSALS_PER_SUMMARY:
            break
        if not isinstance(row, Mapping):
            continue
        issue, suggestion = row.get("issue"), row.get("suggestion")
        if (
            type(issue) is str and type(suggestion) is str
            and issue.strip() and suggestion.strip()
            and len(issue.strip()) <= MAX_TEXT_CHARS and len(suggestion.strip()) <= MAX_TEXT_CHARS
        ):
            kept.append({"issue": issue.strip(), "suggestion": suggestion.strip()})
    return tuple(kept)


def proposal_reviews_of(rows: Sequence[Mapping[str, Any]]) -> tuple[ProposalReview, ...]:
    """`ProposalReview`s of decision rows; raises `CoreCompatError` (position only)."""
    reviews: list[ProposalReview] = []
    for position, row in enumerate(rows):
        if not isinstance(row, Mapping) or not set(row) <= _REVIEW_KEYS:
            raise CoreCompatError(f"proposal_reviews[{position}] is malformed")
        try:
            reviews.append(ProposalReview(
                proposal_id=row.get("proposal_id"),  # type: ignore[arg-type]
                verdict=row.get("verdict"),  # type: ignore[arg-type]
                reason=row.get("reason"),  # type: ignore[arg-type]
                intent_ids=tuple(row.get("intent_ids", ())),
            ))
        except (CoreCompatError, TypeError):
            raise CoreCompatError(f"proposal_reviews[{position}] is malformed") from None
    return tuple(reviews)


def _intent_index(decisions: Iterable[PlannerDecision]) -> dict[str, IntentTask]:
    index: dict[str, IntentTask] = {}
    for decision in decisions:
        for item in decision.intents:
            index.setdefault(item.id, item)
    return index


def proposal_ledger(
    decisions: Sequence[PlannerDecision], summaries: Sequence[IntentExecutionSummary],
) -> ProposalLedger:
    """The run's proposal ledger replayed from its recorded history.

    Proposals are submitted in summary order with host IDs `P1, P2, ...` (only those of an
    eligible origin, `proposal_eligible`); each recorded decision's reviews are applied after
    the proposals of every earlier round. A recorded decision held only reviews that validated
    when it was made; its issued intents are the recorded ones plus the intents its reviews
    name (the budget fit may have dropped an intent after validation). Raises
    `CoreCompatError` when the recorded history does not replay.
    """
    ledger = ProposalLedger()
    intents = _intent_index(decisions)
    counter = 0
    position = 0

    def submit_through(round_index: int | None) -> None:
        nonlocal counter, position
        while position < len(summaries) and (
            round_index is None or summaries[position].round_index < round_index
        ):
            summary = summaries[position]
            position += 1
            if not summary.proposals or not proposal_eligible(intents.get(summary.intent_id)):
                continue
            for row in summary.proposals:
                counter += 1
                ledger.submit(WorkerProposal(
                    id=f"P{counter}", origin_intent_id=summary.intent_id,
                    issue=row["issue"], suggestion=row["suggestion"],
                ))

    for decision in decisions:
        submit_through(decision.round_index)
        if not decision.proposal_reviews:
            continue
        reviews = proposal_reviews_of(decision.proposal_reviews)
        issued = {item.id for item in decision.intents}
        issued.update(i for review in reviews for i in review.intent_ids)
        ledger.apply_reviews(
            reviews, action=PlannerAction(decision.action).value, issued_intent_ids=issued,
        )
    submit_through(None)
    return ledger


def proposal_review_errors(
    ledger: ProposalLedger, decision: PlannerDecision,
) -> list[str]:
    """Every violation of `decision.proposal_reviews` against `ledger` (pending proposals must
    each be reviewed once; adopt/reframe only on continue and only naming intents this decision
    issues; no defer on complete). Position and host-ID only."""
    rows = decision.proposal_reviews
    if len(rows) > MAX_PROPOSAL_REVIEWS:
        return [f"proposal_reviews holds more than {MAX_PROPOSAL_REVIEWS} reviews"]
    errors: list[str] = []
    parsed: list[Any] = []
    malformed: set[int] = set()
    for position, row in enumerate(rows):
        try:
            parsed.append(proposal_reviews_of([row])[0])
        except CoreCompatError:
            errors.append(f"proposal_reviews[{position}] is malformed")
            malformed.add(position)
            parsed.append(None)
    action = PlannerAction(decision.action).value
    for message in ledger.validate_reviews(
        parsed, action=action, issued_intent_ids={item.id for item in decision.intents},
    ):
        if any(message.startswith(f"reviews[{p}] ") for p in malformed):
            continue
        errors.append(message.replace("reviews[", "proposal_reviews[", 1)
                      if message.startswith("reviews[") else message)
    settled = {
        review.proposal_id for review in parsed
        if review is not None and review.verdict != "defer"
    }
    if action == "complete" and any(p.id not in settled for p in ledger.pending()):
        errors.append(
            "complete is refused while worker proposals are pending: review each one with"
            " adopt, reframe (on continue) or reject first"
        )
    return errors


def pending_proposal_view(
    ledger: ProposalLedger, visible_intent_ids: Iterable[str] | None = None,
) -> list[dict[str, Any]]:
    """The planner's `pending_proposals` rows. With `visible_intent_ids` (intent-lineage mode),
    an origin the payload does not show is written as null: the row stays reviewable by its
    host ID without naming an intent the lineage view withholds."""
    visible = None if visible_intent_ids is None else set(visible_intent_ids)
    rows: list[dict[str, Any]] = []
    for row in ledger.pending_view():
        origin = row["origin"] if visible is None or row["origin"] in visible else None
        rows.append({
            "id": row["id"], "origin": origin, "issue": row["issue"],
            "suggestion": row["suggestion"],
        })
    return rows


def proposal_review_schema() -> dict[str, Any]:
    """The decision-level `proposal_reviews` property of a core_compat run's planner schema."""
    return {
        "type": "array",
        "maxItems": MAX_PROPOSAL_REVIEWS,
        "description": (
            "Review every row of pending_proposals exactly once: adopt or reframe (continue"
            " only; intent_ids names the intents of this decision that carry it out), reject,"
            " or defer (keeps it pending; not on complete). complete is refused while any"
            " proposal is pending. A review never adds prior_intent_refs."
        ),
        "items": {
            "type": "object",
            "additionalProperties": False,
            "required": ["proposal_id", "verdict", "reason"],
            "properties": {
                "proposal_id": {"type": "string", "pattern": PROPOSAL_ID_PATTERN},
                "verdict": {"enum": list(PROPOSAL_VERDICTS)},
                "reason": {
                    "type": "string", "minLength": 1, "maxLength": MAX_TEXT_CHARS,
                    "pattern": r"\S",
                },
                "intent_ids": {
                    "type": "array",
                    "uniqueItems": True,
                    "items": {"type": "string", "pattern": r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$"},
                },
            },
        },
    }


# --------------------------------------------------------------------------- axes 3-5: state


@dataclass(slots=True)
class CoreCompatState:
    """The core-compatibility state of one run, owned by the caller that wires it.

    `proposals` is refreshed by the engine before every decision of a core_compat run (replayed
    from the recorded history, then the decision's reviews applied). `questions`, `access` and
    `answer_projector` are optional attachments for an experiment that runs the document
    protocol (`Q1..Qn`, verified reads, budgeted answers); the engine never writes them, and
    the planner adds `question_ledger` to its payload only when `questions` is attached.
    """

    proposals: ProposalLedger = field(default_factory=ProposalLedger)
    questions: QuestionLedger | None = None
    access: AccessLedger | None = None
    answer_projector: BudgetedAnswerProjector | None = None
    # The round of the latest decision the engine checked against `proposals`.
    round_index: int = 0

    def question_view(self, round_index: int) -> dict[str, Any] | None:
        """The planner's `question_ledger` entry, or None when no `QuestionLedger` is attached.
        Pending proposals are not repeated here (they have their own key)."""
        if self.questions is None:
            return None
        view = self.questions.planner_view(round_index=round_index)
        view.pop("pending_proposals", None)
        view.pop("round_index", None)
        return view
