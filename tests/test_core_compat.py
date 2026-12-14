"""Iteration 50: the intent-lineage-core compatibility adapter (`base_harness.core_compat`).

Contract owner: `src/base_harness/core_compat.py`, restating the five contracts of
intent-lineage-core `6005402` (planner_protocol.md, document_questions.py,
document_decisions.py, document_access.py, document_folding.py, document_settlement.py).
What a failure means for a user: a planner could issue `task_1` as a worker goal, a worker's
proposal could become work without planner review, evidence could cite a document the worker
never received, a run could complete on a blocked or gap-only draft, a settlement could not be
re-derived after restart, or folded answer text could be lost or swapped.

Expected values come from the hand-written inputs below (document texts, line numbers, hand
counted offsets, `hashlib` digests of those texts) and from the Iteration 50 brief, never from
the module under test. `Q1..Qn` questions are checked side by side with the unchanged `U1..Un`
`CatalogRequirementTracker` to show the two layers do not share state or IDs.
"""

from __future__ import annotations

import copy
import hashlib
import json
import shutil
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from base_harness.core_compat import (
    AccessLedger,
    AnswerBudgetError,
    BudgetedAnswerProjector,
    CoreCompatError,
    CoreTaskAssignment,
    InvestigationQuestion,
    ProposalLedger,
    ProposalReview,
    QuestionAnswer,
    QuestionEvidence,
    QuestionJudgment,
    QuestionLedger,
    WorkerProposal,
    answer_cards,
    from_intent_task,
    restore_answers,
    stage_answers,
    to_intent_task,
)
from base_harness.planner.projection import StablePrefixProjector, round_digest
from base_harness.requirements import CatalogRequirementTracker, RequirementError
from base_harness.types import IntentTask, PlannerAction, PlannerDecision

ALPHA = "Title\n\nThe budget is 42 units.\nSecond fact here.\n"
BETA = "Beta line one\nBeta line two\n"
DOCS = {"alpha": ALPHA, "beta": BETA}
ALPHA_SHA = hashlib.sha256(ALPHA.encode()).hexdigest()
BETA_SHA = hashlib.sha256(BETA.encode()).hexdigest()
# Hand counted: "Title\n" (6) + "\n" (1) precede line 3.
ALPHA_LINE3 = QuestionEvidence("alpha", 3, "The budget is 42 units.", 7, ALPHA_SHA)
BETA_LINE2 = QuestionEvidence("beta", 2, "Beta line two", 14, BETA_SHA)


def read_all(*names: str, intent_id: str = "w1") -> AccessLedger:
    access = AccessLedger(DOCS, reader_tools={"read_document"}, run_id="run", intent_id=intent_id)
    for name in names:
        assert access.record_access(
            name, tool_name="read_document", ok=True, returned_content=DOCS[name],
        ).accessed
    return access


# =========================================================================== axis 1


@pytest.mark.parametrize("goal", ["task_1", "TASK2", "r1t1", "R3T12", "r2t_4", "draft 2", "#3",
                                  "작업 1", "  task_7  ", "w1"])
def test_placeholder_goal_is_rejected(goal: str) -> None:
    with pytest.raises(CoreCompatError, match="not a task identifier"):
        CoreTaskAssignment(id="w1", goal=goal)


@pytest.mark.parametrize("bad_id", ["", "a b", "../x", "x" * 65, "-lead", "작업", 7])
def test_invalid_task_id_is_rejected(bad_id: Any) -> None:
    with pytest.raises(CoreCompatError, match="identifier"):
        CoreTaskAssignment(id=bad_id, goal="Summarize the budget")


def test_assignment_field_checks_fail_closed() -> None:
    with pytest.raises(CoreCompatError, match="blank"):
        CoreTaskAssignment(id="w1", goal="   ")
    with pytest.raises(CoreCompatError, match="exceeds"):
        CoreTaskAssignment(id="w1", goal="x" * 4097)
    with pytest.raises(CoreCompatError, match="question_ids"):
        CoreTaskAssignment(id="w1", goal="Summarize", question_ids=("U1",))
    with pytest.raises(CoreCompatError, match="itself"):
        CoreTaskAssignment(id="w1", goal="Summarize", depends_on=("w1",))
    with pytest.raises(CoreCompatError, match="duplicate"):
        CoreTaskAssignment(id="w1", goal="Summarize", assigned_resources=("alpha", "alpha"))
    with pytest.raises(CoreCompatError, match="manuscript"):
        CoreTaskAssignment(id="w1", goal="Write the report", manuscript=True)


def test_assignment_round_trips_through_intent_task() -> None:
    a = CoreTaskAssignment(
        id="r2t1", goal="Write one manuscript answering Q1 from alpha", instructions="cite lines",
        assigned_resources=("alpha",), question_ids=("Q1",), manuscript=True,
        depends_on=("r2t0",), prior_intent_refs=("r1t1",),
    )
    intent = to_intent_task(a, profile_id="document_reader", tools=["read_document"],
                            max_steps=3, max_tool_calls=4)
    assert (intent.id, intent.intent, intent.task) == ("r2t1", a.goal, a.goal)
    assert intent.tools == ("read_document",) and intent.profile_id == "document_reader"
    assert (intent.max_steps, intent.max_tool_calls) == (3, 4)
    assert intent.depends_on == ("r2t0",) and intent.prior_intent_refs == ("r1t1",)
    assert intent.requirement_ids == ()  # Q-IDs never become U-links
    back = from_intent_task(intent, assigned_resources=("alpha",), question_ids=("Q1",),
                            manuscript=True)
    assert back == a


def test_from_intent_task_rejects_placeholder_goal() -> None:
    intent = IntentTask(id="r1t1", intent="r1t1", task="task_1", instructions="", tools=(),
                        max_steps=2, max_tool_calls=1)
    with pytest.raises(CoreCompatError, match="not a task identifier"):
        from_intent_task(intent)
    # Twin: a blank task falls back to a meaningful intent.
    ok = IntentTask(id="r1t1", intent="Read alpha and report the budget", task=" ",
                    instructions="", tools=(), max_steps=2, max_tool_calls=1)
    assert from_intent_task(ok).goal == "Read alpha and report the budget"


# =========================================================================== axis 2


def proposals() -> ProposalLedger:
    ledger = ProposalLedger()
    ledger.submit(WorkerProposal("p1", "r1t1", "beta is unread", "assign beta to a reader"))
    ledger.submit(WorkerProposal("p2", "r1t1", "date unclear", "check the appendix"))
    return ledger


def test_submitted_proposal_is_never_work() -> None:
    ledger = proposals()
    assert [p.id for p in ledger.pending()] == ["p1", "p2"]
    assert ledger.status("p1") == "pending" and ledger.bound_intents("p1") == ()
    assert [row["origin"] for row in ledger.pending_view()] == ["r1t1", "r1t1"]
    # Nothing on a proposal is an intent, and adopting it requires a planner-issued intent.
    assert not isinstance(ledger.proposal("p1"), (IntentTask, CoreTaskAssignment))
    review = [ProposalReview("p1", "adopt", "useful", ("p1",)),
              ProposalReview("p2", "reject", "out of scope")]
    errors = ledger.validate_reviews(review, action="continue", issued_intent_ids=())
    assert errors == ["reviews[0]: intent_ids must name intents issued in this decision"]
    with pytest.raises(CoreCompatError, match="duplicate"):
        ledger.submit(WorkerProposal("p1", "r1t2", "x", "y"))


@pytest.mark.parametrize(("reviews", "action", "needle"), [
    ([ProposalReview("p1", "adopt", "r"), ProposalReview("p2", "reject", "r")],
     "continue", "adopt must name the intents"),
    ([ProposalReview("p1", "reframe", "r"), ProposalReview("p2", "reject", "r")],
     "continue", "reframe must name the intents"),
    ([ProposalReview("p1", "adopt", "r", ("w1",)), ProposalReview("p2", "reject", "r")],
     "complete", "adopt is only allowed on continue"),
    ([ProposalReview("p1", "reframe", "r", ("w1",)), ProposalReview("p2", "reject", "r")],
     "abort", "reframe is only allowed on continue"),
    ([ProposalReview("p1", "defer", "r"), ProposalReview("p2", "reject", "r")],
     "complete", "defer is not allowed on complete"),
    ([ProposalReview("p1", "reject", "r", ("w1",)), ProposalReview("p2", "reject", "r")],
     "continue", "reject must not name intents"),
    ([ProposalReview("p1", "defer", "r", ("w1",)), ProposalReview("p2", "reject", "r")],
     "continue", "defer must not name intents"),
    ([ProposalReview("p1", "reject", "r")], "continue", "pending proposal p2 has no review"),
    ([ProposalReview("p1", "reject", "r"), ProposalReview("p1", "defer", "r"),
      ProposalReview("p2", "reject", "r")], "continue", "a second time"),
    ([ProposalReview("p1", "reject", "r"), ProposalReview("p2", "reject", "r"),
      ProposalReview("p9", "reject", "r")], "continue", "unknown or already settled"),
])
def test_invalid_reviews_are_rejected(reviews, action, needle) -> None:
    ledger = proposals()
    errors = ledger.validate_reviews(reviews, action=action, issued_intent_ids={"w1"})
    assert any(needle in e for e in errors), errors
    before = [(ledger.status(p), ledger.bound_intents(p)) for p in ("p1", "p2")]
    with pytest.raises(CoreCompatError, match=needle):
        ledger.apply_reviews(reviews, action=action, issued_intent_ids={"w1"})
    assert [(ledger.status(p), ledger.bound_intents(p)) for p in ("p1", "p2")] == before


def test_valid_review_lifecycle() -> None:
    ledger = proposals()
    ledger.submit(WorkerProposal("p3", "r1t2", "missing source", "search beta"))
    first = [ProposalReview("p1", "adopt", "needed", ("w1",)),
             ProposalReview("p2", "defer", "later"),
             ProposalReview("p3", "reframe", "narrower", ("w2",))]
    assert ledger.validate_reviews(first, action="continue", issued_intent_ids={"w1", "w2"}) == []
    ledger.apply_reviews(first, action="continue", issued_intent_ids={"w1", "w2"})
    assert (ledger.status("p1"), ledger.bound_intents("p1")) == ("adopted", ("w1",))
    assert (ledger.status("p3"), ledger.bound_intents("p3")) == ("reframed", ("w2",))
    assert [p.id for p in ledger.pending()] == ["p2"]
    # The deferred proposal must be reviewed again; on complete only reject is allowed.
    assert ledger.validate_reviews([], action="complete", issued_intent_ids=()) == [
        "pending proposal p2 has no review"]
    final = [ProposalReview("p2", "reject", "resolved elsewhere")]
    assert ledger.validate_reviews(final, action="complete", issued_intent_ids=()) == []
    ledger.apply_reviews(final, action="complete")
    assert ledger.status("p2") == "rejected" and ledger.pending() == ()
    assert ledger.validate_reviews([], action="abort", issued_intent_ids=()) == []


# =========================================================================== axis 3


def test_only_successful_exact_reads_count_as_accessed() -> None:
    access = AccessLedger(DOCS, reader_tools={"read_document"})
    failed = access.record_access("alpha", tool_name="read_document", ok=False,
                                  returned_content=ALPHA)
    unassigned = access.record_access("gamma", tool_name="read_document", ok=True,
                                      returned_content="x")
    wrong_tool = access.record_access("alpha", tool_name="color_code", ok=True,
                                      returned_content=ALPHA)
    no_body = access.record_access("alpha", tool_name="read_document", ok=True)
    altered = access.record_access("alpha", tool_name="read_document", ok=True,
                                   returned_content=ALPHA + "injected")
    assert [r.accessed for r in (failed, unassigned, wrong_tool, no_body, altered)] == [False] * 5
    assert dict(access.accessed) == {}
    good = access.record_access("alpha", tool_name="read_document", ok=True,
                                returned_content=ALPHA)
    assert good.accessed and good.sha256 == ALPHA_SHA
    assert dict(access.accessed) == {"alpha": ALPHA_SHA}
    assert len(access.log) == 6


def test_assigned_resources_are_copied() -> None:
    docs = dict(DOCS)
    access = AccessLedger(docs)
    docs["alpha"] = "changed"
    assert access.assigned["alpha"] == ALPHA
    with pytest.raises(TypeError):
        access.assigned["alpha"] = "x"  # type: ignore[index]


def test_evidence_must_cite_read_resources() -> None:
    access = read_all("alpha")
    access.record_access("beta", tool_name="read_document", ok=False)
    access.verify_evidence_access([ALPHA_LINE3])  # positive twin
    with pytest.raises(CoreCompatError, match="never successfully read"):
        access.verify_evidence_access([BETA_LINE2])  # assigned, failed read
    gamma = QuestionEvidence("gamma", 1, "x", 0, hashlib.sha256(b"x").hexdigest())
    with pytest.raises(CoreCompatError, match="unassigned"):
        access.verify_evidence_access([gamma])
    unread = read_all()
    with pytest.raises(CoreCompatError, match="never successfully read"):
        unread.verify_evidence_access([ALPHA_LINE3])  # assigned, never read


@pytest.mark.parametrize(("evidence", "needle"), [
    (QuestionEvidence("alpha", 9, "x", 0, ALPHA_SHA), "line outside"),
    (QuestionEvidence("alpha", 2, "x", 6, ALPHA_SHA), "empty line"),
    (QuestionEvidence("alpha", 3, "The budget is 43 units.", 7, ALPHA_SHA), "quote differs"),
    (QuestionEvidence("alpha", 3, "The budget is 42 units.", 6, ALPHA_SHA), "offset"),
    (QuestionEvidence("alpha", 3, "The budget is 42 units.", 7, BETA_SHA), "digest"),
])
def test_evidence_locator_is_verified(evidence: QuestionEvidence, needle: str) -> None:
    with pytest.raises(CoreCompatError, match=needle):
        read_all("alpha").verify_evidence_access([evidence])


def test_locate_builds_the_hand_computed_evidence() -> None:
    access = read_all("alpha", "beta")
    assert access.locate("alpha", 3) == ALPHA_LINE3
    assert access.locate("beta", 2) == BETA_LINE2
    with pytest.raises(CoreCompatError, match="read"):
        read_all("alpha").locate("beta", 1)


# =========================================================================== axis 4

Q1 = InvestigationQuestion("Q1", "What is the budget?", "States the budget with a source line",
                           checks=("cites the budget figure",))
Q2 = InvestigationQuestion("Q2", "Is there a second fact?", "Names the second fact",
                           origins=("p1",))


def answered_ledger() -> QuestionLedger:
    ledger = QuestionLedger(run_id="run")
    ledger.open_question(Q1)
    ledger.open_question(Q2)
    alpha = read_all("alpha", intent_id="r1t1")
    ledger.record_answer(QuestionAnswer("Q1", "r1t1", 1, "Budget is 42", (ALPHA_LINE3,)),
                         access=alpha)
    ledger.record_answer(QuestionAnswer("Q2", "r1t1", 1, "", (), gap="beta was not read"),
                         access=alpha)
    both = read_all("alpha", "beta", intent_id="r2t1")
    ledger.record_answer(QuestionAnswer("Q1", "r2t1", 2, "Budget is 42 units",
                                        (ALPHA_LINE3,)), access=both)
    ledger.record_answer(QuestionAnswer("Q2", "r2t1", 2, "Beta line two",
                                        (BETA_LINE2,)), access=both)
    blocked = read_all(intent_id="r2t2")
    ledger.record_answer(QuestionAnswer("Q1", "r2t2", 2, "", (), blocked_by="claim check"),
                         access=blocked)
    ledger.record_answer(QuestionAnswer("Q2", "r2t2", 2, "", (), blocked_by="claim check"),
                         access=blocked)
    return ledger


def resolve_by(report: str) -> list[QuestionJudgment]:
    return [QuestionJudgment("Q1", "resolved", report, "budget cited"),
            QuestionJudgment("Q2", "resolved", report, "fact cited")]


def test_question_ids_and_answer_shape() -> None:
    ledger = QuestionLedger()
    with pytest.raises(CoreCompatError, match="in order"):
        ledger.open_question(Q2)
    with pytest.raises(CoreCompatError):
        InvestigationQuestion("U1", "ask", "criterion")
    with pytest.raises(CoreCompatError, match="checks"):
        InvestigationQuestion("Q1", "a", "c", checks=tuple(f"c{i}" for i in range(6)))
    with pytest.raises(CoreCompatError, match="finding with evidence or an explicit gap"):
        QuestionAnswer("Q1", "w1", 1, "a claim without evidence", ())
    with pytest.raises(CoreCompatError, match="finding with evidence"):
        QuestionAnswer("Q1", "w1", 1, "  ", (ALPHA_LINE3,))
    with pytest.raises(CoreCompatError, match="only a resolved judgment"):
        QuestionJudgment("Q1", "blocked", "w1", "r")
    with pytest.raises(CoreCompatError, match="judgment by"):
        QuestionJudgment("Q1", "resolved", "", "r")


def test_answer_evidence_is_verified_against_the_tasks_reads() -> None:
    ledger = QuestionLedger(run_id="run")
    ledger.open_question(Q1)
    unread = AccessLedger(DOCS, run_id="run", intent_id="w1")
    with pytest.raises(CoreCompatError, match="never successfully read"):
        ledger.record_answer(QuestionAnswer("Q1", "w1", 1, "42", (ALPHA_LINE3,)), access=unread)
    assert ledger.answers() == ()
    ledger.record_answer(QuestionAnswer("Q1", "w1", 1, "42", (ALPHA_LINE3,)),
                         access=read_all("alpha"))
    with pytest.raises(CoreCompatError, match="duplicate"):
        ledger.record_answer(QuestionAnswer("Q1", "w1", 1, "42", (ALPHA_LINE3,)),
                             access=read_all("alpha"))


def test_answers_require_the_assigned_run_and_intent_even_after_sqlite_restore(tmp_path: Path):
    def assigned(run, intent):
        access = AccessLedger(DOCS, run_id=run, intent_id=intent)
        access.record_access("alpha", tool_name="read", ok=True, returned_content=ALPHA)
        return access

    ledger = QuestionLedger(run_id="run1")
    ledger.open_question(Q1)
    alpha = assigned("run1", "a")
    beta = AccessLedger(DOCS, run_id="run1", intent_id="b")
    foreign = assigned("run2", "a")
    answer = QuestionAnswer("Q1", "a", 1, "42", (ALPHA_LINE3,))
    other = QuestionAnswer("Q1", "b", 1, "42", (ALPHA_LINE3,))
    before = ledger.to_records(), alpha.log, beta.log, foreign.log
    for candidate, reads in ((other, alpha), (answer, foreign), (other, beta)):
        with pytest.raises(CoreCompatError):
            ledger.record_answer(candidate, access=reads)
        assert (ledger.to_records(), alpha.log, beta.log, foreign.log) == before
    ledger.record_answer(answer, access=alpha)
    assert ledger.answers() == (answer,) and ledger.access_verified
    expected = ledger.to_records()
    path = tmp_path / "original" / "run.sqlite3"
    path.parent.mkdir()
    ledger.save_sqlite(path)
    detached = tmp_path / "copy" / "run.sqlite3"
    detached.parent.mkdir()
    shutil.copyfile(path, detached)
    shutil.rmtree(path.parent)
    structural = QuestionLedger.load_sqlite(detached)
    assert not structural.access_verified and structural.to_records() == expected
    # The wrong task now has the exact same read. The owner alone distinguishes it.
    beta.record_access("alpha", tool_name="read", ok=True, returned_content=ALPHA)
    for wrong in (beta, foreign):
        with pytest.raises(CoreCompatError, match="owner"):
            QuestionLedger.load_sqlite(detached, access={"a": wrong})
        with pytest.raises(CoreCompatError, match="owner"):
            QuestionLedger.from_records(expected, run_id="run1", access={"a": wrong})
    restored = QuestionLedger.load_sqlite(detached, access={"a": alpha})
    assert restored.access_verified and restored.answers() == (answer,)
    assert restored.to_records() == expected


def test_unowned_reads_cannot_certify_an_answer_or_a_legacy_archive(tmp_path: Path):
    ledger = QuestionLedger(run_id="run")
    ledger.open_question(Q1)
    answer = QuestionAnswer("Q1", "w1", 1, "42", (ALPHA_LINE3,))
    unowned = AccessLedger(DOCS)
    unowned.record_access("alpha", tool_name="read", ok=True, returned_content=ALPHA)
    with pytest.raises(CoreCompatError, match="owner"):
        ledger.record_answer(answer, access=unowned)
    access = read_all("alpha")
    ledger.record_answer(answer, access=access)
    records = ledger.to_records()
    assert set(records) == {"version", "questions", "status", "answers"}
    # A v1 save carries no run binding. Only an external run ID enables verification.
    path = tmp_path / "run.sqlite3"
    QuestionLedger.from_records(records).save_sqlite(path)
    assert QuestionLedger.load_sqlite(path).answers() == (answer,)
    reads = {"w1": access}
    with pytest.raises(CoreCompatError, match="owner"):
        QuestionLedger.load_sqlite(path, access=reads)
    assert QuestionLedger.load_sqlite(path, access=reads, run_id="run").access_verified


def test_eligibility_of_answers_and_drafts() -> None:
    ledger = answered_ledger()
    assert ledger.eligible_answers() == {"Q1": ("r1t1", "r2t1"), "Q2": ("r2t1",)}
    assert ledger.drafts() == ("r1t1", "r2t1", "r2t2")
    assert ledger.draft_eligibility() == {
        "r1t1": "unresolved_gap", "r2t1": "eligible", "r2t2": "blocked"}
    assert ledger.eligible_drafts() == ("r2t1",)


@pytest.mark.parametrize(("report", "needle"), [
    ("r1t1", "Q2 is unresolved_gap"),
    ("r2t2", "Q1 is blocked"),
    ("ghost", "by must name an answer to Q1"),
])
def test_complete_on_an_ineligible_draft_is_rejected(report: str, needle: str) -> None:
    ledger = answered_ledger()
    errors = ledger.validate_judgments(resolve_by(report), action="complete", report_id=report)
    assert any(needle in e for e in errors), errors
    with pytest.raises(CoreCompatError):
        ledger.apply_judgments(resolve_by(report), action="complete", report_id=report)
    assert ledger.status("Q1")["status"] == "open"


def test_complete_needs_every_active_question_resolved_by_the_report() -> None:
    ledger = answered_ledger()
    partial = [QuestionJudgment("Q1", "resolved", "r2t1", "ok")]
    assert ledger.validate_judgments(partial, action="complete", report_id="r2t1") == [
        "complete requires a resolved judgment of Q2"]
    mixed = [QuestionJudgment("Q1", "resolved", "r1t1", "ok"),
             QuestionJudgment("Q2", "resolved", "r2t1", "ok")]
    assert ledger.validate_judgments(mixed, action="complete", report_id="r2t1") == [
        "Q1 must be resolved by the selected report"]
    unresolved = [QuestionJudgment("Q1", "resolved", "r2t1", "ok"),
                  QuestionJudgment("Q2", "unresolved", "", "unclear")]
    assert ledger.validate_judgments(unresolved, action="abort") == []
    assert ledger.validate_judgments(unresolved, action="complete", report_id="r2t1") == [
        "complete requires a resolved judgment of Q2"]
    # Excluding the proposal-originated Q2 leaves Q1 as the only active question.
    ledger.exclude("Q2", "out of scope")
    assert ledger.validate_judgments(partial, action="complete", report_id="r2t1") == []
    with pytest.raises(CoreCompatError, match="objective"):
        ledger.exclude("Q1", "no")
    # Positive twin on the full ledger.
    assert answered_ledger().validate_judgments(
        resolve_by("r2t1"), action="complete", report_id="r2t1") == []


def test_settlement_binds_the_selected_report_by_sha256() -> None:
    ledger = answered_ledger()
    settled = ledger.settle(resolve_by("r2t1"), report_id="r2t1")
    assert settled.passed and settled.errors == ()

    def digest(value: Any) -> str:
        text = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(text.encode()).hexdigest()

    alpha = {"source": "alpha", "line": 3, "quote": "The budget is 42 units.", "offset": 7,
             "sha256": ALPHA_SHA}
    beta = {"source": "beta", "line": 2, "quote": "Beta line two", "offset": 14,
            "sha256": BETA_SHA}
    report = [
        {"question_id": "Q1", "intent_id": "r2t1", "round_index": 2,
         "finding": "Budget is 42 units", "evidence": [alpha], "gap": "", "blocked_by": ""},
        {"question_id": "Q2", "intent_id": "r2t1", "round_index": 2,
         "finding": "Beta line two", "evidence": [beta], "gap": "", "blocked_by": ""},
    ]
    assert settled.report_sha256 == digest(report)
    assert settled.evidence_sha256 == digest([alpha, beta])
    assert settled.judgments_sha256 == digest([
        {"question_id": "Q1", "status": "resolved", "by": "r2t1", "reason": "budget cited"},
        {"question_id": "Q2", "status": "resolved", "by": "r2t1", "reason": "fact cited"},
    ])
    assert settled.questions_sha256 == digest([
        {"id": "Q1", "ask": Q1.ask, "criterion": Q1.criterion, "origins": [],
         "checks": ["cites the budget figure"]},
        {"id": "Q2", "ask": Q2.ask, "criterion": Q2.criterion, "origins": ["p1"], "checks": []},
    ])
    # Deterministic: judgment order does not change it; settle does not mutate the ledger.
    assert ledger.settle(list(reversed(resolve_by("r2t1"))), report_id="r2t1") == settled
    assert ledger.status("Q1")["status"] == "open"
    failed = ledger.settle(resolve_by("r1t1"), report_id="r1t1")
    assert not failed.passed and failed.errors
    assert failed.report_sha256 != settled.report_sha256


def test_ledger_survives_a_closed_and_reopened_sqlite(tmp_path: Path) -> None:
    ledger = answered_ledger()
    ledger.apply_judgments(resolve_by("r2t1"), action="complete", report_id="r2t1")
    expected = ledger.settle(resolve_by("r2t1"), report_id="r2t1")
    expected_records = copy.deepcopy(ledger.to_records())
    source = tmp_path / "write" / "run.sqlite3"
    source.parent.mkdir()
    ledger.save_sqlite(source)
    del ledger
    # Detach the closed DB from the folder that wrote it before reading it back.
    copy_dir = tmp_path / "read"
    copy_dir.mkdir()
    restored_path = Path(shutil.copy2(source, copy_dir / "run.sqlite3"))
    restored = QuestionLedger.load_sqlite(restored_path)
    assert restored.to_records() == expected_records
    assert restored.status("Q1") == {"status": "resolved", "by": "r2t1", "reason": "budget cited"}
    assert restored.settle(resolve_by("r2t1"), report_id="r2t1") == expected
    assert restored.eligible_drafts() == ("r2t1",)


def test_tampered_sqlite_records_fail_closed(tmp_path: Path) -> None:
    path = tmp_path / "run.sqlite3"
    answered_ledger().save_sqlite(path)
    with sqlite3.connect(path) as db:
        body = db.execute("SELECT body FROM core_question_records WHERE kind='answers'").fetchone()
        db.execute("UPDATE core_question_records SET body=? WHERE kind='answers'",
                   (body[0].replace("claim check", ""),))
    with pytest.raises(CoreCompatError, match="digest mismatch"):
        QuestionLedger.load_sqlite(path)
    with pytest.raises(CoreCompatError, match="unreadable"):
        QuestionLedger.load_sqlite(tmp_path / "missing.sqlite3")


def test_questions_and_requirements_never_conflate() -> None:
    """Q1..Qn and U1..Un side by side: separate IDs, separate state, separate gates."""
    tracker = CatalogRequirementTracker(["Test login for SQLi"])
    questions = answered_ledger()
    assert [r.id for r in tracker.catalog()] == ["U1"]
    assert [q.id for q in questions.questions()] == ["Q1", "Q2"]

    assignment = CoreTaskAssignment("r3t1", "Write the final budget note", question_ids=("Q1",))
    intent = to_intent_task(assignment, profile_id="general")
    assert intent.requirement_ids == ()
    # The tracker needs U links on intents; a question link does not satisfy it.
    decision = PlannerDecision(round_index=3, action=PlannerAction.CONTINUE, summary="go",
                               intents=(intent,))
    assert any("needs requirement_ids" in e
               for e in tracker.validate_decision(decision, completed_intent_ids={}))
    with_q = PlannerDecision(
        round_index=3, action=PlannerAction.CONTINUE, summary="go",
        intents=(IntentTask(id="x", intent="Note", task="Note", instructions="", tools=(),
                            max_steps=1, max_tool_calls=0, requirement_ids=("Q1",)),),
    )
    assert any("unknown requirements" in e
               for e in tracker.validate_decision(with_q, completed_intent_ids={}))

    # Resolving every question does not close U1, and closing U1 does not resolve a question.
    assert questions.validate_judgments(resolve_by("r2t1"), action="complete",
                                        report_id="r2t1") == []
    questions.apply_judgments(resolve_by("r2t1"), action="complete", report_id="r2t1")
    done = PlannerDecision(round_index=3, action=PlannerAction.COMPLETE, summary="done",
                           proposed_outcome="achieved")
    assert tracker.validate_decision(done, completed_intent_ids={"r2t1": ()}) == [
        "unmet requirements: U1"]
    assert [row["status"] for row in tracker.state()] == ["open"]

    fresh = answered_ledger()
    closing_u1 = PlannerDecision(
        round_index=3, action=PlannerAction.COMPLETE, summary="done", proposed_outcome="achieved",
        requirement_closures=({"id": "U1", "status": "satisfied", "reports": ("i1",),
                               "reason": "verified"},),
    )
    assert tracker.validate_decision(closing_u1, completed_intent_ids={"i1": ("U1",)}) == []
    tracker.apply_decision(closing_u1)
    assert fresh.status("Q1")["status"] == "open"
    assert fresh.validate_judgments([], action="complete", report_id="r2t1") == [
        "complete requires a resolved judgment of Q1",
        "complete requires a resolved judgment of Q2",
    ]
    # Neither layer accepts the other's IDs.
    with pytest.raises(CoreCompatError):
        QuestionJudgment("U1", "resolved", "r2t1", "x")
    with pytest.raises(RequirementError):
        CatalogRequirementTracker(["a"]).register_requirements(["b"])


# =========================================================================== axis 5

LONG = "Finding sentence that explains the budget derivation in detail. " * 30


def packet(rnd: int, intent: str, finding: str, *, q: str = "Q1", clean: bool = True,
           ) -> dict[str, Any]:
    answer: dict[str, Any] = {"finding": finding, "sources": [f"alpha:{rnd}"]}
    if not clean:
        answer["gap"] = "beta unread"
    return {"round": rnd, "decision": {"summary": f"round {rnd}"},
            "intents": [{"id": intent, "stop": "completed", "answers": {q: answer}}]}


def history() -> list[dict[str, Any]]:
    return [packet(1, "r1t1", "A1 " + LONG), packet(2, "r2t1", "A2 " + LONG),
            packet(3, "r3t1", "A3 " + LONG)]


def size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False).encode())


VIEW = {"round_index": 4, "drafts": [], "pending_proposals": [],
        "question_ledger": {"Q1": {"status": "resolved", "by": "r3t1", "reason": "ok"}}}


def test_stage_and_restore_answers_detect_tampering() -> None:
    packets = history()
    original = copy.deepcopy(packets)
    staged, store = stage_answers(packets, min_bytes=100)
    assert packets == original  # not mutated
    ref = staged[0]["intents"][0]["answers"]["Q1"]["finding"]
    assert ref == {"answer_sha256": hashlib.sha256(("A1 " + LONG).encode()).hexdigest()}
    assert size(staged) < size(packets)
    assert restore_answers(staged, store) == original
    # Short findings stay inline.
    short, _ = stage_answers([packet(1, "w", "short")], min_bytes=100)
    assert short[0]["intents"][0]["answers"]["Q1"]["finding"] == "short"

    forged = copy.deepcopy(store)
    key = next(iter(forged))
    forged[key] = "A1 forged"
    with pytest.raises(CoreCompatError, match="mismatched"):
        restore_answers(staged, forged)
    with pytest.raises(CoreCompatError, match="missing"):
        restore_answers(staged, {})
    swapped = copy.deepcopy(staged)
    swapped[0]["intents"][0]["answers"]["Q1"]["finding"] = staged[1]["intents"][0]["answers"][
        "Q1"]["finding"]
    with pytest.raises(CoreCompatError, match="missing"):
        restore_answers(swapped, store)  # a digest is bound to its round, task and question
    bad = copy.deepcopy(staged)
    bad[0]["intents"][0]["answers"]["Q1"]["finding"]["extra"] = 1
    with pytest.raises(CoreCompatError, match="malformed"):
        restore_answers(bad, store)


def test_answer_cards_use_only_visible_answer_copies() -> None:
    p = packet(1, "r1t1", "finding", clean=False)
    p["intents"][0]["detail_text"] = "private worker text"
    p["intents"].append({"id": "r1t2", "stop": "completed", "answers": {"Q1": {"gap": "none"}}})
    cards = list(answer_cards(p))
    assert [c["id"] for c in cards] == ["r1t1"]
    assert cards[0]["clean"] is False and cards[0]["vis"] == "shareable"
    assert "detail_text" not in json.dumps(cards)


def test_pins_cover_drafts_proposals_judgments_and_open_answers() -> None:
    cards = [c for p in history() for c in answer_cards(p)]
    cards += list(answer_cards(packet(3, "r3t2", "x", q="Q2", clean=False)))
    view = {
        "round_index": 4, "drafts": ["r3t1"],
        "pending_proposals": [{"id": "p1", "origin": "r1t1"}],
        "question_ledger": {"Q1": {"status": "resolved", "by": "r2t1"},
                            "Q2": {"status": "open", "by": ""}},
    }
    # Q2 is open but its only answer is not clean: nothing to pin for it.
    assert BudgetedAnswerProjector.pins(view, cards) == {"r3t1", "r1t1", "r2t1"}
    view["question_ledger"]["Q1"] = {"status": "open", "by": ""}
    # Open Q1: the latest clean answer (r3t1) is pinned instead of the old by.
    assert BudgetedAnswerProjector.pins(view, cards) == {"r3t1", "r1t1"}


def test_nothing_folds_under_budget() -> None:
    projector = BudgetedAnswerProjector()
    packets = history()
    assert projector.project(packets, VIEW, threshold_bytes=size(packets)) == packets
    assert projector.preserved() == {}


def test_folds_old_settled_rounds_and_recalls_the_original_once() -> None:
    projector = BudgetedAnswerProjector()
    packets = history()
    budget = size(packets) - 100
    projected = projector.project(packets, VIEW, threshold_bytes=budget)
    assert size(projected) <= budget
    # Rounds 1 and 2 are old and settled; round 3 is protected (newest) and is the `by`.
    assert [("folded_answers" in p) for p in projected] == [True, True, False]
    assert projected[2] == packets[2]
    for p, full in zip(projected[:2], packets[:2], strict=True):
        assert "finding" not in p["intents"][0]["answers"]["Q1"]
        assert p["intents"][0]["answers"]["Q1"]["sources"] == full["intents"][0]["answers"][
            "Q1"]["sources"]
        assert p["decision"] == full["decision"]
        assert p["folded_answers"]["sha256"] == round_digest(answer_cards(full))
    assert projector.preserved() == {
        1: round_digest(answer_cards(packets[0])), 2: round_digest(answer_cards(packets[1]))}

    # Over the recall budget: fails without spending the turn's recall.
    with pytest.raises(AnswerBudgetError):
        projector.recall(projected, 1, budget_bytes=size(projected))
    recalled = projector.recall(projected, 1, budget_bytes=size(packets) + 200)
    restored = {k: v for k, v in recalled[0].items() if k != "recalled_answers"}
    assert restored == packets[0]
    assert recalled[0]["recalled_answers"]["sha256"] == round_digest(answer_cards(packets[0]))
    assert recalled[1:] == projected[1:]
    with pytest.raises(CoreCompatError, match="repeated"):
        projector.recall(projected, 2)
    with pytest.raises(CoreCompatError, match="repeated"):
        projector.recall(recalled, 2)

    # Next turn: the folded rounds keep byte-identical markers (stable prefix).
    later = packets + [packet(4, "r4t1", "A4 " + LONG)]
    view = {**VIEW, "round_index": 5}
    again = projector.project(later, view, threshold_bytes=size(later) - 100)
    assert json.dumps(again[:2]) == json.dumps(projected[:2])


def test_recall_fails_closed_on_tampering() -> None:
    packets = history()
    projector = BudgetedAnswerProjector()
    projected = projector.project(packets, VIEW, threshold_bytes=size(packets) - 100)
    with pytest.raises(CoreCompatError, match="unknown or repeated"):
        projector.recall(projected, 3)  # not folded
    tampered_full = copy.deepcopy(packets)
    tampered_full[0]["intents"][0]["answers"]["Q1"]["finding"] = "A1 rewritten"
    with pytest.raises(CoreCompatError, match="packet that was folded"):
        projector.recall(projected, 1, full_history=tampered_full)
    forged_marker = copy.deepcopy(projected)
    forged_marker[0]["folded_answers"]["sha256"] = round_digest(answer_cards(packets[1]))
    with pytest.raises(CoreCompatError, match="unknown or repeated"):
        projector.recall(forged_marker, 1)
    # Failed attempts did not spend the recall; the authoritative history restores it.
    recalled = projector.recall(projected, 1, full_history=packets)
    assert recalled[0]["intents"] == packets[0]["intents"]


def test_pinned_rounds_stay_and_budget_overflow_fails_closed() -> None:
    packets = history()
    # A pending proposal from r1t1 and the open-question pin keep their full answers.
    view = {"round_index": 4, "drafts": [], "pending_proposals": [{"id": "p1", "origin": "r1t1"}],
            "question_ledger": {"Q1": {"status": "resolved", "by": "r3t1"}}}
    projected = BudgetedAnswerProjector().project(packets, view,
                                                  threshold_bytes=size(packets) - 100)
    assert [("folded_answers" in p) for p in projected] == [False, True, False]

    drafts_view = {**view, "pending_proposals": [], "drafts": ["r1t1", "r2t1"]}
    with pytest.raises(AnswerBudgetError):
        BudgetedAnswerProjector().project(packets, drafts_view,
                                          threshold_bytes=size(packets) - 100)

    # Q2 is open and its latest clean answer is the round 1 one: round 1 stays.
    q2 = [packet(1, "r1t1", "A1 " + LONG, q="Q2"), packet(2, "r2t1", "A2 " + LONG),
          packet(3, "r3t1", "A3 " + LONG)]
    open_view = {"round_index": 4, "drafts": [], "pending_proposals": [],
                 "question_ledger": {"Q1": {"status": "resolved", "by": "r3t1"},
                                     "Q2": {"status": "open", "by": ""}}}
    projected = BudgetedAnswerProjector().project(q2, open_view, threshold_bytes=size(q2) - 100)
    assert [("folded_answers" in p) for p in projected] == [False, True, False]

    # Unclean (gap) answers never fold.
    gaps = [packet(1, "r1t1", "A1 " + LONG, clean=False), packet(2, "r2t1", "A2 " + LONG,
                                                                 clean=False),
            packet(3, "r3t1", "A3 " + LONG)]
    with pytest.raises(AnswerBudgetError):
        BudgetedAnswerProjector().project(gaps, VIEW, threshold_bytes=size(gaps) - 100)


def test_ledger_history_packets_feed_the_projector() -> None:
    ledger = answered_ledger()
    packets = ledger.history_packets()
    assert [p["round"] for p in packets] == [1, 2]
    r1 = packets[0]["intents"][0]
    assert r1["answers"]["Q1"] == {"finding": "Budget is 42", "sources": ["alpha:3"]}
    assert r1["answers"]["Q2"] == {"finding": "", "sources": [], "gap": "beta was not read"}
    proposal_ledger = proposals()
    view = ledger.planner_view(round_index=3, pending_proposals=proposal_ledger.pending_view())
    assert view["drafts"] == ["r2t1"]
    assert BudgetedAnswerProjector.pins(view, [c for p in packets for c in answer_cards(p)]) == {
        "r2t1", "r1t1"}


def test_projector_argument_checks() -> None:
    with pytest.raises(CoreCompatError, match="StablePrefixProjector"):
        BudgetedAnswerProjector(object())  # type: ignore[arg-type]
    projector = BudgetedAnswerProjector(StablePrefixProjector(protect_recent_rounds=1))
    with pytest.raises(CoreCompatError, match="positive"):
        projector.project(history(), VIEW, threshold_bytes=0)
    with pytest.raises(CoreCompatError, match="ascending"):
        projector.project(list(reversed(history())), VIEW, threshold_bytes=10**6)
    with pytest.raises(CoreCompatError, match="unknown or repeated"):
        projector.recall(history(), 1)


# =========================================================================== review fixes
# Regression cases for the Codex review of 89c28cc..e8ca13f (5 P1 + 1 P2). Each was written
# against e8ca13f and failed there.


def test_p1_apply_reviews_runs_the_full_decision_gate() -> None:
    ledger = proposals()
    unissued = [ProposalReview("p1", "adopt", "useful", ("ghost",)),
                ProposalReview("p2", "reject", "no")]
    with pytest.raises(CoreCompatError, match="issued in this decision"):
        ledger.apply_reviews(unissued, action="continue", issued_intent_ids={"w1"})
    on_complete = [ProposalReview("p1", "adopt", "useful", ("w1",)),
                   ProposalReview("p2", "reject", "no")]
    with pytest.raises(CoreCompatError, match="only allowed on continue"):
        ledger.apply_reviews(on_complete, action="complete", issued_intent_ids={"w1"})
    with pytest.raises(CoreCompatError, match="collection"):
        ledger.apply_reviews(on_complete, action="continue", issued_intent_ids="w1")
    with pytest.raises(TypeError):
        ledger.apply_reviews(on_complete)  # type: ignore[call-arg]
    assert [ledger.status(p) for p in ("p1", "p2")] == ["pending", "pending"]
    assert ledger.bound_intents("p1") == ()
    # Positive twin: the same reviews on continue with w1 issued.
    ledger.apply_reviews(on_complete, action="continue", issued_intent_ids={"w1"})
    assert (ledger.status("p1"), ledger.bound_intents("p1")) == ("adopted", ("w1",))


def _forge(records: dict[str, Any], change) -> dict[str, Any]:
    forged = copy.deepcopy(records)
    change(forged)
    return forged


def _set_status(q: str, **row: str):
    def change(records: dict[str, Any]) -> None:
        records["status"][q] = {"status": "open", "by": "", "reason": "", **row}
    return change


def _first_evidence(**fields: Any):
    def change(records: dict[str, Any]) -> None:
        records["answers"][0]["evidence"][0].update(fields)
    return change


@pytest.mark.parametrize(("change", "needle"), [
    (_set_status("Q1", status="excluded", reason="dropped"), "objective"),
    (_set_status("Q1", status="resolved", by="r1t1", reason="r"), None),  # r1t1 Q1 is eligible
    (_set_status("Q2", status="resolved", by="r1t1", reason="r"), "eligible"),
    (_set_status("Q2", status="resolved", by="r2t2", reason="r"), "eligible"),
    (_set_status("Q1", status="unresolved", by="r2t1", reason="r"), "only a resolved"),
    (_set_status("Q1", status="open", by="r2t1"), "open question"),
    (_set_status("Q1", status="blocked", reason=" "), "blank"),
    (_set_status("Q1", status="settled", reason="r"), "invalid question status"),
    (lambda r: r["questions"][1].update(origins="p1"), "origins must be a list"),
    (lambda r: r["questions"][0].update(origins=["p9"]), "objective question"),
    (lambda r: r["questions"].reverse(), "in order"),
    (lambda r: r["answers"][0].update(evidence=[]), "finding with evidence"),
    (lambda r: r["answers"][0].update(extra=1), "invalid answer record"),
    (_first_evidence(sha256="0" * 64), "source digest"),
    (_first_evidence(quote="Title"), "cited line"),
    (_first_evidence(line=0), "line must be"),
    (lambda r: r["status"].pop("Q2"), "do not match"),
])
def test_p1_from_records_revalidates_every_record(change, needle) -> None:
    records = answered_ledger().to_records()
    forged = _forge(records, change)
    if needle is None:
        assert QuestionLedger.from_records(forged).status("Q1")["by"] == "r1t1"
        return
    with pytest.raises(CoreCompatError, match=needle):
        QuestionLedger.from_records(forged)


def assigned_reads() -> dict[str, AccessLedger]:
    return {"r1t1": read_all("alpha", intent_id="r1t1"),
            "r2t1": read_all("alpha", "beta", intent_id="r2t1"),
            "r2t2": read_all(intent_id="r2t2")}


def test_p1_from_records_verifies_evidence_against_supplied_access() -> None:
    records = answered_ledger().to_records()
    reads = assigned_reads()
    assert QuestionLedger.from_records(records, run_id="run", access=reads).to_records() == records
    with pytest.raises(CoreCompatError, match="never successfully read"):
        wrong = {**reads, "r2t1": read_all("alpha", intent_id="r2t1")}
        QuestionLedger.from_records(records, run_id="run", access=wrong)
    with pytest.raises(CoreCompatError, match="no access ledger"):
        QuestionLedger.from_records(records, run_id="run", access={"r1t1": reads["r1t1"]})


def test_p1_sqlite_reload_rejects_a_forged_state_with_a_recomputed_digest(
    tmp_path: Path,
) -> None:
    path = tmp_path / "run.sqlite3"
    answered_ledger().save_sqlite(path)
    with sqlite3.connect(path) as db:
        status = json.loads(db.execute(
            "SELECT body FROM core_question_records WHERE kind='status'").fetchone()[0])
        status["Q1"] = {"status": "excluded", "by": "", "reason": "dropped"}
        db.execute("UPDATE core_question_records SET body=? WHERE kind='status'",
                   (json.dumps(status, sort_keys=True, separators=(",", ":")),))
        body = dict(db.execute("SELECT kind, body FROM core_question_records").fetchall())
        records = {"version": 1, **{k: json.loads(v) for k, v in body.items()}}
        forged = hashlib.sha256(json.dumps(records, ensure_ascii=False, sort_keys=True,
                                           separators=(",", ":")).encode()).hexdigest()
        db.execute("UPDATE core_question_meta SET value=? WHERE key='records_sha256'", (forged,))
        bound = hashlib.sha256(json.dumps(["run", forged], separators=(",", ":")).encode())
        db.execute("UPDATE core_question_meta SET value=? WHERE key='run_sha256'",
                   (bound.hexdigest(),))
    with pytest.raises(CoreCompatError, match="objective"):
        QuestionLedger.load_sqlite(path)
    # Twin: the untouched save reloads (and verifies against supplied reads).
    clean = tmp_path / "clean.sqlite3"
    answered_ledger().save_sqlite(clean)
    reads = assigned_reads()
    assert QuestionLedger.load_sqlite(clean, access=reads).eligible_drafts() == ("r2t1",)


def test_p1_restore_answers_accounts_for_every_staged_reference() -> None:
    packets = history()
    staged, store = stage_answers(packets)
    inline = copy.deepcopy(staged)
    inline[0]["intents"][0]["answers"]["Q1"]["finding"] = "A1 replaced inline"
    with pytest.raises(CoreCompatError, match="deleted or replaced inline"):
        restore_answers(inline, store)
    deleted = copy.deepcopy(staged)
    del deleted[1]["intents"][0]["answers"]["Q1"]["finding"]
    with pytest.raises(CoreCompatError, match="deleted or replaced inline"):
        restore_answers(deleted, store)
    dropped = copy.deepcopy(staged)[:2]
    with pytest.raises(CoreCompatError, match="deleted or replaced inline"):
        restore_answers(dropped, store)
    repeated = copy.deepcopy(staged)
    repeated[0]["intents"].append(copy.deepcopy(repeated[0]["intents"][0]))
    with pytest.raises(CoreCompatError, match="repeated"):
        restore_answers(repeated, store)
    assert restore_answers(staged, store) == packets  # twin


def test_p1_project_rejects_a_changed_previously_folded_round() -> None:
    projector = BudgetedAnswerProjector()
    packets = history()
    first = projector.project(packets, VIEW, threshold_bytes=size(packets) - 100)
    assert "folded_answers" in first[0]
    # Next turn round 1 is pinned (the native marker drops out) and its text was changed.
    changed = copy.deepcopy(packets)
    changed[0]["intents"][0]["answers"]["Q1"]["finding"] = "A1 rewritten " + LONG
    view = {**VIEW, "round_index": 5, "drafts": ["r1t1"]}
    with pytest.raises(CoreCompatError, match="previously folded round changed"):
        projector.project(changed, view, threshold_bytes=10**6)
    outside = copy.deepcopy(packets)
    outside[0]["decision"]["summary"] = "rewritten"
    with pytest.raises(CoreCompatError, match="previously folded round changed"):
        projector.project(outside, view, threshold_bytes=10**6)
    with pytest.raises(CoreCompatError, match="disappeared"):
        projector.project(packets[1:], view, threshold_bytes=10**6)
    # Twin: the unchanged round may be shown in full once pinned.
    again = projector.project(packets, view, threshold_bytes=10**6)
    assert again[0] == packets[0]


def test_p2_failed_project_leaves_no_projector_state_behind() -> None:
    native = StablePrefixProjector(protect_recent_rounds=1)
    projector = BudgetedAnswerProjector(native)
    packets = history()
    ok = projector.project(packets, VIEW, threshold_bytes=size(packets) * 2)
    assert native.folded == {}
    # Round 2 folds natively, but round 1 stays pinned and the result overflows.
    view = {**VIEW, "pending_proposals": [{"id": "p1", "origin": "r1t1"}]}
    before = copy.deepcopy(vars(native))
    with pytest.raises(AnswerBudgetError):
        projector.project(packets, view, threshold_bytes=size(packets) - 2500)
    assert vars(native) == before and native.folded == {}
    assert projector.preserved() == {}
    # The previous turn is still the active one: its exact history can still recall nothing
    # folded, and a fresh successful projection folds as usual.
    with pytest.raises(CoreCompatError, match="unknown or repeated"):
        projector.recall(ok, 2)
    projected = projector.project(packets, view, threshold_bytes=size(packets) - 100)
    assert [("folded_answers" in p) for p in projected] == [False, True, False]
    assert set(native.folded) == {2}


def test_p1_recall_validates_bytes_and_the_whole_packet_before_spending() -> None:
    packets = history()
    projector = BudgetedAnswerProjector()
    projected = projector.project(packets, VIEW, threshold_bytes=size(packets) - 100)
    with pytest.raises(CoreCompatError, match="system_bytes"):
        projector.recall(projected, 1, system_bytes=-10**9, budget_bytes=0)
    with pytest.raises(CoreCompatError, match="budget_bytes"):
        projector.recall(projected, 1, budget_bytes=-1)
    altered_view = copy.deepcopy(projected)
    altered_view[2]["decision"]["summary"] = "planner-visible text changed"
    with pytest.raises(CoreCompatError, match="unknown or repeated"):
        projector.recall(altered_view, 1)
    altered_full = copy.deepcopy(packets)
    altered_full[0]["decision"]["summary"] = "outside the answer cards"
    altered_full[0]["intents"][0]["note"] = "injected"
    # The answer-card digest does not see these fields; the full-packet digest does.
    assert round_digest(answer_cards(altered_full[0])) == round_digest(answer_cards(packets[0]))
    with pytest.raises(CoreCompatError, match="packet that was folded"):
        projector.recall(projected, 1, full_history=altered_full)
    # None of the failures spent the recall.
    recalled = projector.recall(projected, 1, full_history=packets)
    assert {k: v for k, v in recalled[0].items() if k != "recalled_answers"} == packets[0]


# =========================================================================== review round 2
# Regression cases for the Codex round 2 review of a60f364 (2 P1). Both failed at a60f364.


def test_p1_record_answer_rejects_a_second_content_under_one_source_id(tmp_path: Path) -> None:
    other_alpha = "Title\n\nThe budget is 99 units.\nSecond fact here.\n"
    ledger = QuestionLedger(run_id="run")
    ledger.open_question(Q1)
    ledger.record_answer(QuestionAnswer("Q1", "r1t1", 1, "Budget is 42", (ALPHA_LINE3,)),
                         access=read_all("alpha", intent_id="r1t1"))
    # A separate, internally valid AccessLedger that received other text under "alpha".
    forked = AccessLedger({"alpha": other_alpha}, run_id="run", intent_id="r1t2")
    forked.record_access("alpha", tool_name="read_document", ok=True,
                         returned_content=other_alpha)
    conflicting = QuestionAnswer("Q1", "r1t2", 1, "Budget is 99", (forked.locate("alpha", 3),))
    forked.verify_evidence_access(conflicting.evidence)  # valid on its own
    with pytest.raises(CoreCompatError, match="recorded source digest"):
        ledger.record_answer(conflicting, access=forked)
    assert [a.intent_id for a in ledger.answers()] == ["r1t1"]
    # Twin: another task that read the same alpha text is recorded, and the ledger that
    # settle() and save() accept also reloads.
    ledger.record_answer(QuestionAnswer("Q1", "r1t3", 1, "Budget is 42 units", (ALPHA_LINE3,)),
                         access=read_all("alpha", intent_id="r1t3"))
    judgment = [QuestionJudgment("Q1", "resolved", "r1t3", "cited")]
    assert ledger.settle(judgment, report_id="r1t3").passed
    path = tmp_path / "run.sqlite3"
    ledger.save_sqlite(path)
    assert QuestionLedger.load_sqlite(path).to_records() == ledger.to_records()


def _shared_answer_packets(ref_or_text: Any) -> list[dict[str, Any]]:
    shared = {"Q1": {"finding": ref_or_text, "sources": ["alpha:3"]}}
    return [{"round": 1, "intents": [
        {"id": "a", "stop": "completed", "answers": shared},
        {"id": "b", "stop": "completed", "answers": shared},
    ]}]


def test_p1_restore_answers_validates_every_aliased_reference() -> None:
    text = "A " + LONG
    digest = hashlib.sha256(text.encode()).hexdigest()
    ref = {"answer_sha256": digest}
    # Only intent a's answer was staged; b's reference (the same dict object) has no entry.
    only_a = {(1, "a", "Q1", digest): text}
    with pytest.raises(CoreCompatError, match="missing or mismatched"):
        restore_answers(_shared_answer_packets(ref), only_a)
    # Both staged: both references restore, each in its own dict.
    both = {**only_a, (1, "b", "Q1", digest): text}
    restored = restore_answers(_shared_answer_packets(ref), both)
    a_answers, b_answers = (t["answers"] for t in restored[0]["intents"])
    assert a_answers == b_answers == {"Q1": {"finding": text, "sources": ["alpha:3"]}}
    assert a_answers is not b_answers
    # A failed restore writes nothing into the caller's packets.
    packets = _shared_answer_packets(ref)
    with pytest.raises(CoreCompatError):
        restore_answers(packets, only_a)
    assert packets[0]["intents"][0]["answers"]["Q1"]["finding"] == ref


def test_p1_stage_answers_stages_each_aliased_answer() -> None:
    text = "A " + LONG
    packets = _shared_answer_packets(text)
    staged, store = stage_answers(packets)
    digest = hashlib.sha256(text.encode()).hexdigest()
    assert set(store) == {(1, "a", "Q1", digest), (1, "b", "Q1", digest)}
    assert restore_answers(staged, store) == json.loads(json.dumps(packets))
    with pytest.raises(CoreCompatError, match="JSON"):
        stage_answers([{"round": 1, "intents": [], "bad": {1, 2}}])


def test_repeated_work_errors_blocks_cross_round_repeats_and_unchanged_retries():
    from base_harness.core_compat_wiring import repeated_work_errors
    from base_harness.types import (
        IntentExecutionSummary,
        IntentTask,
        PlannerAction,
        PlannerDecision,
    )

    prior_task = IntentTask(
        id="r1_headers",
        intent="Check root security headers",
        task="Inspect HSTS and CSP headers on root",
        instructions="Fetch / and check headers.",
        profile_id="general",
        target="https://bank.ctype.cloud/",
        tools=(),
        max_steps=10,
        max_tool_calls=15,
    )
    prior_decision = PlannerDecision(
        round_index=1, action=PlannerAction.CONTINUE, summary="round 1", intents=(prior_task,),
    )
    prior_summary = IntentExecutionSummary(
        round_index=1, intent_id="r1_headers", intent=prior_task.intent,
        target=prior_task.target, final_text="done",
        worker_run_id="w1", stop_reason="completed", steps=2, tool_calls=2,
    )

    # Exact cross-round repeat without retry_of is refused.
    dup = IntentTask(
        id="r2_headers_again",
        intent="Check root security headers",
        task="Inspect HSTS and CSP headers on root.",  # normalized trailing period
        instructions="Fetch / and check headers",
        profile_id="general",
        target="https://bank.ctype.cloud/",
        tools=(),
        max_steps=10,
        max_tool_calls=15,
    )
    errs = repeated_work_errors((dup,), (prior_decision,), (prior_summary,))
    assert len(errs) == 1 and "repeats already-completed work from round 1" in errs[0]

    # Unchanged retry_of is refused (H28).
    unchanged_retry = IntentTask(
        id="r2_retry_same",
        intent=prior_task.intent,
        task=prior_task.task,
        instructions=prior_task.instructions,
        profile_id=prior_task.profile_id,
        target=prior_task.target,
        tools=(),
        max_steps=10,
        max_tool_calls=15,
        retry_of="r1_headers",
    )
    errs = repeated_work_errors((unchanged_retry,), (prior_decision,), (prior_summary,))
    assert len(errs) == 1
    assert "without changing task, instructions, profile, inputs, or budget" in errs[0]

    # Retry with changed method/instructions or larger budget is accepted.
    changed_retry = IntentTask(
        id="r2_retry_changed",
        intent=prior_task.intent,
        task=prior_task.task,
        instructions="Fetch / with custom Origin header and verify CORS.",
        profile_id=prior_task.profile_id,
        target=prior_task.target,
        tools=(),
        max_steps=10,
        max_tool_calls=15,
        retry_of="r1_headers",
    )
    assert repeated_work_errors((changed_retry,), (prior_decision,), (prior_summary,)) == []
