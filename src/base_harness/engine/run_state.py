"""Accumulate evidence, budgets and the state of an exploration run."""

from __future__ import annotations

import copy
from collections.abc import Mapping
from dataclasses import dataclass, replace
from enum import StrEnum
from threading import Lock
from typing import Any
from urllib.parse import parse_qs, parse_qsl, urlsplit

from base_harness.discovery_release import (
    DiscoveryReleasePolicy,
    ReleaseController,
    SealedRelease,
    public_artifacts,
    release_public_state,
    withhold_all_discoveries,
    withhold_matching,
)
from base_harness.discovery_release import SnapshotObserver as SnapshotObserver
from base_harness.intent_context import (
    ExclusionState,
    IntentContextSnapshot,
    IntentContextStore,
    LineageContractError,
    LineageRoundInput,
    RejectionCode,
    RoundMembership,
    SkipKind,
    normalize_skip_reason,
    rejected_id_placeholder,
)
from base_harness.protocols import (
    VulnerabilityRevalidator,
)
from base_harness.settlement import clean_tool_activities, specialist_proof_accepted
from base_harness.supersession import SUPERSESSION_RULE as SUPERSESSION_RULE
from base_harness.supersession import links_for_records, settled_superseded_ids
from base_harness.types import (
    ActivityRecord,
    AssurancePolicy,
    BolaApiCandidate,
    DiscoveredAsset,
    Discovery,
    E2EObservation,
    EvidenceSnapshot,
    ExplorationEdge,
    ExplorationNode,
    ExplorationState,
    Finding,
    FindingAssessment,
    IncompleteWork,
    IntentExecutionSummary,
    IntentTask,
    ObjectiveOutcome,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    RunLifecycleStatus,
    StopReason,
    SupersessionLink,
    SynthesisStatus,
    ToolStatus,
    Verdict,
    VerifierSubjectRejection,
    VulnerabilityRecord,
    VulnerabilityStatus,
    WorkerExecutionArtifact,
    XssCandidateAssessment,
    XssInputCandidate,
    add_token_counts,
    merge_e2e_observations,
    to_jsonable,
    token_usage_counts,
    token_usage_report,
)
from base_harness.verdict_tiers import (
    effective_finding,
    finalize_assessment,
    host_attestation_accepted,
    host_family_for_intent,
)


def _only_tool_errors(summary: IntentExecutionSummary) -> bool:
    """Tool activity happened, at least one tool errored, and nothing useful came out."""
    return (
        summary.tool_error_count > 0
        and not summary.findings
        and not any(act.status is ToolStatus.OK for act in summary.tool_activities)
    )


def _clean_http_target(raw_url: str) -> tuple[str, str, int, str] | None:
    """Compare the actual scheme, host, port and path, excluding probe query values."""
    if not isinstance(raw_url, str):
        return None
    try:
        parsed = urlsplit(raw_url.strip())
        scheme = parsed.scheme.lower()
        if (
            scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            return None
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    except ValueError:
        return None
    return scheme, parsed.hostname.lower(), port, parsed.path.rstrip("/") or "/"


def _query_values(raw_url: str) -> dict[str, tuple[str, ...]] | None:
    if _clean_http_target(raw_url) is None:
        return None
    try:
        query = urlsplit(raw_url).query
        return {
            key: tuple(values) for key, values in parse_qs(query, keep_blank_values=True).items()
        }
    except ValueError:
        return None


def _has_same_worker_get_query_probe(
    *,
    summary: IntentExecutionSummary,
    candidate: XssInputCandidate,
    finding: Finding,
    successful_ids: set[str],
    masked_transactions: Mapping[str, Mapping[str, Any]],
) -> bool:
    """Bind a GET/query finding to a changed parameter in captured baseline/probe traffic."""
    if candidate.method != "GET" or candidate.location != "query":
        return False
    target = _clean_http_target(candidate.url)
    if target is None:
        return False
    parameter = candidate.parameter

    eligible: dict[str, dict[str, tuple[str, ...]]] = {}
    for call_id, record in masked_transactions.items():
        if call_id not in successful_ids or not isinstance(record, Mapping):
            continue
        request = record.get("request")
        response = record.get("response")
        execution = record.get("execution")
        if (
            record.get("run_id") != summary.worker_run_id
            or record.get("transaction_id") != call_id
            or not isinstance(request, Mapping)
            or not isinstance(response, Mapping)
            or not isinstance(execution, Mapping)
            or request.get("method") != "GET"
            or type(response.get("status")) is not int
            or not 200 <= response["status"] < 300
            or execution.get("error") is not None
            or execution.get("timeout") is not False
        ):
            continue
        request_url = request.get("url")
        if _clean_http_target(request_url) != target:
            continue
        query = _query_values(request_url)
        if query is None or len(query.get(parameter, ())) != 1:
            continue
        eligible[call_id] = query

    # The reflected verifier records baseline, then probe, then browser evidence.
    # Its Finding.target deliberately omits the query, so only the referenced
    # HTTP transaction order and actual captured queries can identify the probe.
    evidenced_http_ids = [ref.call_id for ref in finding.evidence if ref.call_id in eligible]
    for probe_index in range(1, len(evidenced_http_ids)):
        probe_id = evidenced_http_ids[probe_index]
        probe_query = eligible[probe_id]
        probe_other = {key: val for key, val in probe_query.items() if key != parameter}
        for baseline_id in evidenced_http_ids[:probe_index]:
            baseline_query = eligible[baseline_id]
            baseline_other = {key: val for key, val in baseline_query.items() if key != parameter}
            if (
                baseline_other == probe_other
                and baseline_query[parameter] != probe_query[parameter]
            ):
                return True
    return False


def _assess_xss_candidate(
    intent: IntentTask,
    summary: IntentExecutionSummary,
    candidate: XssInputCandidate | None,
    masked_transactions: Mapping[str, Mapping[str, Any]],
) -> XssCandidateAssessment:
    """Adopt only a same-worker XSS finding with a matching target and successful evidence."""
    unverified = XssCandidateAssessment(
        candidate_id=intent.candidate_id,
        intent_id=intent.id,
        worker_run_id=summary.worker_run_id,
        verdict=Verdict.REVIEW,
        reason_code="XSS_CANDIDATE_UNVERIFIED",
    )
    if candidate is None or summary.intent_id != intent.id:
        return unverified
    clean_target = _clean_http_target(candidate.url)
    if clean_target is None:
        return unverified
    successful_ids = {
        activity.call_id for activity in summary.tool_activities if activity.status is ToolStatus.OK
    } & set(summary.evidence_ids)
    matched: list[Finding] = []
    for finding in summary.findings:
        refs = tuple(ref.call_id for ref in finding.evidence)
        if (
            finding.check != "xss"
            or not isinstance(finding.verdict, Verdict)
            or _clean_http_target(finding.target) != clean_target
            or not refs
            or any(not call_id or call_id not in successful_ids for call_id in refs)
        ):
            continue
        if finding.verdict in {Verdict.PASS, Verdict.FAIL} and not _has_same_worker_get_query_probe(
            summary=summary,
            candidate=candidate,
            finding=finding,
            successful_ids=successful_ids,
            masked_transactions=masked_transactions,
        ):
            continue
        matched.append(finding)
    if not matched or len({finding.verdict for finding in matched}) != 1:
        return unverified
    selected = matched[-1]
    return XssCandidateAssessment(
        candidate_id=intent.candidate_id,
        intent_id=intent.id,
        worker_run_id=summary.worker_run_id,
        verdict=selected.verdict,
        reason_code=selected.reason_code or "XSS_CANDIDATE_FINDING",
        evidence_call_ids=tuple(dict.fromkeys(ref.call_id for ref in selected.evidence)),
    )


class EntryState(StrEnum):
    """Journal-only state of one received intent (RFC v6, section 5.6); never emitted."""

    REJECTED_ID = "rejected_id"          # terminal; no attempt, no record
    RECEIVED = "received"
    RECORDED = "recorded"                # part of a decision passed to record_decision
    DISPATCHED = "dispatched"            # the worker call was started
    EXECUTED = "executed"                # terminal
    SKIPPED = "skipped"                  # terminal


_TERMINAL_STATES = frozenset({EntryState.REJECTED_ID, EntryState.EXECUTED, EntryState.SKIPPED})
# The skip kind follows from the state the entry had, never from the call site.
_KIND_FROM_STATE = {
    EntryState.RECEIVED: SkipKind.NOT_ADMITTED,
    EntryState.RECORDED: SkipKind.UNSTARTED,
    EntryState.DISPATCHED: SkipKind.NO_ARTIFACT,
}


@dataclass(slots=True)
class LineageJournalEntry:
    round_index: int
    entry_seq: int                       # position among this round's entries; never reused
    intent_id: str                       # the placeholder for REJECTED_ID
    attempt: int                         # 0 for REJECTED_ID; else 1 + earlier entries of the ID
    task: IntentTask | None              # effective task; the fitted task once dispatched
    state: EntryState
    skip_kind: SkipKind = SkipKind.NONE
    reason_code: str = ""
    summary_index: int = -1              # index into acc.summaries, or -1
    id_suppressed: bool = False          # set once, at G2, when a received ID is found excluded

    @property
    def public_id(self) -> str:
        if self.id_suppressed:
            return rejected_id_placeholder(self.round_index, self.entry_seq)
        return self.intent_id


class LineageJournal:
    """Append-only journal of every intent the engine received, guarded by its own lock."""

    def __init__(self) -> None:
        self.entries: list[LineageJournalEntry] = []
        self.lock = Lock()


def unconfirmed_required_work(spec, artifacts, incomplete_work):
    """Required work with no independently identifiable clean worker completion."""
    incomplete_ids = {w.intent_id for w in incomplete_work}
    completed_ids = {
        intent_id
        for intent_id, artifact in artifacts.items()
        if (s := artifact.summary) is not None
        and s.intent_id == intent_id == artifact.intent_id
        and artifact.result.stop_reason is StopReason.COMPLETED
        and s.stop_reason is StopReason.COMPLETED
        and not (artifact.result.error or s.error or s.tool_error_count)
        and intent_id not in incomplete_ids
        and clean_tool_activities(s.tool_activities)
    }
    return [work for work, ids in spec.required_work.items() if completed_ids.isdisjoint(ids)]


class TokenUsageLedger:
    """Thread-safe sum of the LLM token counts one engine run observed, per role.

    Planner rounds and concurrent workers report from their own threads, some of them after
    the engine stopped waiting for them, so every update and read takes the lock. A usage is
    counted where its model call returned: tokens of a worker that failed before returning a
    result, or of a model call still in flight when the run settled, are not known here.
    """

    def __init__(self) -> None:
        self._lock = Lock()
        self._counts: dict[str, dict[str, int]] = {}
        self._by_round: dict[int, dict[str, dict[str, int]]] = {}

    def add(self, role: str, usage: Any, *, round_index: int | None = None) -> None:
        """Add one usage mapping; malformed input adds nothing and never raises."""
        try:
            counts = token_usage_counts(usage)
        except Exception:  # an exotic Mapping must not fail the run that carried it
            return
        if not counts:
            return
        with self._lock:
            totals = self._counts.setdefault(role, {})
            add_token_counts(totals, counts)
            if type(round_index) is int and round_index >= 0:
                round_roles = self._by_round.setdefault(round_index, {})
                round_totals = round_roles.setdefault(role, {})
                add_token_counts(round_totals, counts)

    def report(self) -> dict[str, dict[str, int]] | None:
        """The publishable `token_usage` object, or None when no token was counted."""
        with self._lock:
            snapshot = {role: dict(counts) for role, counts in self._counts.items()}
        return token_usage_report(snapshot)

    def report_by_round(self) -> dict[str, dict[str, dict[str, int]]] | None:
        """Per-round publishable token usage keyed by round number string (`"1"`, `"2"`, ...)."""
        with self._lock:
            snapshot = {
                rnd: {role: dict(counts) for role, counts in roles.items()}
                for rnd, roles in sorted(self._by_round.items())
            }
        rounds: dict[str, dict[str, dict[str, int]]] = {}
        for rnd, roles in snapshot.items():
            rep = token_usage_report(roles)
            if rep is not None:
                rounds[str(rnd)] = rep
        return rounds or None


class _RunAccumulator:
    """Owns incremental ExplorationState, VulnerabilityRecord, and EvidenceSnapshot updates."""

    def __init__(
        self, run_id: str, spec: ObjectiveSpec, assurance_policy: AssurancePolicy | None = None,
        discovery_release: DiscoveryReleasePolicy | None = None,
    ) -> None:
        self.run_id = run_id
        # Iter43 slice C: the discovery release state. Without a policy it releases nothing.
        self.release = ReleaseController(discovery_release)
        # Tier-aware run when set: every finding occurrence is finalized here before it is
        # recorded, and the public state carries only finalized findings. None is the legacy
        # engine, which publishes worker findings as they are and no tier data.
        self.assurance_policy = assurance_policy
        # Finalized findings in recording order, and per worker (public views only). The
        # worker's own findings stay in `findings`, `summaries` and `worker_artifacts`: they
        # are the private input of settlement, coverage and planning.
        self.public_findings: list[Finding] = []
        self._public_worker_findings: dict[tuple[str, str], tuple[Finding, ...]] = {}
        self._xss_evidence_progress_only = (
            spec.metadata.get("scan_profiles") == "xss_proof"
            or spec.metadata.get("goal_kind") == "xss_execution"
        )
        self.round_index = 0
        self.steps_used = 0
        self.tool_calls_used = 0
        self.planner_steps_used = 0
        self.planner_tool_calls_used = 0
        self.token_usage = TokenUsageLedger()
        self.intents_executed = 0
        self.reserved_intents = 0
        self.reserved_steps = 0
        self.reserved_tool_calls = 0
        self.no_progress_rounds = 0
        self.last_no_progress_candidates: tuple[tuple[Any, ...], ...] | None = None
        self.decisions: list[PlannerDecision] = []
        self.summaries: list[IntentExecutionSummary] = []
        self.assets: list[DiscoveredAsset] = []
        self.nodes: list[ExplorationNode] = []
        self.edges: list[ExplorationEdge] = []
        self.activity: list[ActivityRecord] = []
        self.findings: list[Finding] = []
        self.vulnerabilities: list[VulnerabilityRecord] = []
        self.snapshots: list[EvidenceSnapshot] = []
        self.worker_artifacts: dict[str, WorkerExecutionArtifact] = {}
        self.skipped_intent_ids: list[str] = []
        self.active_intent_ids: set[str] = set()
        self.incomplete_work: list[IncompleteWork] = []
        self.final_synthesis = ""
        self.synthesis_status = SynthesisStatus.NOT_ATTEMPTED
        self.assessed_outcome: ObjectiveOutcome | None = None
        # Diagnostics only (not part of ExplorationState): work abandoned on a deadline and what
        # arrived from it later.
        self.abandoned_intents = 0
        self.late_results_discarded = 0
        self.late_events_dropped = 0
        # Intent-lineage journal (RFC v6, section 5.6); None in legacy mode, where the note_*
        # methods do only what the call sites did before.
        self.lineage_journal: LineageJournal | None = None
        # Iter42 supersession as of the latest issued round input (planner and retry ledger
        # projections only); the published relation is `report_supersession`'s.
        self.supersession: tuple[SupersessionLink, ...] = ()
        # Host-private verifier subjects by vulnerability ID (tier-aware runs only): what
        # `supersession.subject_key` reads for a verifier row. Never part of a record, a
        # finding or any public view.
        # Vulnerability ID -> the verifier's subject or its explicit rejection (never public).
        self._verifier_subjects: dict[str, Mapping[str, Any] | VerifierSubjectRejection] = {}

        self._seen_assets: set[tuple[str, str]] = set()
        self.input_candidates: list[XssInputCandidate] = []
        self._seen_input_candidate_ids: set[str] = set()
        self._seen_discovery_ids: set[str] = set()
        self.candidate_assessments: list[XssCandidateAssessment] = []
        self.bola_candidates: list[BolaApiCandidate] = []
        self._seen_bola_candidate_ids: set[str] = set()
        self.e2e_observations: list[E2EObservation] = []
        self._seen_e2e_keys: set[tuple[str, str]] = set()
        self._seen_nodes: set[str] = set()
        self._seen_edges: set[tuple[str, str, str]] = set()
        self._seen_text_signatures: set[tuple[str, str]] = set()
        self._seen_tool_observations: set[tuple[str, str, str]] = set()
        self._seen_transactions: set[tuple[str, str]] = set()
        self._seen_finding_signatures: set[tuple[str, str, str, str, str]] = set()

        objective_node = f"objective:{run_id}"
        self._add_node(
            ExplorationNode(
                node_id=objective_node,
                kind="objective",
                label=spec.objective,
                metadata=to_jsonable(spec.scope),
            )
        )
        for url in spec.scope.target_urls:
            self._add_asset(
                DiscoveredAsset(kind="target", value=url, source_intent_id="scope"),
                parent_node=objective_node,
                relation="seeded",
            )

    def reserve(self, intents: int, steps: int, tool_calls: int) -> None:
        self.reserved_intents += intents
        self.reserved_steps += steps
        self.reserved_tool_calls += tool_calls

    def release_reservation(self, intents: int, steps: int, tool_calls: int) -> None:
        self.reserved_intents = max(0, self.reserved_intents - intents)
        self.reserved_steps = max(0, self.reserved_steps - steps)
        self.reserved_tool_calls = max(0, self.reserved_tool_calls - tool_calls)

    def _add_node(self, node: ExplorationNode) -> None:
        if node.node_id not in self._seen_nodes:
            self._seen_nodes.add(node.node_id)
            self.nodes.append(node)

    def _add_edge(self, source_id: str, target_id: str, relation: str) -> None:
        key = (source_id, target_id, relation)
        if key not in self._seen_edges:
            self._seen_edges.add(key)
            self.edges.append(ExplorationEdge(source_id, target_id, relation))

    def _add_asset(self, asset: DiscoveredAsset, *, parent_node: str, relation: str) -> bool:
        key = (asset.kind, asset.value)
        node_id = f"asset:{asset.kind}:{asset.value}"
        self._add_node(ExplorationNode(node_id=node_id, kind="asset", label=asset.value))
        self._add_edge(parent_node, node_id, relation)
        if key in self._seen_assets:
            return False
        self._seen_assets.add(key)
        self.assets.append(asset)
        return True

    def add_incomplete(
        self,
        intent_id: str,
        round_index: int,
        reason: str,
        detail: str = "",
        tool_error_count: int = 0,
    ) -> None:
        self.incomplete_work.append(
            IncompleteWork(intent_id, round_index, reason, detail[:300], tool_error_count)
        )

    def review_required_work(self, spec: ObjectiveSpec) -> None:
        """Record unmet obligations at settlement; never schedule work from this review."""
        if not spec.required_work:
            return
        for work_id in unconfirmed_required_work(spec, self.worker_artifacts, self.incomplete_work):
            self.add_incomplete(
                work_id,
                self.round_index,
                "required_work_unfinished",
                "No clean completion recorded for: " + ", ".join(spec.required_work[work_id]),
            )

    def record_planner_cost(self, steps: int, tool_calls: int) -> None:
        self.planner_steps_used += steps
        self.planner_tool_calls_used += tool_calls
        self.steps_used += steps
        self.tool_calls_used += tool_calls

    def record_decision(self, decision: PlannerDecision) -> None:
        """Record the EFFECTIVE decision (post-fit intents) in state and the exploration graph."""
        self.decisions.append(decision)
        objective_node = f"objective:{self.run_id}"
        for item in decision.intents:
            intent_node = f"intent:{item.id}"
            self._add_node(
                ExplorationNode(
                    node_id=intent_node,
                    kind="intent",
                    label=item.intent,
                    metadata={
                        "round": decision.round_index,
                        "target": item.target,
                        "candidate_id": item.candidate_id,
                    },
                )
            )
            self._add_edge(objective_node, intent_node, "scheduled")
            if item.candidate_id in self._seen_input_candidate_ids:
                self._add_edge(
                    f"input_candidate:{item.candidate_id}", intent_node, "selected_for_assessment"
                )
            if item.target:
                self._add_asset(
                    DiscoveredAsset(kind="target", value=item.target, source_intent_id=item.id),
                    parent_node=intent_node,
                    relation="targeted",
                )
            for identifier in item.discovery_ids:
                if identifier in self._seen_discovery_ids:
                    self._add_edge(f"discovery:{identifier}", intent_node, "followed_by")
        journal = self.lineage_journal
        if journal is not None:
            recorded = {item.id for item in decision.intents}
            with journal.lock:
                for entry in journal.entries:
                    if (
                        entry.round_index == decision.round_index
                        and entry.state is EntryState.RECEIVED
                        and entry.intent_id in recorded
                    ):
                        entry.state = EntryState.RECORDED

    # ------------------------------------------------------------------ lineage journal

    def enable_lineage(self) -> None:
        """Start the journal. Lineage never starts on a resumed or non-empty state (R9)."""
        if self.decisions or self.summaries or self.skipped_intent_ids:
            raise LineageContractError("lineage unavailable on resumed state")
        self.lineage_journal = LineageJournal()

    def _journal_entry(self, round_index: int | None, intent_id: str) -> LineageJournalEntry | None:
        """Caller holds the journal lock: the latest non-terminal entry of the ID, else the
        latest entry of the ID (in `round_index` when given)."""
        journal = self.lineage_journal
        assert journal is not None
        matches = [
            entry for entry in journal.entries
            if entry.intent_id == intent_id
            and (round_index is None or entry.round_index == round_index)
        ]
        live = [entry for entry in matches if entry.state not in _TERMINAL_STATES]
        if live:
            return live[-1]
        return matches[-1] if matches else None

    def note_received(self, task: IntentTask, round_index: int) -> LineageJournalEntry:
        journal = self.lineage_journal
        if journal is None:
            raise LineageContractError("lineage journal is not enabled")
        with journal.lock:
            entry = LineageJournalEntry(
                round_index=round_index,
                entry_seq=sum(1 for item in journal.entries if item.round_index == round_index),
                intent_id=task.id,
                attempt=1 + sum(
                    1 for item in journal.entries
                    if item.intent_id == task.id and item.state is not EntryState.REJECTED_ID
                ),
                task=task,
                state=EntryState.RECEIVED,
            )
            journal.entries.append(entry)
            return entry

    def note_rejected_id(
        self, index: int, round_index: int, code: RejectionCode,
    ) -> LineageJournalEntry:
        journal = self.lineage_journal
        if journal is None:
            raise LineageContractError("lineage journal is not enabled")
        with journal.lock:
            entry_seq = sum(1 for item in journal.entries if item.round_index == round_index)
            entry = LineageJournalEntry(
                round_index=round_index, entry_seq=entry_seq,
                intent_id=rejected_id_placeholder(round_index, entry_seq), attempt=0,
                task=None, state=EntryState.REJECTED_ID, reason_code="input_unavailable",
            )
            journal.entries.append(entry)
            return entry

    def note_dispatched(
        self, intent_id: str, task: IntentTask, round_index: int | None = None,
    ) -> None:
        journal = self.lineage_journal
        if journal is None:
            return
        with journal.lock:
            entry = self._journal_entry(round_index, intent_id)
            if entry is not None and entry.state is EntryState.RECORDED:
                entry.state = EntryState.DISPATCHED
                entry.task = task

    def note_executed(
        self, intent_id: str, summary_index: int, round_index: int | None = None,
    ) -> None:
        journal = self.lineage_journal
        if journal is None:
            return
        with journal.lock:
            entry = self._journal_entry(round_index, intent_id)
            if entry is not None and entry.state not in _TERMINAL_STATES:
                entry.state = EntryState.EXECUTED
                entry.summary_index = summary_index

    def note_skipped(
        self, intent_id: str, round_index: int, reason_code: str, *, public_id: str | None = None,
    ) -> str:
        """The baseline `skipped_intent_ids` append, then the journal transition to SKIPPED with
        the kind derived from the state the entry had. Returns the ID that was appended."""
        journal = self.lineage_journal
        if journal is None:
            appended = public_id or intent_id
            self.skipped_intent_ids.append(appended)
            return appended
        with journal.lock:
            entry = self._journal_entry(round_index, intent_id)
            appended = public_id or (entry.public_id if entry is not None else intent_id)
            self.skipped_intent_ids.append(appended)
            if entry is not None and entry.state not in _TERMINAL_STATES:
                entry.skip_kind = _KIND_FROM_STATE[entry.state]
                entry.state = EntryState.SKIPPED
                entry.reason_code = normalize_skip_reason(reason_code)
            return appended

    def suppress_id(self, round_index: int, intent_id: str) -> str:
        """G2 found a received ID excluded: public outputs use the placeholder from now on."""
        journal = self.lineage_journal
        if journal is None:
            raise LineageContractError("lineage journal is not enabled")
        with journal.lock:
            entry = self._journal_entry(round_index, intent_id)
            if entry is None or entry.state is EntryState.REJECTED_ID:
                raise LineageContractError("no received entry for a suppressed ID")
            entry.id_suppressed = True
            return entry.public_id

    def settle(self, through_round: int, cancelled: bool) -> None:
        """Every non-terminal entry of a round <= through_round becomes SKIPPED (kind from its
        state, reason cancelled or unsettled). Writes no canonical state (I13)."""
        journal = self.lineage_journal
        if journal is None:
            return
        with journal.lock:
            for entry in journal.entries:
                if entry.round_index <= through_round and entry.state not in _TERMINAL_STATES:
                    entry.skip_kind = _KIND_FROM_STATE[entry.state]
                    entry.state = EntryState.SKIPPED
                    entry.reason_code = "cancelled" if cancelled else "unsettled"

    def lineage_pending(self, round_index: int) -> tuple[str, ...]:
        """IDs of the round's received entries that are not terminal yet."""
        journal = self.lineage_journal
        if journal is None:
            return ()
        with journal.lock:
            return tuple(
                entry.intent_id for entry in journal.entries
                if entry.round_index == round_index and entry.state not in _TERMINAL_STATES
            )

    def lineage_entries(self, through_round: int) -> list[LineageJournalEntry]:
        """Entries of rounds <= through_round in ledger order (round_index, entry_seq)."""
        journal = self.lineage_journal
        if journal is None:
            return []
        with journal.lock:
            return sorted(
                (entry for entry in journal.entries if entry.round_index <= through_round),
                key=lambda entry: (entry.round_index, entry.entry_seq),
            )

    def lineage_membership(self, through_round: int) -> RoundMembership:
        """Membership of prior rounds derived from the journal (section 4.1), never the store."""
        executed: list[tuple[str, str, int]] = []
        skipped: list[tuple[str, int, SkipKind]] = []
        for entry in self.lineage_entries(through_round):
            if entry.state is EntryState.EXECUTED:
                worker = (
                    self.summaries[entry.summary_index].worker_run_id
                    if 0 <= entry.summary_index < len(self.summaries) else ""
                )
                executed.append((entry.intent_id, worker, entry.attempt))
            elif entry.state is EntryState.SKIPPED:
                skipped.append((entry.intent_id, entry.attempt, entry.skip_kind))
        return RoundMembership(tuple(executed), tuple(skipped))

    def lineage_final_ids(self) -> frozenset[str]:
        """IDs that cannot be proposed again: part of a recorded decision, with a summary, or
        journaled past receipt; an ID only ever `not_admitted` stays reusable."""
        final = {item.id for decision in self.decisions for item in decision.intents}
        final.update(summary.intent_id for summary in self.summaries)
        journal = self.lineage_journal
        if journal is not None:
            with journal.lock:
                final.update(
                    entry.intent_id for entry in journal.entries
                    if entry.state not in (EntryState.REJECTED_ID, EntryState.RECEIVED)
                    and not (
                        entry.state is EntryState.SKIPPED
                        and entry.skip_kind is SkipKind.NOT_ADMITTED
                    )
                )
        return frozenset(final)

    def discovery_records(
        self, extra: tuple[IntentExecutionSummary, ...] = ()
    ) -> tuple[Discovery, ...]:
        """Every recorded discovery, released or not (private)."""
        return tuple(
            record for summary in (*self.summaries, *extra) for record in summary.discoveries
        )

    def refresh_release(self) -> None:
        """A release handoff (H2 to H7): decide every record not yet withheld."""
        self.release.refresh(self.discovery_records())

    def seal_release(self, final_status: RunLifecycleStatus, final_error: str) -> SealedRelease:
        """The one sealed decision of the run's end (failure projection for FAILED)."""
        return self.release.seal(
            self.discovery_records(),
            failed=final_status is RunLifecycleStatus.FAILED,
            error=final_error,
        )

    def released_discovery_ids(self) -> frozenset[str]:
        """IDs the current (or sealed) release state releases."""
        sealed = self.release.sealed
        release = self.release.state
        if (sealed is not None and sealed.failure) or release.suspended:
            return frozenset()
        return frozenset(
            r.discovery_id for r in self.discovery_records()
            if r.discovery_id not in release.withheld_ids
        )

    def public_decision_texts(self, decision: PlannerDecision) -> tuple[str, str]:
        """`summary` and `stop_reason` as a public event may carry them (rule D, H7).

        An ABORT ends the run FAILED and the seal withholds every record moments later, so
        its texts are checked against every record; any other decision against the records
        that are not released now."""
        records = self.discovery_records()
        if decision.action is not PlannerAction.ABORT:
            released = self.released_discovery_ids()
            records = tuple(r for r in records if r.discovery_id not in released)
        return (
            withhold_matching(decision.summary, records),
            withhold_matching(decision.stop_reason, records),
        )

    def record_summary(
        self,
        intent: IntentTask,
        summary: IntentExecutionSummary,
        masked_transactions: Mapping[str, Mapping[str, Any]] | None = None,
    ) -> bool:
        # H1: the incoming records are decided before any reader can see them.
        self.release.refresh(self.discovery_records((summary,)))
        self.steps_used += summary.steps
        self.tool_calls_used += summary.tool_calls
        self.intents_executed += 1
        self.summaries.append(summary)

        intent_node = f"intent:{intent.id}"
        new_assets = False

        def url_shape(raw: str) -> tuple[str, frozenset[str]] | None:
            # The endpoint without its query values: the URL text before "?" and after "#",
            # and the set of query parameter names. None when the URL has no query.
            try:
                parts = urlsplit(raw)
            except ValueError:
                return None
            if not parts.query:
                return None
            names = frozenset(
                name for name, _ in parse_qsl(parts.query, keep_blank_values=True)
            )
            return f"{raw.partition('?')[0]}#{parts.fragment}", names

        # A URL that differs from a recorded one only in its query values (pagination, a probe
        # or attack payload) is the same endpoint for the planner: it is recorded under the
        # first such URL, so the asset list does not grow with every value. A different set
        # of parameter names is a different asset.
        url_shapes: dict[tuple[str, frozenset[str]], str] = {}
        for asset in self.assets:
            if asset.kind == "url" and (shape := url_shape(asset.value)) is not None:
                url_shapes.setdefault(shape, asset.value)
        for value in summary.discovered_assets:
            kind = "url" if value.startswith(("http://", "https://")) else "asset"
            if kind == "url" and (shape := url_shape(value)) is not None:
                value = url_shapes.setdefault(shape, value)
            if self._add_asset(
                DiscoveredAsset(kind=kind, value=value, source_intent_id=intent.id),
                parent_node=intent_node,
                relation="observed",
            ):
                new_assets = True

        new_discoveries = False
        for discovery in summary.discoveries:
            discovery_node = f"discovery:{discovery.discovery_id}"
            self._add_node(
                ExplorationNode(
                    node_id=discovery_node,
                    kind="discovery",
                    # Written once: the kind only. The public projection labels a released
                    # node `kind value` (cut at 200 chars).
                    label=discovery.kind,
                    metadata={"in_scope": discovery.in_scope},
                )
            )
            self._add_edge(intent_node, discovery_node, "recorded")
            if discovery.discovery_id not in self._seen_discovery_ids:
                self._seen_discovery_ids.add(discovery.discovery_id)
                new_discoveries = True

        new_input_candidates = False
        for candidate in summary.discovered_input_candidates:
            candidate_node = f"input_candidate:{candidate.candidate_id}"
            self._add_node(
                ExplorationNode(
                    node_id=candidate_node,
                    kind="input_candidate",
                    label=f"{candidate.method} {candidate.location}:{candidate.parameter}",
                    metadata={"url": candidate.url},
                )
            )
            self._add_edge(intent_node, candidate_node, "discovered")
            if candidate.candidate_id in self._seen_input_candidate_ids:
                continue
            self._seen_input_candidate_ids.add(candidate.candidate_id)
            self.input_candidates.append(candidate)
            new_input_candidates = True

        for candidate in summary.discovered_bola_candidates:
            if candidate.candidate_id in self._seen_bola_candidate_ids:
                continue
            self._seen_bola_candidate_ids.add(candidate.candidate_id)
            self.bola_candidates.append(candidate)
            new_assets = True

        if summary.e2e_observations:
            has_new_e2e_key = False
            for obs in summary.e2e_observations:
                if not obs.url:
                    continue
                for field in obs.fields:
                    if (
                        field.selector
                        and field.verdict in {"transformed", "plain", "not_sent", "unknown"}
                        and (obs.url, field.selector) not in self._seen_e2e_keys
                    ):
                        self._seen_e2e_keys.add((obs.url, field.selector))
                        has_new_e2e_key = True
            merged = merge_e2e_observations(
                self.e2e_observations, summary.e2e_observations, limit=50
            )
            if merged != tuple(self.e2e_observations):
                self.e2e_observations = list(merged)
            if has_new_e2e_key:
                new_assets = True

        if intent.candidate_id:
            selected_candidate = next(
                (
                    item
                    for item in self.input_candidates
                    if item.candidate_id == intent.candidate_id
                ),
                None,
            )
            self.candidate_assessments.append(
                _assess_xss_candidate(
                    intent, summary, selected_candidate, masked_transactions or {}
                )
            )

        new_observations = False
        for act in summary.tool_activities:
            self.activity.append(
                ActivityRecord(
                    round_index=summary.round_index,
                    intent_id=summary.intent_id,
                    worker_run_id=summary.worker_run_id,
                    action=act.tool_name,
                    status=act.status.value,
                    detail=act.preview[:200],
                )
            )
            if act.status is ToolStatus.OK:
                obs_sig = (act.tool_name, act.target.strip(), act.preview.strip())
                if obs_sig not in self._seen_tool_observations:
                    self._seen_tool_observations.add(obs_sig)
                    new_observations = True

        login_failures = [
            act
            for act in summary.tool_activities
            if act.tool_name == "browser_login" and act.status is not ToolStatus.OK
        ]
        if login_failures:
            self.add_incomplete(
                intent.id,
                summary.round_index,
                "authentication_failed",
                login_failures[-1].preview or "browser login did not complete",
                len(login_failures),
            )

        new_transactions = False
        for transaction_id in summary.transaction_ids:
            tx_sig = (summary.worker_run_id, transaction_id)
            if tx_sig not in self._seen_transactions:
                self._seen_transactions.add(tx_sig)
                new_transactions = True
        if not summary.tool_activities:
            self.activity.append(
                ActivityRecord(
                    round_index=summary.round_index,
                    intent_id=summary.intent_id,
                    worker_run_id=summary.worker_run_id,
                    action="worker_finish",
                    status=summary.stop_reason.value,
                    detail=summary.error or summary.final_text[:200],
                )
            )

        new_findings = False
        for finding in summary.findings:
            sig = (
                finding.check,
                finding.verdict.value,
                finding.target,
                finding.reason_code,
                finding.title,
            )
            if sig not in self._seen_finding_signatures:
                self._seen_finding_signatures.add(sig)
                new_findings = True

        novel_text = False
        text_sig = (summary.target.strip(), summary.final_text.strip())
        if (
            summary.stop_reason is not StopReason.MODEL_REFUSED
            and text_sig[1]
            and text_sig not in self._seen_text_signatures
        ):
            self._seen_text_signatures.add(text_sig)
            novel_text = True

        if summary.tool_error_count and _only_tool_errors(summary):
            if not login_failures:
                self.add_incomplete(
                    intent.id,
                    summary.round_index,
                    "tool_errors",
                    summary.error or f"{summary.tool_error_count} tool error(s), no useful output",
                    summary.tool_error_count,
                )
            return False
        if summary.stop_reason is not StopReason.COMPLETED:
            stop_incomplete_reason = {
                StopReason.TIMEOUT: "timeout",
                StopReason.MODEL_REFUSED: "model_refused",
            }.get(summary.stop_reason, "worker_stopped")
            self.add_incomplete(
                intent.id,
                summary.round_index,
                stop_incomplete_reason,
                summary.error or summary.stop_reason.value,
                summary.tool_error_count,
            )
        if self._xss_evidence_progress_only or intent.profile_id == "xss_proof":
            # An XSS worker can describe a different candidate each round without making a
            # request.  Only new tool-backed observations count as exploration progress.
            tool_output_seen = new_transactions or any(
                act.status is ToolStatus.OK for act in summary.tool_activities
            )
            progressed = (
                new_transactions
                or new_observations
                or (tool_output_seen and (
                    new_findings or new_assets or new_discoveries or new_input_candidates
                ))
            )
        else:
            progressed = (
                new_findings
                or new_transactions
                or new_assets
                or new_discoveries
                or new_input_candidates
                or new_observations
                or novel_text
            )
        if not progressed and summary.stop_reason is StopReason.COMPLETED:
            candidate = summary.target.strip() or summary.intent.strip()
            self.add_incomplete(
                intent.id,
                summary.round_index,
                "no_progress",
                (
                    f"candidate produced no new evidence: {candidate}"
                    if candidate
                    else "candidate produced no new evidence"
                ),
                summary.tool_error_count,
            )
        return progressed

    def record_findings_and_snapshots(
        self,
        intent: IntentTask,
        artifact: WorkerExecutionArtifact,
        *,
        revalidator: VulnerabilityRevalidator | None,
    ) -> list[VulnerabilityRecord]:
        created: list[VulnerabilityRecord] = []
        intent_node = f"intent:{intent.id}"
        policy = self.assurance_policy
        candidates = artifact.result.assessments
        finalized: list[Finding] = []
        host_family = host_family_for_intent(
            profile_id=intent.profile_id,
            candidate_id=intent.candidate_id,
            bola_candidate_id=intent.bola_candidate_id,
            xss_chain=intent.xss_chain,
        )
        summary = artifact.summary
        ok_calls = {
            activity.call_id: activity.tool_name
            for activity in (summary.tool_activities if summary is not None else ())
            if activity.status is ToolStatus.OK
        }
        citable = set(summary.evidence_ids) if summary is not None else set()
        for idx, proposed in enumerate(artifact.result.findings):
            # The worker's own finding: private input of settlement, coverage and planning.
            self.findings.append(proposed)

            # Snapshots are built first; finalization reads only them and host-owned records.
            finding_snaps: list[EvidenceSnapshot] = []
            for ref in proposed.evidence:
                tx = artifact.masked_transactions.get(ref.call_id)
                snap = EvidenceSnapshot(
                    snapshot_id=f"snap-{artifact.worker_run_id[:8]}-{len(self.snapshots) + 1}",
                    run_id=self.run_id,
                    intent_id=intent.id,
                    worker_run_id=artifact.worker_run_id,
                    call_id=ref.call_id,
                    transaction_id=ref.call_id if tx is not None else "",
                    finding_check=proposed.check,
                    finding_target=proposed.target,
                    note=ref.note,
                    field=ref.field,
                    quote=ref.quote,
                    masked_transaction=copy.deepcopy(dict(tx)) if tx is not None else {},
                )
                self.snapshots.append(snap)
                finding_snaps.append(snap)

            assessment = None
            if policy is not None:
                # A candidate is taken by ordinal only; finalization binds it to this exact
                # occurrence and claim. A missing or misaligned one is REVIEW, never the raw
                # proposal.
                candidate = candidates[idx] if idx < len(candidates) else None
                assessment = finalize_assessment(
                    proposed,
                    candidate,
                    policy=policy,
                    worker_run_id=artifact.worker_run_id,
                    finding_index=idx,
                    host_family=host_family,
                    records={
                        snap.call_id: snap.masked_transaction
                        for snap in finding_snaps if snap.transaction_id
                    },
                    # A host summary is an explicit activity record, also when it holds zero
                    # successful calls: then nothing is bound and nothing can be cited. Only
                    # an artifact without any summary leaves the record "not provided".
                    call_tools=ok_calls if summary is not None else None,
                    successful_calls=(
                        {c: t for c, t in ok_calls.items() if c in citable}
                        if summary is not None else None
                    ),
                    specialist_proof=(
                        getattr(candidate, "assurance_tier", None) == "specialist_verifier"
                        and (
                            specialist_proof_accepted(
                                self.run_id, artifact, idx, candidate.producer_call_id,
                                self.snapshots,
                            )
                            # A host verifier tool (sqlmap scan, machine oracle) has no
                            # settlement receipt; its proof is the loop attestation of this
                            # run, checked against this finding's snapshots.
                            or host_attestation_accepted(
                                artifact, idx, candidate, finding_snaps,
                                ok_calls if summary is not None else None,
                                run_id=self.run_id,
                            )
                        )
                    ),
                )
            finding = effective_finding(proposed, assessment)
            finalized.append(finding)
            self.public_findings.append(finding)
            finding_node = f"finding:{artifact.worker_run_id}:{idx}"
            self._add_node(
                ExplorationNode(
                    node_id=finding_node,
                    kind="finding",
                    label=f"{finding.check} [{finding.verdict.value}] {finding.title}",
                    metadata={"target": finding.target, "reason_code": finding.reason_code},
                )
            )
            self._add_edge(intent_node, finding_node, "reported")

            status = {
                Verdict.FAIL: VulnerabilityStatus.OPEN,
                Verdict.REVIEW: VulnerabilityStatus.REVIEW,
                Verdict.PASS: VulnerabilityStatus.PASSED,
            }[finding.verdict]
            record = VulnerabilityRecord(
                vulnerability_id=f"vuln-{self.run_id[:8]}-{len(self.vulnerabilities) + 1}",
                run_id=self.run_id,
                intent_id=intent.id,
                worker_run_id=artifact.worker_run_id,
                finding=finding,
                status=status,
                snapshot_ids=tuple(s.snapshot_id for s in finding_snaps),
                assessment=assessment,
            )
            if revalidator is not None:
                reval = revalidator.revalidate(record, finding_snaps)
                record = replace(record, revalidation_status=reval.status)
            self.vulnerabilities.append(record)
            created.append(record)
            subject = _verifier_subject(artifact, idx, assessment)
            if subject is not None:
                self._verifier_subjects[record.vulnerability_id] = subject
        self._public_worker_findings[(intent.id, artifact.worker_run_id)] = tuple(finalized)
        return created

    def report_supersession(
        self, store: IntentContextStore, exclusion: ExclusionState,
    ) -> tuple[SupersessionLink, ...] | None:
        """Read sealed membership for publication. None means it could not be read."""
        if self.assurance_policy is None or self.lineage_journal is None:
            return None
        try:
            snapshot = store.issue_round_input(
                for_round=self.round_index + 1, exclusion=exclusion, accounts=None,
            ).snapshot
        except LineageContractError:
            return None
        return self._visible_links(snapshot, exclusion, through_round=self.round_index)

    def refresh_supersession(self, round_input: LineageRoundInput) -> None:
        """Recompute the links the round's planner input and retry ledger read, from the
        membership and exclusion state of the issued input itself: a row the round hides (a
        tombstone, an excluded identifier) neither supersedes nor is superseded. A legacy run
        or a run without an assurance policy keeps none."""
        if self.assurance_policy is None or self.lineage_journal is None:
            self.supersession = ()
            return
        self.supersession = self._visible_links(
            round_input.snapshot, round_input.exclusion,
            through_round=round_input.round_index - 1,
        )

    def _visible_links(
        self, snapshot: IntentContextSnapshot, exclusion: ExclusionState, *, through_round: int,
    ) -> tuple[SupersessionLink, ...]:
        visible = {(r.intent_id, r.worker_run_id) for r in snapshot.records if not r.redacted}
        tasks = {
            e.intent_id: e.task for e in self.lineage_entries(through_round)
            if e.state is EntryState.EXECUTED and e.task is not None and not e.id_suppressed
            and 0 <= e.summary_index < len(self.summaries)
            and (e.intent_id, self.summaries[e.summary_index].worker_run_id) in visible
        }
        rows = [row for row in self.vulnerabilities if row.intent_id in tasks
                and (row.intent_id, row.worker_run_id) in visible
                and not exclusion.excluded_identifier(row.vulnerability_id)]
        return links_for_records(rows, tasks, self._verifier_subjects)

    def superseded_finding_indexes(self) -> tuple[int, ...]:
        """Positions in `findings` (one per vulnerability record, same order) whose REVIEW a
        settled link of `supersession` closed."""
        ids = settled_superseded_ids(self.supersession)
        if not ids or len(self.vulnerabilities) != len(self.findings):
            return ()
        return tuple(
            index for index, row in enumerate(self.vulnerabilities)
            if row.vulnerability_id in ids
        )

    def public_worker_findings(self, intent_id: str, worker_run_id: str) -> tuple[Finding, ...]:
        """Finalized findings of one worker; empty until its findings were recorded."""
        return self._public_worker_findings.get((intent_id, worker_run_id), ())

    def build_public_state(self) -> ExplorationState:
        """The state every public view reads (status API, exports, archive).

        A tier-aware run publishes finalized findings only: `findings` and each summary's
        `findings` are the same occurrences as the vulnerability records. A summary finding
        that is not a finding of its worker's result is not published. A legacy run publishes
        `build_state()` unchanged. Discoveries pass the release projection (Iter43 H2)."""
        if self.release.sealed is None:
            self.refresh_release()
        self.release.snapshot_built = True
        return self._project_release(self._build_tier_public_state())

    def _project_release(self, state: ExplorationState) -> ExplorationState:
        sealed = self.release.sealed
        if sealed is not None and sealed.failure:
            return withhold_all_discoveries(state)
        return release_public_state(state)

    def _build_tier_public_state(self) -> ExplorationState:
        state = self.build_state()
        if self.assurance_policy is None:
            return state
        return replace(
            state,
            # A planner projection of the latest round, not a published relation.
            superseded_finding_indexes=(),
            findings=tuple(self.public_findings),
            summaries=tuple(
                replace(
                    item,
                    findings=self.public_worker_findings(item.intent_id, item.worker_run_id),
                )
                for item in state.summaries
            ),
        )

    def public_worker_artifacts(self) -> dict[str, WorkerExecutionArtifact]:
        """Worker artifacts as published with the result: finalized findings only.

        The private artifacts (the settlement input) are left as they are. Discoveries pass
        the release state (Iter43 H3, or the seal)."""
        if self.release.sealed is None:
            self.refresh_release()
        return public_artifacts(self._tier_public_artifacts(), self.released_discovery_ids())

    def _tier_public_artifacts(self) -> dict[str, WorkerExecutionArtifact]:
        if self.assurance_policy is None:
            return dict(self.worker_artifacts)
        published: dict[str, WorkerExecutionArtifact] = {}
        for intent_id, artifact in self.worker_artifacts.items():
            findings = self.public_worker_findings(artifact.intent_id, artifact.worker_run_id)
            published[intent_id] = replace(
                artifact,
                result=replace(artifact.result, findings=findings),
                summary=(
                    None if artifact.summary is None
                    else replace(artifact.summary, findings=findings)
                ),
            )
        return published

    def build_state(self) -> ExplorationState:
        return ExplorationState(
            run_id=self.run_id,
            round_index=self.round_index,
            steps_used=self.steps_used,
            tool_calls_used=self.tool_calls_used,
            planner_steps_used=self.planner_steps_used,
            planner_tool_calls_used=self.planner_tool_calls_used,
            intents_executed=self.intents_executed,
            no_progress_rounds=self.no_progress_rounds,
            decisions=tuple(self.decisions),
            summaries=tuple(self.summaries),
            assets=tuple(self.assets),
            input_candidates=tuple(self.input_candidates),
            candidate_assessments=tuple(self.candidate_assessments),
            bola_candidates=tuple(self.bola_candidates),
            e2e_observations=tuple(self.e2e_observations),
            nodes=tuple(self.nodes),
            edges=tuple(self.edges),
            activity=tuple(self.activity),
            findings=tuple(self.findings),
            incomplete_work=tuple(self.incomplete_work),
            final_synthesis=self.final_synthesis,
            synthesis_status=self.synthesis_status,
            assessed_outcome=self.assessed_outcome,
            superseded_finding_indexes=self.superseded_finding_indexes(),
            discovery_release=self.release.state,
        )


def _verifier_subject(
    artifact: WorkerExecutionArtifact, index: int, assessment: FindingAssessment | None,
) -> Mapping[str, Any] | VerifierSubjectRejection | None:
    """The loop-kept verifier subject of finding `index` (or the verifier's explicit rejection
    of it), only when the host assessment says a verifier call produced this very occurrence
    (same ordinal, same call). Legacy runs have no assessment and keep none."""
    if (
        assessment is None
        or assessment.producer_kind != "verifier"
        or assessment.finding_index != index
    ):
        return None
    for item in getattr(artifact.result, "verifier_subjects", ()):
        if item.finding_index == index and item.verifier_call_id == assessment.producer_call_id:
            return item.subject
    return None
