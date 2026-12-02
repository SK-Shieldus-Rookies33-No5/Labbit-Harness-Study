"""BOLA read coverage ledger (stage 1b).

A run that declares `coverage_checks: {"bola": {"methods": ["GET"]}}` settles on this ledger.
A unit is one GET object route. It closes on one ground only: a verifier record showing that
two authentication contexts sent the three requests of a read case and that the cross response
was evaluated. A permission denial, a route mismatch, a budget stop or a model-written REVIEW
closes nothing.

`bola_units` computes the ledger from the exploration state alone, so the planner, the dispatch
queue and the engine reach the same answer. The engine additionally passes the worker artifacts
and has every record checked again against the masked transactions it cites.
"""

from __future__ import annotations

import json
import posixpath
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from base_harness.settlement import (
    COVERAGE_PRODUCER,
    COVERAGE_SCOPE_METADATA_KEY,
    coverage_scope_attempt,
    coverage_unit_id,
)
from base_harness.types import (
    BolaApiCandidate,
    BolaReadVerification,
    ExplorationState,
    IntentExecutionSummary,
    StopReason,
    ToolStatus,
)

BOLA_CHECK = "bola"
BOLA_ARTIFACT = "coverage_bola"
POLICY_REVIEW_NOTE = "operator_policy_review_sha256:"
PUBLIC_EVALUATION = "PUBLIC_OR_SHARED_RESOURCE"
# Chain evaluations that close a unit. PUBLIC_OR_SHARED_RESOURCE closes only when no other
# observed object of the route is left untested (see `_public_only_closes`).
CLOSING_EVALUATIONS = frozenset({
    "BOLA_CASE_DENIED_IN_SCOPE", "BOLA_CASE_READ_CONFIRMED", "BOLA_CASE_FILE_READ_CONFIRMED",
    "CONFLICTING", "OWNER_VIEW_NOT_CORROBORATED", "SUSPECTED_UNCONFIRMED",
    "CHALLENGE_RESPONSE_NOT_DATA",
})
OBSERVED_SOURCES = frozenset({"observed_get", "approved_discovery_get"})
_PLACEHOLDER = re.compile(r"\{[A-Za-z_][A-Za-z0-9_]*\}")


def bola_scope(spec: Any) -> Mapping[str, Any] | None:
    """The BOLA coverage scope an objective declares, or None for an undeclared run.

    The one place the engine, the planner, the queue and the compaction read the declaration."""
    criteria = getattr(spec, "criteria", None)
    if not any(
        rule.producer == COVERAGE_PRODUCER and rule.artifact == BOLA_ARTIFACT
        for rule in getattr(criteria, "rules", ())
    ):
        return None
    return json.loads(spec.metadata[COVERAGE_SCOPE_METADATA_KEY])[BOLA_CHECK]


def planner_ledger(spec: Any, state: ExplorationState) -> BolaLedger | None:
    """The ledger as the planner sees it: from the exploration state alone."""
    scope = bola_scope(spec)
    return None if scope is None else bola_units(state, scope)


def scope_hash(spec: Any) -> str:
    """Hash of the pinned scope text, as the ledger receipt's attempt names it."""
    return coverage_scope_attempt(spec.metadata[COVERAGE_SCOPE_METADATA_KEY]).removeprefix(
        "scope:"
    )


def transaction_status(record: Mapping[str, Any]) -> int:
    """Response status of a masked transaction; 0 without a response, on error or timeout."""
    response = record.get("response")
    execution = record.get("execution")
    status = response.get("status") if isinstance(response, Mapping) else None
    if (
        type(status) is not int
        or not isinstance(execution, Mapping)
        or execution.get("error") is not None
        or execution.get("timeout") is not False
    ):
        return 0
    return status


def transaction_context_ref(record: Mapping[str, Any]) -> str:
    """Opaque public context reference of a masked transaction, or "" when it has none."""
    request = record.get("request")
    ref = request.get("context_ref") if isinstance(request, Mapping) else None
    return ref if isinstance(ref, str) else ""


def evidence_call_ids(evidence: Any) -> tuple[str, ...]:
    """Cited call IDs without the operator policy reference, in order and deduplicated.

    `evidence` holds EvidenceRef objects or their JSON form."""
    cited: list[str] = []
    for ref in evidence if isinstance(evidence, (list, tuple)) else ():
        call_id = ref.get("call_id") if isinstance(ref, Mapping) else getattr(ref, "call_id", None)
        note = ref.get("note") if isinstance(ref, Mapping) else getattr(ref, "note", "")
        if isinstance(call_id, str) and not str(note or "").startswith(POLICY_REVIEW_NOTE):
            cited.append(call_id)
    return tuple(dict.fromkeys(cited))


@dataclass(frozen=True, slots=True)
class BolaUnit:
    """One ledger row for a route (or one out-of-scope candidate)."""

    unit_id: str
    method: str
    origin: str
    path: str
    query_keys: tuple[str, ...]
    candidate_ids: tuple[str, ...]
    state: str  # review | unassessed | out_of_scope
    reason: str
    worker_run_id: str = ""
    verifier_call_id: str = ""
    chain_evaluation: str = ""

    @property
    def is_open(self) -> bool:
        return self.state == "unassessed"

    @property
    def url(self) -> str:
        return self.origin + self.path


@dataclass(frozen=True, slots=True)
class BolaGap:
    """Discovery or account work that was not done; never a closed row."""

    unit_id: str
    reason: str
    detail: str = ""
    url: str = ""  # a URL the planner can act on, when there is one


@dataclass(frozen=True, slots=True)
class BolaLedger:
    units: tuple[BolaUnit, ...]
    gaps: tuple[BolaGap, ...]

    def rows(self) -> list[tuple[str, str, str, str, str]]:
        """Receipt rows in the fixed column order of the coverage ledger contract."""
        rows = [
            (unit.unit_id, unit.state, unit.reason, unit.worker_run_id, unit.verifier_call_id)
            for unit in self.units
        ]
        rows.extend((gap.unit_id, "gap", gap.reason, "", "") for gap in self.gaps)
        return sorted(rows)

    def open_items(self) -> tuple[str, ...]:
        """Settlement gate entries: one `bola:<unit_id>` per open unit and per gap."""
        return tuple(sorted(
            f"{BOLA_CHECK}:{item.unit_id}"
            for item in (*(unit for unit in self.units if unit.is_open), *self.gaps)
        ))

    def counts(self) -> dict[str, Any]:
        """Per-state counts in the fixed public shape, with evaluation and reason details."""
        details: dict[str, int] = {}
        for unit in self.units:
            name = unit.chain_evaluation if unit.state == "review" else (
                "unassessed_" + unit.reason if unit.is_open else ""
            )
            if name:
                details[name] = details.get(name, 0) + 1
        for gap in self.gaps:
            details["gap_" + gap.reason] = details.get("gap_" + gap.reason, 0) + 1
        return {
            "pass": 0,
            "fail": 0,
            "review_verifier": sum(unit.state == "review" for unit in self.units),
            "unassessed": sum(unit.is_open for unit in self.units),
            "gaps": len(self.gaps),
            "out_of_scope": sum(unit.state == "out_of_scope" for unit in self.units),
            "details": [[name, count] for name, count in sorted(details.items())],
        }

    def unit_of(self, candidate_id: str) -> BolaUnit | None:
        return next(
            (unit for unit in self.units if candidate_id in unit.candidate_ids), None
        )

    def closed_candidate_ids(self) -> frozenset[str]:
        """Members of a closed route: nothing is left to assess for them."""
        return frozenset(
            candidate_id
            for unit in self.units if unit.state == "review"
            for candidate_id in unit.candidate_ids
        )

    def open_units(self) -> tuple[BolaUnit, ...]:
        return tuple(unit for unit in self.units if unit.is_open)


def _route_key(candidate: BolaApiCandidate) -> tuple[str, str, tuple[str, ...], bool] | None:
    """(origin, folded path, query keys, supported shape) of a GET candidate."""
    try:
        parts = urlsplit(candidate.url)
    except ValueError:
        return None
    path = _PLACEHOLDER.sub("{object}", parts.path)
    query = _PLACEHOLDER.sub("{object}", parts.query)
    keys = tuple(sorted({name for name, _ in parse_qsl(query, keep_blank_values=True)}))
    # One object slot in the path and none in the query; anything else cannot be bound to a
    # three-request chain and stays unassessed.
    supported = path.count("{object}") == 1 and "{object}" not in query
    return f"{parts.scheme}://{parts.netloc}", path, keys, supported


def _slot(origin: str, path: str, query_keys: tuple[str, ...], url: str) -> str | None:
    """The object segment of a request URL that matches the unit route, else None."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if f"{parts.scheme}://{parts.netloc}" != origin:
        return None
    match = re.fullmatch(re.escape(path).replace(r"\{object\}", "([^/]+)"), parts.path)
    if match is None:
        return None
    keys = tuple(sorted({name for name, _ in parse_qsl(parts.query, keep_blank_values=True)}))
    return match.group(1) if keys == query_keys else None


def _bound_source(candidate: BolaApiCandidate) -> bool:
    from base_harness.bola_coverage import _bound_get_source

    return candidate.source_kind in OBSERVED_SOURCES and _bound_get_source(candidate)


def _chain_slots(
    origin: str, path: str, query_keys: tuple[str, ...], members: tuple[BolaApiCandidate, ...],
    record: BolaReadVerification, summary: IntentExecutionSummary,
) -> tuple[str, ...] | None:
    """E1: the record's requests are one chain on this route. Returns the object slots."""
    ids, urls = record.transaction_ids, record.request_urls
    if record.case_id not in {member.candidate_id for member in members}:
        return None
    if len(ids) not in {3, 4} or len(urls) != len(ids) or len(set(ids)) != len(ids):
        return None
    if any(item not in summary.transaction_ids for item in ids):
        return None
    slots = tuple(_slot(origin, path, query_keys, url) for url in urls)
    if any(slot is None for slot in slots):
        return None
    # Owner baseline and cross request are the same URL; the requester's own object differs in
    # the object slot itself, not merely in a query value.
    if urls[0] != urls[2] or slots[1] == slots[0]:
        return None
    observed = {member.original_id for member in members if _bound_source(member)}
    if any(member.source_kind in OBSERVED_SOURCES for member in members) and not (
        {slots[0], slots[1]} & observed
    ):
        return None  # an observed route is tested with an observed object, not a guessed one
    return slots  # type: ignore[return-value]


def _rechecked(record: BolaReadVerification, artifact: Any) -> bool:
    """Settlement-time check of a record against the masked transactions it cites."""
    if artifact is None:
        return False
    transactions = artifact.masked_transactions
    for index, transaction_id in enumerate(record.transaction_ids):
        stored = transactions.get(transaction_id)
        if not isinstance(stored, Mapping):
            return False
        request = stored.get("request")
        if (
            not isinstance(request, Mapping)
            or request.get("method") != "GET"
            or request.get("url") != record.request_urls[index]
            or transaction_status(stored) != record.response_statuses[index]
            or transaction_context_ref(stored) != record.context_refs[index]
        ):
            return False
    return any(
        finding.check == BOLA_CHECK
        and evidence_call_ids(finding.evidence) == record.evidence_call_ids
        and (finding.collection or {}).get("chain_evaluation") == record.chain_evaluation
        for finding in artifact.result.findings
    )


def _valid_attempt(
    origin: str, path: str, query_keys: tuple[str, ...], members: tuple[BolaApiCandidate, ...],
    record: BolaReadVerification, summary: IntentExecutionSummary,
    artifacts: Mapping[str, Any] | None,
) -> tuple[str, ...] | None:
    """E1 to E5 for one record. Returns the object slots of a valid attempt."""
    slots = _chain_slots(origin, path, query_keys, members, record, summary)
    if slots is None:
        return None
    count = len(record.transaction_ids)
    # E2: the finding cites exactly the transactions the verifier was called with.
    if record.evidence_call_ids != record.transaction_ids:
        return None
    # E3: every request got a response and both baselines are normal reads.
    statuses = record.response_statuses
    if len(statuses) != count or 0 in statuses or statuses[0] != 200 or statuses[1] != 200:
        return None
    # E4: two contexts, the requester's for both of its requests, a third for a bystander.
    refs = record.context_refs
    if len(refs) != count or "" in refs or refs[0] == refs[1] or refs[1] != refs[2]:
        return None
    if count == 4 and refs[3] in {refs[0], refs[1]}:
        return None
    # E5: the verifier evaluated the cross response.
    if record.chain_evaluation not in CLOSING_EVALUATIONS | {PUBLIC_EVALUATION}:
        return None
    if artifacts is not None and not _rechecked(record, artifacts.get(summary.worker_run_id)):
        return None
    return slots


def _open_reason(
    origin: str, path: str, query_keys: tuple[str, ...], members: tuple[BolaApiCandidate, ...],
    state: ExplorationState, public_only: bool,
) -> str:
    """Diagnostic reason of an open unit, from its most recent record. Never a closure."""
    if public_only:
        return "public_resource_only"
    member_ids = {member.candidate_id for member in members}
    selected = {
        intent.id
        for decision in state.decisions for intent in decision.intents
        if intent.bola_candidate_id in member_ids
    }
    latest = None
    for summary in state.summaries:
        records = [r for r in summary.bola_read_verifications if r.case_id in member_ids]
        if summary.intent_id in selected or records:
            latest = (summary, records)
    if latest is None:
        return "not_dispatched"
    summary, records = latest
    if records:
        on_route = any(
            all(_slot(origin, path, query_keys, url) is not None for url in record.request_urls)
            for record in records
        )
        return "verifier_review_unqualified" if on_route else "route_mismatch"
    if any(
        work.intent_id == summary.intent_id and work.reason == "permission_denied"
        for work in state.incomplete_work
    ) or any(activity.status is ToolStatus.BLOCKED for activity in summary.tool_activities):
        return "permission_denied"
    if summary.stop_reason in {StopReason.MAX_STEPS, StopReason.MAX_TOOL_CALLS}:
        return "budget"
    return "worker_incomplete"


def _inventory_gap_id(key: list[str]) -> str:
    """Gap IDs are hashes like unit IDs: a URL in the receipt would be rewritten on intake."""
    return "gap_inventory_" + coverage_unit_id("gap", key).removeprefix("gap_")


def _html_gaps(
    state: ExplorationState, cited: Mapping[str, frozenset[str]],
) -> list[BolaGap]:
    """Observed target HTML documents that no inventory attempt of any worker examined.

    An inventory that reads an HTML document is held to fetch its scripts by the existing
    partial-analysis rule; an HTML document nobody inventoried leaves its scripts unopened."""
    inventoried = [
        document
        for summary in state.summaries for document in summary.inventoried_html_documents
    ]

    def covered(document: Any) -> bool:
        parts = urlsplit(document.url)
        for other in inventoried:
            if other.url == document.url:
                return True
            there = urlsplit(other.url)
            # The same bytes served under another path (an SPA shell) hold the same
            # references, provided none of them resolves against the document's own path.
            if (
                (there.scheme, there.netloc) == (parts.scheme, parts.netloc)
                and other.body_sha256 == document.body_sha256
                and (
                    not (document.relative_references or other.relative_references)
                    or posixpath.dirname(there.path) == posixpath.dirname(parts.path)
                )
            ):
                return True
        return False

    gaps: dict[str, BolaGap] = {}
    overflow = 0
    for summary in state.summaries:
        overflow += summary.observed_html_omitted_count + summary.inventoried_html_omitted_count
        exempt = cited.get(summary.worker_run_id, frozenset())
        for document in summary.observed_html_documents:
            # Requests of a verified case chain are proof traffic, not discovery leads.
            if document.transaction_id in exempt or covered(document):
                continue
            unit_id = _inventory_gap_id(["html", document.url])
            gaps[unit_id] = BolaGap(
                unit_id, "inventory_html",
                f"{document.url}: HTML document was not examined by api_inventory",
                document.url,
            )
    if overflow:
        gaps["gap_inventory_html_overflow"] = BolaGap(
            "gap_inventory_html_overflow", "inventory_html_overflow",
            f"{overflow} HTML document(s) exceeded the per-worker record limit",
        )
    return list(gaps.values())


def _inventory_gaps(state: ExplorationState) -> list[BolaGap]:
    """The existing inventory blockers, computed whenever coverage is declared."""
    from base_harness.bola_coverage import effective_inventory_partial_counts

    gaps: list[BolaGap] = []
    for summary in state.summaries:
        completed = set(summary.completed_js_inventories)
        for capture in summary.observed_js_captures:
            if capture.transaction_id in completed:
                continue
            gaps.append(BolaGap(
                _inventory_gap_id(["js", summary.worker_run_id, capture.transaction_id]),
                "inventory_js",
                f"{capture.url}: JavaScript capture from {summary.intent_id} not inventoried",
                capture.url,
            ))
    for summary, partial in zip(
        state.summaries, effective_inventory_partial_counts(state), strict=True
    ):
        if partial > 0:
            gaps.append(BolaGap(
                _inventory_gap_id(["partial", summary.worker_run_id]),
                "inventory_secret_blocked" if summary.bola_inventory_secret_blocked
                else "inventory_partial",
                f"{partial} API inventory result(s) of {summary.intent_id} were partial",
            ))
        if summary.bola_candidate_omitted_count > 0:
            gaps.append(BolaGap(
                _inventory_gap_id(["candidate_limit", summary.worker_run_id]),
                "candidate_limit",
                f"{summary.bola_candidate_omitted_count} route lead(s) of {summary.intent_id} "
                "omitted by the candidate limit",
            ))
    return gaps


def bola_units(
    state: ExplorationState, scope: Mapping[str, Any], *,
    artifacts: Mapping[str, Any] | None = None,
) -> BolaLedger:
    """Units, their states and the discovery gaps of a declared BOLA read run.

    `artifacts` maps a worker run ID to its execution artifact. With it (engine settlement)
    every record is also compared with the masked transactions and the finding it cites."""
    methods = tuple(scope.get("methods", ()))
    routes: dict[tuple[str, str, tuple[str, ...]], list[BolaApiCandidate]] = {}
    shapes: dict[tuple[str, str, tuple[str, ...]], bool] = {}
    units: list[BolaUnit] = []
    for candidate in state.bola_candidates:
        key = _route_key(candidate) if candidate.method in methods else None
        if key is None:
            # Declared out: the scope names the methods, so a POST candidate is a visible
            # out-of-scope row rather than a silently dropped one.
            units.append(BolaUnit(
                coverage_unit_id(BOLA_CHECK, [candidate.method, candidate.candidate_id]),
                candidate.method, "", "", (), (candidate.candidate_id,),
                "out_of_scope", "method_out_of_scope",
            ))
            continue
        origin, path, query_keys, supported = key
        routes.setdefault((origin, path, query_keys), []).append(candidate)
        shapes[(origin, path, query_keys)] = supported

    cited: dict[str, set[str]] = {}
    any_valid = False
    for (origin, path, query_keys), group in routes.items():
        members = tuple(group)
        unit_id = coverage_unit_id(BOLA_CHECK, ["GET", origin, path, list(query_keys)])
        base = (unit_id, "GET", origin, path, query_keys,
                tuple(member.candidate_id for member in members))
        if not shapes[(origin, path, query_keys)]:
            units.append(BolaUnit(*base, "unassessed", "unsupported_route_shape"))
            continue
        closing = None
        public = None
        public_owners: set[str] = set()
        for summary in state.summaries:
            for record in summary.bola_read_verifications:
                slots = _valid_attempt(
                    origin, path, query_keys, members, record, summary, artifacts
                )
                if slots is None:
                    continue
                any_valid = True
                cited.setdefault(summary.worker_run_id, set()).update(record.transaction_ids)
                if record.chain_evaluation == PUBLIC_EVALUATION:
                    public_owners.add(slots[0])
                    public = (summary, record)
                else:
                    closing = (summary, record)
        if closing is None and public_owners:
            # A possibly public object does not stand for the private objects of its route.
            untested = {
                member.original_id for member in members if _bound_source(member)
            } - public_owners
            if not untested:
                closing = public
        if closing is not None:
            summary, record = closing
            units.append(BolaUnit(
                *base, "review", "verifier_review", summary.worker_run_id, record.call_id,
                record.chain_evaluation,
            ))
        else:
            units.append(BolaUnit(*base, "unassessed", _open_reason(
                origin, path, query_keys, members, state, bool(public_owners),
            )))

    for summary in state.summaries:
        for post in summary.bola_post_verifications:
            cited.setdefault(summary.worker_run_id, set()).update(post.transaction_ids)

    gaps: list[BolaGap] = []
    if not any(summary.bola_inventory_examined_ok_count > 0 for summary in state.summaries):
        gaps.append(BolaGap(
            "gap_discovery_not_run", "discovery_not_run",
            "no complete api_inventory examined a successful response of the target",
        ))
    gaps.extend(_inventory_gaps(state))
    gaps.extend(_html_gaps(state, {key: frozenset(value) for key, value in cited.items()}))
    accounts = {
        result.account_ref
        for summary in state.summaries for result in summary.login_results if result.ok
    }
    if not any_valid and len(accounts) < 2:
        gaps.append(BolaGap(
            "gap_accounts", "accounts",
            f"{len(accounts)} account(s) logged in; a read case needs two",
        ))
    unique = {gap.unit_id: gap for gap in gaps}
    return BolaLedger(
        tuple(sorted(units, key=lambda unit: unit.unit_id)),
        tuple(sorted(unique.values(), key=lambda gap: gap.unit_id)),
    )
