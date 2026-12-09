"""BOLA read coverage ledger (stage 1b) and SQLi query-parameter ledger (coverage_sqli).

A run that declares `coverage_checks: {"bola": {"methods": ["GET"]}}` settles on this ledger.
A unit is one GET object route. It closes on one ground only: a verifier record showing that
two authentication contexts sent the three requests of a read case and that the cross response
was evaluated. A permission denial, a route mismatch, a budget stop or a model-written REVIEW
closes nothing.

`bola_units` computes the ledger from the exploration state alone, so the planner, the dispatch
queue and the engine reach the same answer. The engine additionally passes the worker artifacts
and has every record checked again against the masked transactions it cites.

The SQLi ledger (`sqli_units`) has one unit per declared (path template, query parameter). A unit
closes only on a valid PASS or FAIL of the trusted `sqli_verify` (facts F1 to F10, see
`_valid_sqli_verdict`); a REVIEW never closes one and only reopens a PASS it is attributed to.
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
    """The existing inventory blockers, computed whenever coverage is declared.

    A JavaScript capture is closed by its own worker's completed inventory or by any worker's
    completed inventory of the same canonical URL and body SHA-256 (same rule as
    `bola_coverage.inventory_gaps`)."""
    from base_harness.bola_coverage import (
        effective_inventory_partial_counts,
        inventoried_js_bodies,
        js_capture_inventoried,
    )

    gaps: list[BolaGap] = []
    inventoried = inventoried_js_bodies(state)
    for summary in state.summaries:
        completed = set(summary.completed_js_inventories)
        for capture in summary.observed_js_captures:
            if js_capture_inventoried(capture, completed, inventoried):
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



# --- SQLi query-parameter ledger ---------------------------------------------------------------

SQLI_CHECK = "sqli"
SQLI_ARTIFACT = "coverage_sqli"
SQLI_VERIFIER = "sqli_verify"
SQLI_GAP_UNBOUND = "gap_sqli_origin_unbound"
_SQLI_CLOSING_PAIRS = frozenset({
    ("PASS", "NO_SQLI_OBSERVED_IN_SCOPE"), ("FAIL", "SQLI_REPRODUCED_ERROR_CONTROL"),
})
_SQLI_REOPEN_CODES = frozenset({"CONFLICTING", "SUSPECTED_UNCONFIRMED"})
_SQLI_HTTP_TOOLS = frozenset({"http_request", "http_send"})
_SQLI_BASELINE_SLOTS = (0, 2, 3, 5, 6, 8)
_SQLI_MUTATION_SLOTS = (1, 4, 7)
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_MASK_MARKERS = ("[masked]", "[redacted]", "[path]")


def sqli_scope(spec: Any) -> Mapping[str, Any] | None:
    """The SQLi coverage scope an objective declares, or None for an undeclared run."""
    criteria = getattr(spec, "criteria", None)
    if not any(
        rule.producer == COVERAGE_PRODUCER and rule.artifact == SQLI_ARTIFACT
        for rule in getattr(criteria, "rules", ())
    ):
        return None
    return json.loads(spec.metadata[COVERAGE_SCOPE_METADATA_KEY])[SQLI_CHECK]


def target_origins(spec: Any) -> frozenset[str]:
    """scheme://netloc of every target URL of the objective scope."""
    origins = set()
    for url in getattr(getattr(spec, "scope", None), "target_urls", ()):
        try:
            parts = urlsplit(url)
        except ValueError:
            continue
        if parts.scheme and parts.netloc:
            origins.add(f"{parts.scheme}://{parts.netloc}")
    return frozenset(origins)


def planner_sqli_ledger(spec: Any, state: ExplorationState) -> SqliLedger | None:
    """The SQLi ledger as the planner sees it: provisional, from the state alone."""
    scope = sqli_scope(spec)
    return None if scope is None else sqli_units(state, scope, target_origins(spec))


@dataclass(frozen=True, slots=True)
class SqliUnit:
    """One ledger row: a query parameter of a target path, or an out-of-scope path placeholder."""

    unit_id: str
    method: str
    origin: str
    path: str
    name: str
    location: str  # query | path
    state: str  # pass | fail | unassessed | out_of_scope
    reason: str
    worker_run_id: str = ""
    verifier_call_id: str = ""

    @property
    def is_open(self) -> bool:
        return self.state == "unassessed"

    @property
    def url(self) -> str:
        return self.origin + self.path


@dataclass(frozen=True, slots=True)
class SqliGap:
    """Work the ledger cannot materialise; never a closed row."""

    unit_id: str
    reason: str
    detail: str = ""


@dataclass(frozen=True, slots=True)
class SqliLedger:
    units: tuple[SqliUnit, ...]
    gaps: tuple[SqliGap, ...]
    # Diagnostics that never change the outcome (counted into `details`).
    undeclared_names: int = 0
    review_unattributed: int = 0
    unmaterialized: int = 0

    def rows(self) -> list[tuple[str, str, str, str, str]]:
        rows = [
            (unit.unit_id, unit.state, unit.reason, unit.worker_run_id, unit.verifier_call_id)
            for unit in self.units
        ]
        rows.extend((gap.unit_id, "gap", gap.reason, "", "") for gap in self.gaps)
        return sorted(rows)

    def open_items(self) -> tuple[str, ...]:
        return tuple(sorted(
            f"{SQLI_CHECK}:{item.unit_id}"
            for item in (*(unit for unit in self.units if unit.is_open), *self.gaps)
        ))

    def open_units(self) -> tuple[SqliUnit, ...]:
        return tuple(unit for unit in self.units if unit.is_open)

    def counts(self) -> dict[str, Any]:
        details: dict[str, int] = {}
        for unit in self.units:
            if unit.is_open:
                name = "unassessed_" + unit.reason
                details[name] = details.get(name, 0) + 1
        for gap in self.gaps:
            details["gap_" + gap.reason] = details.get("gap_" + gap.reason, 0) + 1
        for name, value in (
            ("observed_undeclared_query_names", self.undeclared_names),
            ("path_review_unattributed", self.review_unattributed),
            ("declared_units_unmaterialized", self.unmaterialized),
        ):
            if value:
                details[name] = value
        return {
            "pass": sum(unit.state == "pass" for unit in self.units),
            "fail": sum(unit.state == "fail" for unit in self.units),
            "review_verifier": 0,
            "unassessed": sum(unit.is_open for unit in self.units),
            "gaps": len(self.gaps),
            "out_of_scope": sum(unit.state == "out_of_scope" for unit in self.units),
            "details": [[name, count] for name, count in sorted(details.items())],
        }


def _template_regex(path: str) -> re.Pattern[str]:
    return re.compile("/".join(
        "[^/]+" if _PLACEHOLDER.fullmatch(segment) else re.escape(segment)
        for segment in path.split("/")
    ))


def _query_pairs(url: Any) -> list[tuple[str, str]] | None:
    try:
        return parse_qsl(urlsplit(url).query, keep_blank_values=True)
    except (ValueError, TypeError, AttributeError):
        return None


def _origin_path(url: Any) -> tuple[str, str] | None:
    try:
        parts = urlsplit(url)
    except (ValueError, TypeError, AttributeError):
        return None
    return f"{parts.scheme}://{parts.netloc}", parts.path


def _activity_index(summary: IntentExecutionSummary, call_id: str) -> int:
    for index, activity in enumerate(summary.tool_activities):
        if activity.call_id == call_id:
            return index
    return len(summary.tool_activities)


def _identity_bound(summary: IntentExecutionSummary, artifact: Any) -> bool:
    """F1: the artifact is this worker's own."""
    return (
        artifact is not None
        and artifact.result.run_id == artifact.worker_run_id == summary.worker_run_id
        and summary.intent_id == artifact.intent_id
    )


def _chain_shape_ok(record: Any) -> bool:
    ids = record.transaction_ids
    return (
        len(ids) == 9 and len(set(ids)) == 9 and all(type(item) is str for item in ids)
        and len(record.request_sha256) == 9 and len(record.response_statuses) == 9
    )


def _record_facts_ok(record: Any, summary: IntentExecutionSummary) -> bool:
    """The facts that need only the summary record (F3, F5 to F8) and the verdict pair."""
    if (
        (record.verdict, record.reason_code) not in _SQLI_CLOSING_PAIRS
        or not _chain_shape_ok(record)
    ):
        return False
    # F3: the verifier and its nine requests, in order, all completed by this worker.
    activities = {activity.call_id: activity for activity in summary.tool_activities}
    verifier = activities.get(record.verifier_call_id)
    if (
        verifier is None or verifier.tool_name != SQLI_VERIFIER
        or verifier.status is not ToolStatus.OK
    ):
        return False
    verifier_at = _activity_index(summary, record.verifier_call_id)
    for call_id in record.transaction_ids:
        activity = activities.get(call_id)
        if (
            activity is None or activity.tool_name not in _SQLI_HTTP_TOOLS
            or activity.status is not ToolStatus.OK
            or _activity_index(summary, call_id) >= verifier_at
        ):
            return False
    # F5 and F7 (recorded facts); F4's nonzero status.
    if record.bodies_complete is not True or record.chain_exact is not True:
        return False
    statuses = record.response_statuses
    if any(type(status) is not int or status == 0 for status in statuses):
        return False
    # F6: request hashes identify one baseline request and one mutated request.
    hashes = record.request_sha256
    if any(type(item) is not str or not _SHA256_RE.fullmatch(item) for item in hashes):
        return False
    base = {hashes[i] for i in _SQLI_BASELINE_SLOTS}
    mutated = {hashes[i] for i in _SQLI_MUTATION_SLOTS}
    if len(base) != 1 or len(mutated) != 1 or base == mutated:
        return False
    # F8: the status pattern.
    if any(statuses[i] != 200 for i in _SQLI_BASELINE_SLOTS):
        return False
    mutation_statuses = {statuses[i] for i in _SQLI_MUTATION_SLOTS}
    allowed = {200, 400} if record.verdict == "PASS" else {400, 500}
    return len(mutation_statuses) == 1 and mutation_statuses <= allowed


def _stored_chain_ok(record: Any, artifact: Any) -> bool:
    """F4, F5, F6 and F9 against the masked transactions the record cites."""
    stored: list[Mapping[str, Any]] = []
    for call_id in record.transaction_ids:
        item = artifact.masked_transactions.get(call_id)
        if not isinstance(item, Mapping):
            return False
        stored.append(item)
    queries: list[list[tuple[str, str]]] = []
    for index, item in enumerate(stored):
        request, response = item.get("request"), item.get("response")
        execution = item.get("execution")
        if (
            not isinstance(request, Mapping) or request.get("method") != "GET"
            or not isinstance(response, Mapping) or not isinstance(execution, Mapping)
        ):
            return False
        status = transaction_status(item)
        body = response.get("body")
        if (
            status == 0 or status != record.response_statuses[index]
            or not isinstance(body, Mapping) or body.get("truncated") is not False
            or not isinstance(execution.get("prepared_request_sha256"), str)
            or execution["prepared_request_sha256"] != record.request_sha256[index]
        ):
            return False
        where = _origin_path(request.get("url"))
        query = _query_pairs(request.get("url"))
        if where != (record.origin, record.path) or query is None:
            return False
        queries.append(query)
    # F9: the masked URLs alone show a one-parameter, one-quote mutation of one request.
    base = queries[0]
    if any(queries[i] != base for i in _SQLI_BASELINE_SLOTS):
        return False
    mutation = queries[1]
    if any(queries[i] != mutation for i in _SQLI_MUTATION_SLOTS):
        return False
    if [name for name, _ in base].count(record.parameter) != 1 or len(mutation) != len(base):
        return False
    for (name, value), (mutated_name, mutated_value) in zip(base, mutation, strict=True):
        if name != mutated_name:
            return False
        if name == record.parameter:
            if (
                mutated_value != value + "'" or not value
                or any(marker in value for marker in _MASK_MARKERS)
            ):
                return False
        elif mutated_value != value:
            return False
    return True


def _verdict_attested(record: Any, artifact: Any) -> bool:
    """F2: the loop attested this very PASS/FAIL of the trusted sqli_verify."""
    executions = [
        item for item in artifact.result.verified_sqli_executions
        if item.verifier_call_id == record.verifier_call_id
    ]
    if len(executions) != 1:
        return False
    attested = executions[0]
    findings = artifact.result.findings
    index = attested.finding_index
    if type(index) is not int or not 0 <= index < len(findings):
        return False
    finding = findings[index]
    return (
        finding.check == SQLI_CHECK and not finding.missing_evidence
        and (finding.verdict, finding.reason_code) in _SQLI_CLOSING_PAIRS
        and finding.verdict == record.verdict and finding.reason_code == record.reason_code
        and attested.parameter == record.parameter
        and tuple(attested.evidence_call_ids) == tuple(record.transaction_ids)
        and tuple(ref.call_id for ref in finding.evidence) == tuple(record.transaction_ids)
    )


def _valid_sqli_verdict(
    record: Any, summary: IntentExecutionSummary, artifact: Any, *,
    origin: str, template: re.Pattern[str], name: str, engine: bool = True,
) -> bool:
    """F1 to F10: the record is a clean PASS/FAIL evaluation of this unit.

    `engine` False (planner mode) skips the facts that need the archived artifact; in engine
    mode a worker without an artifact has no valid verdict."""
    if (  # F10
        record.origin != origin or record.parameter != name
        or not template.fullmatch(record.path)
    ):
        return False
    if not _record_facts_ok(record, summary):
        return False
    if not engine:
        return True
    return (
        _identity_bound(summary, artifact)
        and _verdict_attested(record, artifact)
        and _stored_chain_ok(record, artifact)
    )


def _attributed_review(
    record: Any, summary: IntentExecutionSummary, artifact: Any, *,
    origin: str, template: re.Pattern[str], name: str, engine: bool = True,
) -> bool:
    """Whether a REVIEW record is a proven contradicting observation of this very unit."""
    if (
        record.reason_code not in _SQLI_REOPEN_CODES or record.origin != origin
        or record.parameter != name or not template.fullmatch(record.path)
    ):
        return False
    if not engine:
        return True
    if not _identity_bound(summary, artifact):
        return False
    attestations = [
        item for item in artifact.result.attested_sqli_reviews
        if item.verifier_call_id == record.verifier_call_id
    ]
    if len(attestations) != 1:
        return False
    attested = attestations[0]
    findings = artifact.result.findings
    index = attested.finding_index
    if type(index) is not int or not 0 <= index < len(findings):
        return False
    finding = findings[index]
    if (
        attested.parameter != record.parameter or attested.parameter != name
        or tuple(record.transaction_ids) != tuple(attested.evidence_call_ids)
        or not record.transaction_ids
        or finding.check != SQLI_CHECK or finding.verdict != "REVIEW"
        or finding.reason_code != attested.reason_code
        or finding.reason_code != record.reason_code
    ):
        return False
    first = artifact.masked_transactions.get(record.transaction_ids[0])
    request = first.get("request") if isinstance(first, Mapping) else None
    where = _origin_path(request.get("url")) if isinstance(request, Mapping) else None
    return where is not None and where == (record.origin, record.path)


def _sqli_review_findings(
    state: ExplorationState, templates: list[re.Pattern[str]],
) -> tuple[int, set[int]]:
    """(REVIEW sqli findings on a declared path, indexes of templates with an unattested one).

    A template has an unattested finding when a worker reported a sqli finding on its path but
    recorded no sqli verifier record (chain or review) on that path."""
    reviews, unattested = 0, set()
    for summary in state.summaries:
        recorded = {
            index for index, template in enumerate(templates)
            for record in (*summary.sqli_chain_records, *summary.sqli_review_records)
            if template.fullmatch(record.path)
        }
        for finding in summary.findings:
            if finding.check != SQLI_CHECK:
                continue
            where = _origin_path(finding.target)
            for index, template in enumerate(templates):
                if where is not None and template.fullmatch(where[1]):
                    if index not in recorded:
                        unattested.add(index)
                    reviews += finding.verdict == "REVIEW"
    return reviews, unattested


def _undeclared_query_names(
    artifacts: Mapping[str, Any], origin: str, targets: list[tuple[re.Pattern[str], set[str]]],
) -> int:
    """Distinct (target, query name) pairs seen on a 2xx GET of a declared path, not declared."""
    seen: set[tuple[int, str]] = set()
    for artifact in artifacts.values():
        for item in artifact.masked_transactions.values():
            request = item.get("request") if isinstance(item, Mapping) else None
            if not isinstance(request, Mapping) or request.get("method") != "GET":
                continue
            where = _origin_path(request.get("url"))
            if where is None or where[0] != origin or not 200 <= transaction_status(item) < 300:
                continue
            for index, (template, declared) in enumerate(targets):
                if template.fullmatch(where[1]):
                    for name, _ in _query_pairs(request.get("url")) or ():
                        if name not in declared:
                            seen.add((index, name))
    return len(seen)


def sqli_units(
    state: ExplorationState, scope: Mapping[str, Any], origins: Any, *,
    artifacts: Mapping[str, Any] | None = None,
) -> SqliLedger:
    """Units, their states and the diagnostics of a declared SQLi run.

    `origins` are the origins of the run's target URLs; anything but exactly one leaves the
    scope unbound and the ledger is the single open gap. `artifacts` maps a worker run ID to its
    execution artifact; with it (engine settlement) every record is checked against the
    archive (F1 to F10), without it (planner) the ledger is provisional."""
    targets = list(scope["targets"])
    declared_pairs = sum(len(target["parameters"]) for target in targets)
    origin_set = set(origins)
    if len(origin_set) != 1:
        ledger = SqliLedger((), (SqliGap(
            SQLI_GAP_UNBOUND, "origin_unbound",
            "the objective's target URLs do not name exactly one origin",
        ),), unmaterialized=declared_pairs)
        if ledger.units or len(ledger.rows()) != 1:
            raise ValueError("unbound sqli scope must hold exactly one gap row")
        return ledger
    (origin,) = origin_set
    templates = [_template_regex(target["path"]) for target in targets]
    review_findings, unattested = _sqli_review_findings(state, templates)
    attributed: set[tuple[int, str]] = set()
    units: list[SqliUnit] = []
    for index, target in enumerate(targets):
        path, template = target["path"], templates[index]
        for placeholder in _PLACEHOLDER.findall(path):
            units.append(SqliUnit(
                coverage_unit_id(SQLI_CHECK, ["GET", origin, path, "path", placeholder[1:-1]]),
                "GET", origin, path, placeholder[1:-1], "path", "out_of_scope",
                "location_out_of_scope",
            ))
        for name in target["parameters"]:
            unit_id = coverage_unit_id(
                SQLI_CHECK, ["GET", origin, path, "query", name, SQLI_VERIFIER]
            )
            valid: list[tuple[tuple[int, int], IntentExecutionSummary, Any]] = []
            reopen: list[tuple[int, int]] = []
            seen_record = False
            for position, summary in enumerate(state.summaries):
                artifact = None if artifacts is None else artifacts.get(summary.worker_run_id)
                for record in summary.sqli_chain_records:
                    if record.parameter != name or not template.fullmatch(record.path):
                        continue
                    seen_record = True
                    if _valid_sqli_verdict(
                        record, summary, artifact,
                        origin=origin, template=template, name=name,
                        engine=artifacts is not None,
                    ):
                        key = (position, _activity_index(summary, record.verifier_call_id))
                        valid.append((key, summary, record))
                for review in summary.sqli_review_records:
                    if review.parameter != name or not template.fullmatch(review.path):
                        continue
                    if _attributed_review(
                        review, summary, artifact,
                        origin=origin, template=template, name=name,
                        engine=artifacts is not None,
                    ):
                        attributed.add((position, review.verifier_call_id))
                        reopen.append(
                            (position, _activity_index(summary, review.verifier_call_id))
                        )
            fails = [item for item in valid if item[2].verdict == "FAIL"]
            passes = [item for item in valid if item[2].verdict == "PASS"]
            base = (unit_id, "GET", origin, path, name, "query")
            if fails:
                _, summary, record = min(fails, key=lambda item: item[0])
                units.append(SqliUnit(
                    *base, "fail", "", summary.worker_run_id, record.verifier_call_id
                ))
            elif passes:
                key, summary, record = max(passes, key=lambda item: item[0])
                if any(item > key for item in reopen):
                    units.append(SqliUnit(*base, "unassessed", "contradicting_review"))
                else:
                    units.append(SqliUnit(
                        *base, "pass", "", summary.worker_run_id, record.verifier_call_id
                    ))
            elif seen_record:
                units.append(SqliUnit(*base, "unassessed", "evidence_unqualified"))
            elif index in unattested:
                units.append(SqliUnit(*base, "unassessed", "verifier_unattested"))
            else:
                units.append(SqliUnit(*base, "unassessed", "not_attempted"))
    ledger = SqliLedger(
        tuple(sorted(units, key=lambda unit: unit.unit_id)), (),
        undeclared_names=0 if artifacts is None else _undeclared_query_names(
            artifacts, origin,
            [(templates[i], set(target["parameters"])) for i, target in enumerate(targets)],
        ),
        review_unattributed=max(0, review_findings - len(attributed)),
    )
    queries = [unit for unit in ledger.units if unit.location == "query"]
    if (
        len(queries) != declared_pairs or ledger.gaps
        or len({unit.unit_id for unit in ledger.units}) != len(ledger.units)
    ):
        raise ValueError("sqli ledger does not hold one unit per declared parameter")
    return ledger
