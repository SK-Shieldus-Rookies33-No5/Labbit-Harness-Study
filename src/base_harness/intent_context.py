"""Intent-lineage context: records, snapshots, round inputs, disclosure and worker views.

RFC v6 (Astra-approved), sections 3, 4 and 5.2. This shared module imports only `types` and
`redaction`. It holds no persistence code: the store is per run, in memory and append-only (I2).

Names, field order and enum strings are frozen by the RFC; logged enum strings are a
compatibility contract. Every dataclass re-validates itself on construction (section 3.1), so an
inconsistent record, snapshot, round input or handoff cannot exist as an object. Admission of a
self-consistent object is a separate step: `verify_round_input` compares it with the engine's
`LineageHandoff` (section 4.1).
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, fields, is_dataclass, replace
from enum import StrEnum
from threading import Lock
from typing import Any
from urllib.parse import urlsplit

from base_harness.redaction import (
    _PUBLIC_CONTEXT_HANDLE,
    mask_known_secrets,
    sanitize_output_text,
)
from base_harness.types import (
    ASSURANCE_TIERS,
    CONTEXT_MODE_INTENT_LINEAGE,
    CONTEXT_MODE_LEGACY,
    CONTEXT_MODE_PI_COMPACTION,
    CONTEXT_MODES,
    PRODUCER_KINDS,
    IntentExecutionSummary,
    IntentTask,
    StopReason,
    ToolStatus,
    Verdict,
    VulnerabilityRecord,
    WorkerExecutionArtifact,
)

# --------------------------------------------------------------------------- constants (section 3)

SCHEMA_VERSION = 1
POLICY_VERSION = "intent-lineage-policy-1"
MAX_WIRE_INT = 9_999_999
MAX_PRIOR_INTENT_REFS = 5
MAX_CARD_OUTCOMES = 8
MAX_RECORD_OUTCOMES = 16
MAX_CARD_BLOCKERS = 3
MAX_TRANSACTION_POINTERS = 16
MAX_EVIDENCE_POINTERS = 12
MAX_DISCOVERY_POINTERS = 10
MAX_CARD_DISCOVERIES = 6
MAX_CARD_PARENTS = 12
MAX_DETAIL_BYTES = 4096
MAX_WORKER_VIEW_BYTES = 2048
WORKER_VIEW_WRAP_BYTES = 194
WORKER_VIEW_SECTION_BYTES = 37
MAX_WORKER_VIEW_BUNDLE_BYTES = 11247
MIN_VIEW_MAX_BYTES = 535
MAX_ACCOUNT_ROWS = 32
MAX_OPEN_REQUIRED_WORK = 32
MAX_TEST_MATRIX_ROWS = 150
TEST_MATRIX_FOLD_ROWS = 20
MAX_BLOCKER_ROWS = 40
MAX_OVERLAY_RECORDS = 16
MAX_OVERLAY_BYTES = 49152

INTENT_ID = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
PROFILE_TOKEN = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
SAFE_TOKEN = re.compile(r"[A-Za-z0-9_.:-]{1,128}\Z")
CHECK_TOKEN = re.compile(r"[a-z0-9_-]{1,48}\Z")
REASON_TOKEN = re.compile(r"[A-Za-z0-9_.:-]{1,64}\Z")
REJECTED_ID_PLACEHOLDER = "lineage:r{round}:i{index}"
_PLACEHOLDER = re.compile(r"lineage:r(0|[1-9][0-9]{0,6}):i(0|[1-9][0-9]{0,6})\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_END_TOKEN = re.compile(r"[A-Za-z0-9_.:-]{1,48}\Z")

# String byte caps (section 6.2).
MAX_LABEL_BYTES = 240
MAX_SUBJECT_BYTES = 200
MAX_END_BYTES = 48
MAX_ACCOUNT_ORIGIN_BYTES = 200
MAX_ACCOUNT_ALIAS_BYTES = 64

OTHER = "other"
REDACTED = "redacted"
PRIVATE_COMPLETED = "private_completed"
PRIVATE_FAILED = "private_failed"
SKIPPED_PREFIX = "skipped:"
PRIVATE_LABEL = "private document work"
PRIOR_INTENT_LABEL_PREFIX = "prior_intent:"

# Closed skip reason codes (section 5.6); anything else is stored as "other".
SKIP_REASON_CODES: tuple[str, ...] = (
    "budget", "cancelled", "timeout", "skipped", "worker_error", "input_unavailable",
    "permission_denied", "bola_candidate_route_mismatch", "xss_chain_unavailable",
    "xss_workflow_replanned", "unsettled",
)
ERROR_CODES: tuple[str, ...] = ("", "error", "tool_errors", "document_worker_failed", REDACTED)
# Blocker classes in their fixed order (section 6.4) and their fixed retry texts.
BLOCKER_CLASSES: tuple[str, ...] = (
    "policy_blocked", "permission_denied", "waf", "baseline_unreachable", "tool_unavailable",
)
BLOCKER_RETRY: Mapping[str, str] = {
    "policy_blocked": "different tool or in-scope target",
    "permission_denied": "narrower request only",
    "waf": "none in this run for the same subject and check",
    "baseline_unreachable": "a new baseline under a current context",
    "tool_unavailable": "a different profile, or valid inputs",
}
ACCOUNT_STATES: tuple[str, ...] = (
    "unpublished", "lease_fresh", "revalidation_pending", "needs_revalidate", "invalidated",
)
_VERDICTS = frozenset(item.value for item in Verdict)
_STOP_REASONS = frozenset(item.value for item in StopReason)
_VERDICT_RANK = {"FAIL": 0, "REVIEW": 1, "PASS": 2}
# Card outcome order: host-produced before model-produced. "Host-produced" is decided by the
# assurance tier the host recorded, never by model text.
_HOST_TIERS = frozenset({"specialist_verifier", "host_contract"})


# --------------------------------------------------------------------------- enums


class ReferenceKind(StrEnum):
    TRANSACTION = "transaction"
    EVIDENCE = "evidence"
    DISCOVERY = "discovery"


class EdgeKind(StrEnum):
    DEPENDS_ON = "depends_on"
    PRIOR_INTENT_REF = "prior_intent_ref"
    DISCOVERY = "discovery"


class Visibility(StrEnum):
    PRIVATE_DOCUMENT = "private_document"
    SKIPPED = "skipped"
    NOT_CLEAN = "not_clean"
    SHAREABLE = "shareable"


class SkipKind(StrEnum):
    NONE = ""
    NOT_ADMITTED = "not_admitted"
    UNSTARTED = "unstarted"
    NO_ARTIFACT = "no_artifact"


class DataClass(StrEnum):
    IDENTITY = "identity"
    OUTCOME = "outcome"
    POINTER = "pointer"
    PROSE = "prose"


class RejectionCode(StrEnum):
    MALFORMED = "malformed"
    SELF = "self"
    DUPLICATE = "duplicate"
    OVER_LIMIT = "over_limit"
    SAME_ROUND = "same_round"
    UNKNOWN = "unknown"
    NOT_EXECUTED = "not_executed"
    PRODUCER_PRIVATE = "producer_private"
    PRODUCER_NOT_CLEAN = "producer_not_clean"
    PRODUCER_REDACTED = "producer_redacted"
    CONSUMER_PRIVATE = "consumer_private"
    PROFILE_DENIED = "profile_denied"
    VIEW_TOO_LARGE = "view_too_large"
    LINEAGE_DISABLED = "lineage_disabled"
    ID_MALFORMED = "id_malformed"
    ID_EXCLUDED = "id_excluded"
    ID_FINAL = "id_final"
    DEPENDENCY_REJECTED = "dependency_rejected"
    SHARED_PERMISSION_REJECTED = "shared_permission_rejected"


class SnapshotFault(StrEnum):
    MISSING = "missing"
    FOREIGN_RUN = "foreign_run"
    WRONG_ROUND = "wrong_round"
    POLICY = "policy"
    MEMBERSHIP = "membership"
    EXCLUSION = "exclusion"
    ASSURANCE = "assurance"
    BINDING = "binding"


_POINTER_CAPS: Mapping[ReferenceKind, int] = {
    ReferenceKind.TRANSACTION: MAX_TRANSACTION_POINTERS,
    ReferenceKind.EVIDENCE: MAX_EVIDENCE_POINTERS,
    ReferenceKind.DISCOVERY: MAX_DISCOVERY_POINTERS,
}
# Fields of each class (section 4.2). Pointer grants are per kind.
CLASS_FIELDS: Mapping[DataClass, tuple[str, ...]] = {
    DataClass.IDENTITY: ("intent_id", "attempt", "round_index", "profile_id", "end", "clean"),
    DataClass.OUTCOME: ("check", "verdict", "reason_code", "assurance_tier", "producer_kind"),
    DataClass.POINTER: tuple(kind.value for kind in ReferenceKind),
}
GRANT_ORDER: tuple[str, ...] = (
    "identity", "outcome", "pointer:transaction", "pointer:evidence", "pointer:discovery",
)
SHARING_PROFILES = frozenset({
    "general", "sqli_exposure", "sqli_proof", "xss_proof", "bola_idor", "pentest_oracle",
    "file_download_proof",
})


# --------------------------------------------------------------------------- errors


class IntentContextConflict(ValueError):
    """A second append of a journal identity with different identity scalars, or a bad attempt."""


class LineageContractError(ValueError):
    """A caller or wiring fault; never used for a bad ref."""


class LineageFault(LineageContractError):
    """A whole-round fault. Never converted to a per-ref code."""

    def __init__(self, fault: SnapshotFault) -> None:
        if not isinstance(fault, SnapshotFault):
            raise LineageContractError("LineageFault needs a SnapshotFault")
        super().__init__(fault.value)
        self.fault = fault


# --------------------------------------------------------------------------- validation helpers


def _fail(message: str) -> None:
    raise LineageContractError(message)


def _int(name: str, value: object, *, low: int = 0) -> None:
    if type(value) is not int or not low <= value <= MAX_WIRE_INT:
        _fail(f"{name} must be an int in [{low}, {MAX_WIRE_INT}]")


def _bool(name: str, value: object) -> None:
    if type(value) is not bool:
        _fail(f"{name} must be a bool")


def _utf8_len(value: str) -> int:
    return len(value.encode("utf-8"))


def _has_control(value: str) -> bool:
    return any(unicodedata.category(ch) == "Cc" for ch in value)


def _text(name: str, value: object, max_bytes: int, *, empty: bool = True) -> None:
    if type(value) is not str:
        _fail(f"{name} must be a str")
    assert isinstance(value, str)
    if not value and not empty:
        _fail(f"{name} must not be empty")
    if _utf8_len(value) > max_bytes:
        _fail(f"{name} exceeds {max_bytes} bytes")


def _token(name: str, value: object, pattern: re.Pattern[str], *, empty: bool = False) -> None:
    if type(value) is not str:
        _fail(f"{name} must be a str")
    assert isinstance(value, str)
    if empty and value == "":
        return
    if not pattern.match(value):
        _fail(f"{name} does not match its pattern")


def _tuple(
    name: str, value: object, element: type | tuple[type, ...], cap: int | None = None,
) -> None:
    if type(value) is not tuple:
        _fail(f"{name} must be a tuple")
    assert isinstance(value, tuple)
    if any(not isinstance(item, element) for item in value):
        _fail(f"{name} holds an element of the wrong type")
    if cap is not None and len(value) > cap:
        _fail(f"{name} exceeds {cap} entries")


def _enum(name: str, value: object, enum: type[StrEnum]) -> None:
    if not isinstance(value, enum):
        _fail(f"{name} must be a {enum.__name__} member")


def _totals_fit(*rows: tuple[str, int, int]) -> None:
    """kept + omitted is a total and must itself be a wire integer (section 6.2): a count
    that renders after reduction never exceeds 7 digits."""
    for name, kept, omitted in rows:
        if kept + omitted > MAX_WIRE_INT:
            _fail(f"{name}: kept + omitted exceeds {MAX_WIRE_INT}")


def _hex64(name: str, value: object) -> None:
    if type(value) is not str or not _HEX64.match(value):
        _fail(f"{name} must be 64 lowercase hex characters")


def _valid_end(end: str) -> bool:
    if end in _STOP_REASONS or end in (PRIVATE_COMPLETED, PRIVATE_FAILED, REDACTED):
        return True
    if end.startswith(SKIPPED_PREFIX):
        return end[len(SKIPPED_PREFIX):] in (*SKIP_REASON_CODES, OTHER)
    return False


def _plain(value: Any) -> Any:
    """Canonical JSON form for digests: enums by value, containers as lists, dataclasses by
    class name and field values in declaration order."""
    if isinstance(value, StrEnum):
        return value.value
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, ExclusionEpoch):
        return [value.context_ids, value.secrets, value.complete]
    if is_dataclass(value) and not isinstance(value, type):
        return [type(value).__name__, *(_plain(getattr(value, f.name)) for f in fields(value))]
    if isinstance(value, (tuple, list)):
        return [_plain(item) for item in value]
    if isinstance(value, frozenset):
        return sorted((_plain(item) for item in value), key=lambda item: json.dumps(item))
    raise LineageContractError(f"cannot digest {type(value).__name__}")


def _digest(value: Any) -> str:
    encoded = json.dumps(_plain(value), ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def rejected_id_placeholder(round_index: int, index: int) -> str:
    """The public stand-in for an unusable own ID: a constant plus host integers."""
    _int("round_index", round_index)
    _int("index", index)
    return REJECTED_ID_PLACEHOLDER.format(round=round_index, index=index)


def normalize_skip_reason(code: object) -> str:
    return code if isinstance(code, str) and code in SKIP_REASON_CODES else OTHER


# --------------------------------------------------------------------------- dataclasses


@dataclass(frozen=True, slots=True)
class OwnedPointer:
    owner_worker_run_id: str
    reference_kind: ReferenceKind
    reference_id: str

    def __post_init__(self) -> None:
        _token("owner_worker_run_id", self.owner_worker_run_id, SAFE_TOKEN)
        _enum("reference_kind", self.reference_kind, ReferenceKind)
        _token("reference_id", self.reference_id, SAFE_TOKEN)


@dataclass(frozen=True, slots=True)
class OutcomeFact:
    finding_index: int
    check: str
    verdict: str
    reason_code: str
    assurance_tier: str
    producer_kind: str

    def __post_init__(self) -> None:
        _int("finding_index", self.finding_index)
        _token("check", self.check, CHECK_TOKEN)
        if type(self.verdict) is not str or self.verdict not in _VERDICTS:
            _fail("verdict must be a Verdict value")
        _token("reason_code", self.reason_code, REASON_TOKEN)
        if type(self.assurance_tier) is not str or self.assurance_tier not in ASSURANCE_TIERS:
            _fail("assurance_tier must be a member of ASSURANCE_TIERS")
        if type(self.producer_kind) is not str or self.producer_kind not in PRODUCER_KINDS:
            _fail("producer_kind must be a member of PRODUCER_KINDS")


@dataclass(frozen=True, slots=True)
class LineageEdge:
    kind: EdgeKind
    target_id: str

    def __post_init__(self) -> None:
        _enum("kind", self.kind, EdgeKind)
        _token("target_id", self.target_id, INTENT_ID)


@dataclass(frozen=True, slots=True)
class PointerOmission:
    reference_kind: ReferenceKind
    count: int

    def __post_init__(self) -> None:
        _enum("reference_kind", self.reference_kind, ReferenceKind)
        _int("count", self.count)


def _check_blockers(value: object, cap: int) -> None:
    _tuple("blockers", value, tuple, cap)
    assert isinstance(value, tuple)
    for row in value:
        if len(row) != 2 or row[0] not in BLOCKER_CLASSES or type(row[0]) is not str:
            _fail("blocker rows are (class, code) with a known class")
        _token("blocker code", row[1], REASON_TOKEN)


@dataclass(frozen=True, slots=True)
class IntentCompactCard:
    intent_id: str
    attempt: int
    round_index: int
    profile_id: str
    worker_run_id: str
    label: str
    subject: str
    end: str
    clean: bool
    visibility: Visibility
    skip_kind: SkipKind
    outcomes: tuple[OutcomeFact, ...]
    outcomes_omitted: int
    blockers: tuple[tuple[str, str], ...]
    blockers_omitted: int
    txn_count: int
    evidence_count: int
    discovery_ids: tuple[str, ...]
    discovery_count: int
    parents: tuple[LineageEdge, ...]
    parents_omitted: int
    suppressed: int

    def __post_init__(self) -> None:
        _token("intent_id", self.intent_id, INTENT_ID, empty=True)
        _int("attempt", self.attempt, low=1)
        _int("round_index", self.round_index)
        _token("profile_id", self.profile_id, PROFILE_TOKEN)
        _token("worker_run_id", self.worker_run_id, SAFE_TOKEN, empty=True)
        _text("label", self.label, MAX_LABEL_BYTES)
        _text("subject", self.subject, MAX_SUBJECT_BYTES)
        if _has_control(self.label) or _has_control(self.subject):
            _fail("label and subject must not contain control characters")
        _text("end", self.end, MAX_END_BYTES, empty=False)
        if not _valid_end(self.end):
            _fail("end must be a StopReason value or a fixed lineage token")
        _bool("clean", self.clean)
        _enum("visibility", self.visibility, Visibility)
        _enum("skip_kind", self.skip_kind, SkipKind)
        _tuple("outcomes", self.outcomes, OutcomeFact, MAX_CARD_OUTCOMES)
        _check_blockers(self.blockers, MAX_CARD_BLOCKERS)
        _tuple("discovery_ids", self.discovery_ids, str, MAX_CARD_DISCOVERIES)
        for item in self.discovery_ids:
            _token("discovery_id", item, SAFE_TOKEN)
        _tuple("parents", self.parents, LineageEdge, MAX_CARD_PARENTS)
        for name in (
            "outcomes_omitted", "blockers_omitted", "txn_count", "evidence_count",
            "discovery_count", "parents_omitted", "suppressed",
        ):
            _int(name, getattr(self, name))
        if self.discovery_count < len(self.discovery_ids):
            _fail("discovery_count is the total and cannot be below the listed IDs")
        _totals_fit(
            ("outcomes", len(self.outcomes), self.outcomes_omitted),
            ("blockers", len(self.blockers), self.blockers_omitted),
            ("parents", len(self.parents), self.parents_omitted),
        )


@dataclass(frozen=True, slots=True)
class IntentContextRecord:
    schema_version: int
    root_run_id: str
    round_index: int
    entry_seq: int
    intent_id: str
    attempt: int
    profile_id: str
    worker_run_id: str
    visibility: Visibility
    redacted: bool
    card: IntentCompactCard
    edges: tuple[LineageEdge, ...]
    outcomes: tuple[OutcomeFact, ...]
    outcomes_omitted: int
    outcomes_available: bool
    pointers: tuple[OwnedPointer, ...]
    pointers_omitted: tuple[PointerOmission, ...]
    detail_text: str
    detail_omitted_bytes: int
    error_code: str

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != SCHEMA_VERSION:
            _fail("unsupported schema_version")
        _token("root_run_id", self.root_run_id, SAFE_TOKEN)
        _int("round_index", self.round_index)
        _int("entry_seq", self.entry_seq)
        _token("intent_id", self.intent_id, INTENT_ID)
        _int("attempt", self.attempt, low=1)
        _token("profile_id", self.profile_id, PROFILE_TOKEN)
        _token("worker_run_id", self.worker_run_id, SAFE_TOKEN, empty=True)
        _enum("visibility", self.visibility, Visibility)
        _bool("redacted", self.redacted)
        if not isinstance(self.card, IntentCompactCard):
            _fail("card must be an IntentCompactCard")
        _tuple("edges", self.edges, LineageEdge)
        _tuple("outcomes", self.outcomes, OutcomeFact, MAX_RECORD_OUTCOMES)
        _int("outcomes_omitted", self.outcomes_omitted)
        _bool("outcomes_available", self.outcomes_available)
        _tuple("pointers", self.pointers, OwnedPointer)
        for kind, cap in _POINTER_CAPS.items():
            if sum(1 for p in self.pointers if p.reference_kind is kind) > cap:
                _fail(f"more than {cap} {kind.value} pointers")
        _tuple("pointers_omitted", self.pointers_omitted, PointerOmission)
        if tuple(item.reference_kind for item in self.pointers_omitted) != tuple(ReferenceKind):
            _fail("pointers_omitted holds one entry per ReferenceKind, in enum order")
        _text("detail_text", self.detail_text, MAX_DETAIL_BYTES)
        _int("detail_omitted_bytes", self.detail_omitted_bytes)
        if type(self.error_code) is not str or self.error_code not in ERROR_CODES:
            _fail("unknown error_code")
        _totals_fit(("outcomes", len(self.outcomes), self.outcomes_omitted), *(
            (f"{item.reference_kind.value} pointers",
             sum(1 for p in self.pointers if p.reference_kind is item.reference_kind), item.count)
            for item in self.pointers_omitted
        ))
        _totals_fit(("detail bytes", _utf8_len(self.detail_text), self.detail_omitted_bytes))
        card = self.card
        if (card.attempt, card.round_index, card.visibility) != (
            self.attempt, self.round_index, self.visibility,
        ):
            _fail("record and card disagree on attempt, round_index or visibility")
        if not self.outcomes_available and (self.outcomes or self.outcomes_omitted or card.outcomes
                                            or card.outcomes_omitted):
            _fail("outcomes without outcomes_available")
        skipped = card.skip_kind is not SkipKind.NONE
        if skipped and (self.outcomes or self.pointers or card.outcomes):
            _fail("a skipped record has no outcomes and no pointers")
        if card.skip_kind is SkipKind.NONE and self.visibility is Visibility.SKIPPED:
            _fail("a SKIPPED record needs a skip kind")
        if card.skip_kind is not SkipKind.NONE and self.visibility in (
            Visibility.SHAREABLE, Visibility.NOT_CLEAN,
        ):
            _fail("a record with a skip kind is SKIPPED or PRIVATE_DOCUMENT")
        if self.redacted:
            self._check_tombstone()
            return
        if self.error_code == REDACTED:
            _fail("error_code redacted only on a tombstone")
        if (card.intent_id, card.profile_id, card.worker_run_id) != (
            self.intent_id, self.profile_id, self.worker_run_id,
        ):
            _fail("record and card disagree on intent_id, profile_id or worker_run_id")
        # Design 4.1: clean is the quality signal and implies SHAREABLE; a SHAREABLE record may
        # have had errored tool calls (error_code tool_errors) but never ended in error.
        if card.clean and self.visibility is not Visibility.SHAREABLE:
            _fail("a clean record is SHAREABLE")
        if card.clean and self.error_code:
            _fail("a clean record has no error code")
        if self.visibility is Visibility.SHAREABLE and self.error_code not in ("", "tool_errors"):
            _fail("a SHAREABLE record has no error code but tool_errors")
        if (
            self.visibility is not Visibility.PRIVATE_DOCUMENT
            and self.profile_id not in SHARING_PROFILES
        ):
            # Section 3.2 / 4.2: a profile outside the sharing set is private, whatever a
            # caller or a custom policy says.
            _fail("a profile outside SHARING_PROFILES is always PRIVATE_DOCUMENT")
        if self.visibility is Visibility.PRIVATE_DOCUMENT:
            self._check_private()

    def _check_tombstone(self) -> None:
        card = self.card
        if (
            self.profile_id != OTHER or self.worker_run_id or self.edges or self.outcomes
            or self.outcomes_omitted or self.outcomes_available or self.pointers
            or any(item.count for item in self.pointers_omitted) or self.detail_text
            or self.detail_omitted_bytes or self.error_code != REDACTED
        ):
            _fail("a tombstone record holds only its identity")
        if (
            card.intent_id or card.profile_id != OTHER or card.worker_run_id or card.label
            or card.subject or card.end != REDACTED or card.clean or card.suppressed != 1
            or card.outcomes or card.blockers or card.discovery_ids or card.parents
            or card.outcomes_omitted or card.blockers_omitted or card.txn_count
            or card.evidence_count or card.discovery_count or card.parents_omitted
        ):
            _fail("a tombstone card holds only its identity")

    def _check_private(self) -> None:
        card = self.card
        if (
            card.label != PRIVATE_LABEL or card.subject or card.clean or self.outcomes_available
            or self.outcomes or self.pointers or card.blockers or card.discovery_ids
            or card.outcomes or self.detail_text or self.detail_omitted_bytes
            or any(item.count for item in self.pointers_omitted) or card.outcomes_omitted
            or card.blockers_omitted or card.txn_count or card.evidence_count
            or card.discovery_count or card.suppressed
        ):
            _fail("a private record holds identity scalars and fixed markers only")
        if any(edge.kind is not EdgeKind.DEPENDS_ON for edge in self.edges) or any(
            edge.kind is not EdgeKind.DEPENDS_ON for edge in card.parents
        ):
            _fail("a private record has depends_on edges only")
        if card.skip_kind is SkipKind.NONE:
            if card.end not in (PRIVATE_COMPLETED, PRIVATE_FAILED):
                _fail("a private record that ran ends private_completed or private_failed")
            expected = "" if card.end == PRIVATE_COMPLETED else "document_worker_failed"
            if self.error_code != expected:
                _fail("private error_code does not match its end")
        elif not card.end.startswith(SKIPPED_PREFIX) or self.error_code:
            _fail("an unstarted private record ends skipped:<code> with no error code")


@dataclass(frozen=True, slots=True)
class DisclosureRule:
    producer_profile: str
    consumer_profile: str
    data_class: DataClass
    field: str

    def __post_init__(self) -> None:
        _token("producer_profile", self.producer_profile, PROFILE_TOKEN)
        _token("consumer_profile", self.consumer_profile, PROFILE_TOKEN)
        _enum("data_class", self.data_class, DataClass)
        if self.data_class is DataClass.PROSE:
            _fail("a policy that grants prose is rejected in v1")
        if type(self.field) is not str or self.field not in CLASS_FIELDS[self.data_class]:
            _fail("field is not a member of its class")


@dataclass(frozen=True, slots=True)
class DisclosurePolicy:
    version: str
    rules: frozenset[DisclosureRule]

    def __post_init__(self) -> None:
        if type(self.version) is not str or self.version != POLICY_VERSION:
            _fail("unknown disclosure policy version")
        if type(self.rules) is not frozenset or any(
            not isinstance(rule, DisclosureRule) for rule in self.rules
        ):
            _fail("rules must be a frozenset of DisclosureRule")
        held: dict[tuple[str, str, DataClass], set[str]] = {}
        for rule in self.rules:
            key = (rule.producer_profile, rule.consumer_profile, rule.data_class)
            held.setdefault(key, set()).add(rule.field)
        for (_, _, data_class), names in held.items():
            if data_class is not DataClass.POINTER and names != set(CLASS_FIELDS[data_class]):
                _fail("a grant is per class, never a strict subset of a class")

    @property
    def policy_id(self) -> str:
        rows = sorted(
            (r.producer_profile, r.consumer_profile, r.data_class.value, r.field)
            for r in self.rules
        )
        encoded = json.dumps(
            [self.version, [list(row) for row in rows]], ensure_ascii=False, separators=(",", ":"),
        )
        return hashlib.sha256(encoded.encode("utf-8")).hexdigest()

    def granted(self, producer_profile: str, consumer_profile: str) -> tuple[str, ...]:
        """What a view from this producer to this consumer may hold, in GRANT_ORDER."""
        held = {
            (rule.data_class, rule.field)
            for rule in self.rules
            if rule.producer_profile == producer_profile
            and rule.consumer_profile == consumer_profile
        }
        out: list[str] = []
        if all((DataClass.IDENTITY, name) in held for name in CLASS_FIELDS[DataClass.IDENTITY]):
            out.append("identity")
        else:
            return ()
        if all((DataClass.OUTCOME, name) in held for name in CLASS_FIELDS[DataClass.OUTCOME]):
            out.append("outcome")
        out.extend(
            f"pointer:{kind.value}" for kind in ReferenceKind
            if (DataClass.POINTER, kind.value) in held
        )
        return tuple(out)


def build_policy(
    pairs: Iterable[tuple[str, str]], *, outcome: bool = True,
    pointer_kinds: Iterable[ReferenceKind] = tuple(ReferenceKind),
) -> DisclosurePolicy:
    """A policy granting identity (and optionally outcome and pointer kinds) for each pair."""
    kinds = tuple(pointer_kinds)
    rules: set[DisclosureRule] = set()
    for producer, consumer in pairs:
        classes = [DataClass.IDENTITY] + ([DataClass.OUTCOME] if outcome else [])
        for data_class in classes:
            rules.update(
                DisclosureRule(producer, consumer, data_class, name)
                for name in CLASS_FIELDS[data_class]
            )
        rules.update(
            DisclosureRule(producer, consumer, DataClass.POINTER, kind.value) for kind in kinds
        )
    return DisclosurePolicy(POLICY_VERSION, frozenset(rules))


# The v1 default: all classes and pointer kinds for every ordered pair of sharing profiles.
POLICY_1 = build_policy(
    (producer, consumer)
    for producer in sorted(SHARING_PROFILES)
    for consumer in sorted(SHARING_PROFILES)
)
POLICY_1_ID = POLICY_1.policy_id


@dataclass(frozen=True, slots=True)
class WorkerPriorIntentView:
    snapshot_id: str
    intent_id: str
    attempt: int
    round_index: int
    profile_id: str
    end: str
    clean: bool
    granted: tuple[str, ...]
    outcomes: tuple[OutcomeFact, ...] | None
    outcomes_omitted: int | None
    outcomes_available: bool | None
    pointers: tuple[OwnedPointer, ...] | None
    pointers_omitted: tuple[PointerOmission, ...] | None

    def __post_init__(self) -> None:
        _hex64("snapshot_id", self.snapshot_id)
        _token("intent_id", self.intent_id, INTENT_ID)
        _int("attempt", self.attempt, low=1)
        _int("round_index", self.round_index)
        _token("profile_id", self.profile_id, PROFILE_TOKEN)
        # A disclosed view copies a validated card's end; the view itself bounds it by bytes and
        # character class only, so the worst-case sizes of section 4.4 are constructible.
        _token("end", self.end, _END_TOKEN)
        _bool("clean", self.clean)
        _tuple("granted", self.granted, str)
        if not self.granted or self.granted[0] != "identity" or list(self.granted) != [
            item for item in GRANT_ORDER if item in self.granted
        ] or len(set(self.granted)) != len(self.granted):
            _fail("granted lists identity first, then known classes in GRANT_ORDER")
        if "outcome" in self.granted:
            _tuple("outcomes", self.outcomes, OutcomeFact, MAX_RECORD_OUTCOMES)
            _int("outcomes_omitted", self.outcomes_omitted)
            _bool("outcomes_available", self.outcomes_available)
            assert self.outcomes is not None and self.outcomes_omitted is not None
            # Reduction moves rows into the omitted count; the sum is what renders at worst.
            _totals_fit(("outcomes", len(self.outcomes), self.outcomes_omitted))
        elif (self.outcomes, self.outcomes_omitted, self.outcomes_available) != (None, None, None):
            _fail("outcome fields must be None when the outcome class is not granted")
        kinds = tuple(
            ReferenceKind(item.partition(":")[2]) for item in self.granted
            if item.startswith("pointer:")
        )
        if kinds:
            _tuple("pointers", self.pointers, OwnedPointer)
            _tuple("pointers_omitted", self.pointers_omitted, PointerOmission)
            assert self.pointers is not None and self.pointers_omitted is not None
            if any(p.reference_kind not in kinds for p in self.pointers):
                _fail("a pointer of an ungranted kind")
            if tuple(item.reference_kind for item in self.pointers_omitted) != kinds:
                _fail("pointers_omitted lists exactly the granted kinds")
            for item in self.pointers_omitted:
                held = sum(1 for p in self.pointers if p.reference_kind is item.reference_kind)
                if held > _POINTER_CAPS[item.reference_kind]:
                    _fail(f"more than {_POINTER_CAPS[item.reference_kind]} "
                          f"{item.reference_kind.value} pointers")
                _totals_fit((f"{item.reference_kind.value} pointers", held, item.count))
        elif (self.pointers, self.pointers_omitted) != (None, None):
            _fail("pointer fields must be None when no pointer kind is granted")


@dataclass(frozen=True, slots=True)
class PriorIntentDisclosure:
    producer_intent_id: str
    snapshot_id: str
    rejection: RejectionCode | None
    view: WorkerPriorIntentView | None

    def __post_init__(self) -> None:
        _token("producer_intent_id", self.producer_intent_id, INTENT_ID, empty=True)
        _hex64("snapshot_id", self.snapshot_id)
        if (self.rejection is None) == (self.view is None):
            _fail("exactly one of rejection and view is set")
        if self.rejection is not None:
            _enum("rejection", self.rejection, RejectionCode)
        if self.view is not None:
            if not isinstance(self.view, WorkerPriorIntentView):
                _fail("view must be a WorkerPriorIntentView")
            if (self.view.intent_id, self.view.snapshot_id) != (
                self.producer_intent_id, self.snapshot_id,
            ):
                _fail("the view does not answer this request")


@dataclass(frozen=True, slots=True)
class LineageRejection:
    intent_index: int
    intent_id: str
    stage: str
    codes: tuple[tuple[int, RejectionCode], ...]

    def __post_init__(self) -> None:
        _int("intent_index", self.intent_index)
        if type(self.intent_id) is not str or not (
            INTENT_ID.match(self.intent_id) or _PLACEHOLDER.match(self.intent_id)
        ):
            _fail("intent_id is a usable ID or the placeholder")
        if self.stage not in ("planner", "g0", "g1", "g2"):
            _fail("unknown stage")
        _tuple("codes", self.codes, tuple)
        for row in self.codes:
            if len(row) != 2 or type(row[0]) is not int or not -1 <= row[0] <= MAX_WIRE_INT:
                _fail("codes are (position, code) with position >= -1")
            _enum("code", row[1], RejectionCode)


@dataclass(frozen=True, slots=True)
class ExclusionEpoch:
    context_ids: int
    secrets: int
    complete: bool

    def __post_init__(self) -> None:
        _int("context_ids", self.context_ids)
        _int("secrets", self.secrets)
        _bool("complete", self.complete)

    def advanced_from(self, earlier: ExclusionEpoch) -> bool:
        """A strict advance in the monotone order: nothing moved backwards, something changed."""
        return (
            self.context_ids >= earlier.context_ids
            and self.secrets >= earlier.secrets
            and (earlier.complete or not self.complete)
            and self != earlier
        )


SecretProbe = Callable[[str], "bool | None"]


class ExclusionState:
    """Immutable host exclusion state; built only by `LineageHost.exclusion_state`.

    It defines no `__eq__`: identity is the comparison (section 4.1).
    """

    __slots__ = ("run_id", "epoch", "context_ids", "_probe")
    run_id: str
    epoch: ExclusionEpoch
    context_ids: frozenset[str]

    def __init__(
        self, run_id: str, epoch: ExclusionEpoch, context_ids: frozenset[str], probe: SecretProbe,
    ) -> None:
        _token("run_id", run_id, SAFE_TOKEN)
        if not isinstance(epoch, ExclusionEpoch):
            _fail("epoch must be an ExclusionEpoch")
        if type(context_ids) is not frozenset or any(
            type(item) is not str or not item for item in context_ids
        ):
            _fail("context_ids must be a frozenset of nonempty strings")
        if not callable(probe):
            _fail("probe must be callable")
        object.__setattr__(self, "run_id", run_id)
        object.__setattr__(self, "epoch", epoch)
        object.__setattr__(self, "context_ids", context_ids)
        object.__setattr__(self, "_probe", probe)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("ExclusionState is immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("ExclusionState is immutable")

    def __repr__(self) -> str:
        return f"ExclusionState(run_id={self.run_id!r}, epoch={self.epoch!r})"

    def excluded(self, value: str) -> bool:
        """True when the data value must not be emitted (section 3.4). Fail closed on None."""
        if type(value) is not str:
            raise LineageContractError("excluded() takes a str")
        if not value:
            return False
        if any(context_id in value for context_id in self.context_ids):
            return True
        if _PUBLIC_CONTEXT_HANDLE.search(value):
            return True
        return self._probe(value) is not False

    def excluded_identifier(self, value: str) -> bool:
        """`excluded` for a closed-grammar identifier (design 2.3): a value that fully matches
        SAFE_TOKEN is excluded by an ever-registered context ID, a ctx-N handle or a probe that
        answers True; an unknown (None) probe answer does not exclude it. Any other value is
        free text and gets the strict `excluded` rule, which fails closed on None."""
        if type(value) is not str:
            raise LineageContractError("excluded_identifier() takes a str")
        if not value:
            return False
        if not SAFE_TOKEN.fullmatch(value):
            return self.excluded(value)
        if any(context_id in value for context_id in self.context_ids):
            return True
        if _PUBLIC_CONTEXT_HANDLE.search(value):
            return True
        return self._probe(value) is True


def _check_membership_rows(
    executed: object, skipped: object, *, name: str,
) -> None:
    _tuple(f"{name}.executed", executed, tuple)
    _tuple(f"{name}.skipped", skipped, tuple)
    assert isinstance(executed, tuple) and isinstance(skipped, tuple)
    for row in executed:
        if len(row) != 3:
            _fail("executed rows are (intent_id, worker_run_id, attempt)")
        _token("intent_id", row[0], INTENT_ID)
        _token("worker_run_id", row[1], SAFE_TOKEN)
        _int("attempt", row[2], low=1)
    for row in skipped:
        if len(row) != 3:
            _fail("skipped rows are (intent_id, attempt, skip_kind)")
        _token("intent_id", row[0], INTENT_ID)
        _int("attempt", row[1], low=1)
        if not isinstance(row[2], SkipKind) or row[2] is SkipKind.NONE:
            _fail("a skipped row needs a non-empty SkipKind")


@dataclass(frozen=True, slots=True)
class RoundMembership:
    executed: tuple[tuple[str, str, int], ...]
    skipped: tuple[tuple[str, int, SkipKind], ...]

    def __post_init__(self) -> None:
        _check_membership_rows(self.executed, self.skipped, name="membership")


def record_digest(record: IntentContextRecord) -> str:
    return _digest(record)


def _snapshot_id(
    root_run_id: str, for_round: int, policy_id: str, epoch: ExclusionEpoch,
    records: Sequence[IntentContextRecord],
) -> str:
    return _digest([
        SCHEMA_VERSION, root_run_id, for_round, policy_id, epoch,
        [record_digest(record) for record in records],
    ])


@dataclass(frozen=True, slots=True)
class IntentContextSnapshot:
    root_run_id: str
    for_round: int
    policy: DisclosurePolicy
    exclusion_epoch: ExclusionEpoch
    records: tuple[IntentContextRecord, ...]
    sealed_workers: tuple[str, ...]
    snapshot_id: str

    def __post_init__(self) -> None:
        _token("root_run_id", self.root_run_id, SAFE_TOKEN)
        _int("for_round", self.for_round, low=1)
        if not isinstance(self.policy, DisclosurePolicy):
            _fail("policy must be a DisclosurePolicy")
        if not isinstance(self.exclusion_epoch, ExclusionEpoch):
            _fail("exclusion_epoch must be an ExclusionEpoch")
        _tuple("records", self.records, IntentContextRecord)
        _tuple("sealed_workers", self.sealed_workers, str)
        if len(self.sealed_workers) != len(self.records):
            _fail("one sealed worker per record")
        previous: tuple[int, int] | None = None
        for record, worker in zip(self.records, self.sealed_workers, strict=True):
            if record.root_run_id != self.root_run_id:
                _fail("a record of another root")
            if record.round_index >= self.for_round:
                _fail("a record of the snapshot's own or a later round")
            key = (record.round_index, record.entry_seq)
            if previous is not None and key <= previous:
                _fail("records must be in strictly increasing (round_index, entry_seq) order")
            previous = key
            _token("sealed worker", worker, SAFE_TOKEN, empty=True)
            if not record.redacted and worker != record.worker_run_id:
                _fail("sealed worker differs from the record's worker")
        _hex64("snapshot_id", self.snapshot_id)
        expected = _snapshot_id(
            self.root_run_id, self.for_round, self.policy.policy_id, self.exclusion_epoch,
            self.records,
        )
        if self.snapshot_id != expected:
            _fail("snapshot_id does not match its records")

    def get(self, intent_id: str) -> IntentContextRecord | None:
        """The executed attempt, else the latest attempt."""
        matches = [record for record in self.records if record.intent_id == intent_id]
        for record in matches:
            if record.card.skip_kind is SkipKind.NONE:
                return record
        return matches[-1] if matches else None

    def membership(self) -> RoundMembership:
        executed: list[tuple[str, str, int]] = []
        skipped: list[tuple[str, int, SkipKind]] = []
        for record, worker in zip(self.records, self.sealed_workers, strict=True):
            if record.card.skip_kind is SkipKind.NONE:
                executed.append((record.intent_id, worker, record.attempt))
            else:
                skipped.append((record.intent_id, record.attempt, record.card.skip_kind))
        return RoundMembership(tuple(executed), tuple(skipped))


@dataclass(frozen=True, slots=True)
class AccountStateRow:
    origin: str
    account: str
    state: str

    def __post_init__(self) -> None:
        _text("origin", self.origin, MAX_ACCOUNT_ORIGIN_BYTES, empty=False)
        _text("account", self.account, MAX_ACCOUNT_ALIAS_BYTES, empty=False)
        if _has_control(self.origin) or _has_control(self.account):
            _fail("account rows must not contain control characters")
        if type(self.state) is not str or self.state not in ACCOUNT_STATES:
            _fail("unknown account state")


@dataclass(frozen=True, slots=True)
class AccountStates:
    run_id: str
    round_index: int
    rows: tuple[AccountStateRow, ...]
    total: int
    omitted_count: int

    def __post_init__(self) -> None:
        _token("run_id", self.run_id, SAFE_TOKEN)
        _int("round_index", self.round_index)
        _tuple("rows", self.rows, AccountStateRow, MAX_ACCOUNT_ROWS)
        _int("total", self.total)
        _int("omitted_count", self.omitted_count)
        if list(self.rows) != sorted(self.rows, key=lambda row: (row.origin, row.account)):
            _fail("account rows are sorted by (origin, account)")
        if self.omitted_count != self.total - len(self.rows):
            _fail("omitted_count must equal total - len(rows)")


def compute_binding(
    *, run_id: str, round_index: int, policy_id: str, assurance_policy_present: bool,
    epoch: ExclusionEpoch, snapshot_id: str, membership: RoundMembership,
    accounts: AccountStates | None,
) -> str:
    return _digest([
        SCHEMA_VERSION, run_id, round_index, policy_id, assurance_policy_present, epoch,
        snapshot_id, membership, accounts,
    ])


@dataclass(frozen=True, slots=True)
class LineageRoundInput:
    run_id: str
    round_index: int
    policy_id: str
    assurance_policy_present: bool
    exclusion: ExclusionState
    membership: RoundMembership
    snapshot: IntentContextSnapshot
    accounts: AccountStates | None
    binding: str

    def __post_init__(self) -> None:
        _token("run_id", self.run_id, SAFE_TOKEN)
        _int("round_index", self.round_index, low=1)
        _hex64("policy_id", self.policy_id)
        _bool("assurance_policy_present", self.assurance_policy_present)
        if not isinstance(self.exclusion, ExclusionState):
            _fail("exclusion must be an ExclusionState")
        if not isinstance(self.membership, RoundMembership):
            _fail("membership must be a RoundMembership")
        if not isinstance(self.snapshot, IntentContextSnapshot):
            _fail("snapshot must be an IntentContextSnapshot")
        if self.snapshot.root_run_id != self.run_id or self.exclusion.run_id != self.run_id:
            _fail("snapshot and exclusion state must belong to this run")
        if self.snapshot.for_round != self.round_index:
            _fail("snapshot was issued for another round")
        if self.policy_id != self.snapshot.policy.policy_id:
            _fail("policy_id does not match the snapshot's policy")
        if not self.assurance_policy_present and any(
            record.outcomes_available or record.outcomes or record.card.outcomes
            or record.card.blockers or record.card.blockers_omitted
            for record in self.snapshot.records
        ):
            _fail("outcomes or blockers without an assurance policy")
        if self.snapshot.exclusion_epoch != self.exclusion.epoch:
            _fail("snapshot epoch differs from the exclusion state's epoch")
        if self.membership != self.snapshot.membership():
            _fail("membership does not match the snapshot")
        if self.accounts is not None:
            if not isinstance(self.accounts, AccountStates):
                _fail("accounts must be AccountStates or None")
            if (self.accounts.run_id, self.accounts.round_index) != (
                self.run_id, self.round_index,
            ):
                _fail("account rows were read for another run or round")
            excluded = self.exclusion.excluded
            if any(excluded(row.origin) or excluded(row.account) for row in self.accounts.rows):
                # Section 3.4: account origins and aliases are data values, checked under the
                # state this input is issued under, not only when the rows were read.
                _fail("an account row holds a value excluded under the input's state")
        _hex64("binding", self.binding)
        expected = compute_binding(
            run_id=self.run_id, round_index=self.round_index, policy_id=self.policy_id,
            assurance_policy_present=self.assurance_policy_present,
            epoch=self.exclusion.epoch, snapshot_id=self.snapshot.snapshot_id,
            membership=self.membership, accounts=self.accounts,
        )
        if self.binding != expected:
            _fail("binding does not match the round input")


@dataclass(frozen=True, slots=True)
class LineageHandoff:
    run_id: str
    round_index: int
    policy_id: str
    assurance_policy_present: bool
    executed: tuple[tuple[str, str, int], ...]
    skipped: tuple[tuple[str, int, SkipKind], ...]
    input_binding: str
    exclusion: ExclusionState

    def __post_init__(self) -> None:
        _token("run_id", self.run_id, SAFE_TOKEN)
        _int("round_index", self.round_index, low=1)
        _hex64("policy_id", self.policy_id)
        _bool("assurance_policy_present", self.assurance_policy_present)
        _check_membership_rows(self.executed, self.skipped, name="handoff")
        _hex64("input_binding", self.input_binding)
        if not isinstance(self.exclusion, ExclusionState):
            _fail("exclusion must be an ExclusionState")
        if self.exclusion.run_id != self.run_id:
            _fail("the handoff's exclusion state belongs to another run")


# --------------------------------------------------------------------------- record builders


def is_private_task(task: IntentTask) -> bool:
    return bool(task.inputs) or task.profile_id not in SHARING_PROFILES


def artifact_clean(artifact: WorkerExecutionArtifact | None) -> bool:
    """The clean rule of `engine/runtime.py:2385-2396` (baseline), as a function."""
    return bool(
        artifact
        and artifact.result.stop_reason is StopReason.COMPLETED
        and artifact.result.final_text.strip()
        and not artifact.result.error
        and artifact.summary is not None
        and artifact.summary.stop_reason is StopReason.COMPLETED
        and not artifact.summary.error
        and not artifact.summary.tool_error_count
    )


def dependency_unmet_reason(artifact: WorkerExecutionArtifact | None) -> str:
    """Why a same-round producer cannot satisfy `depends_on`, or "" when it can (BUG-15).

    `artifact_clean` minus its zero-tool-error clause: a producer that completed with final
    text and no worker error still hands its output to dependents after recovering from a
    tool error (a "lease expired, use revalidate" refusal, one blocked probe). A producer
    that is missing, stopped for any other reason (failed, aborted, timed out, hit a limit),
    reported an error or wrote nothing does not. Nor does one whose tool activity was all
    unsuccessful (`only_tool_errors`): with activity recorded, at least one call must be
    `ok` (an error, block, timeout, skip or rejected call is not), and with none recorded a
    tool error count means missing evidence, not success. A finding does not stand in for a
    successful call. `artifact_clean` stays the quality and recovery-completion signal.
    The reason is a fixed code: no intent ID, model text or tool output."""
    if artifact is None:
        return "no_artifact"
    summary = artifact.summary
    if artifact.result.stop_reason is not StopReason.COMPLETED:
        return f"stopped:{artifact.result.stop_reason.value}"
    if summary is None:
        return "no_summary"
    if summary.stop_reason is not StopReason.COMPLETED:
        return f"stopped:{summary.stop_reason.value}"
    if artifact.result.error or summary.error:
        return "worker_error"
    if not artifact.result.final_text.strip():
        return "no_output"
    if summary.tool_activities:
        if not any(activity.status is ToolStatus.OK for activity in summary.tool_activities):
            return "only_tool_errors"
    elif summary.tool_error_count:
        return "only_tool_errors"
    return ""


def dependency_skip_detail(reasons: Iterable[str]) -> str:
    """The `IncompleteWork` detail of an `input_unavailable` dependency skip."""
    codes = sorted({reason for reason in reasons if reason})
    return "dependency not ready: " + ", ".join(codes) if codes else ""


def artifact_disclosable(
    artifact: WorkerExecutionArtifact | None, summary: IntentExecutionSummary,
) -> bool:
    """Disclosure eligibility of a public record (design 4.1): what `artifact_clean` and
    `_summary_clean` require except zero tool errors, plus at least one observed successful
    tool call when the worker made any.

    `clean` stays the quality signal; this decides SHAREABLE versus NOT_CLEAN. A worker view
    carries no prose, so a refused call does not make the producer's recorded pointers less
    valid, while a worker whose calls all failed or were refused has nothing to share. A
    completed worker with no tool activity at all (analysis or synthesis) stays disclosable,
    but only when every count affirmatively says zero: an empty activity tuple next to a
    nonzero call or error count is missing evidence, not proof of a call-free worker."""
    return bool(
        artifact
        and artifact.result.stop_reason is StopReason.COMPLETED
        and artifact.result.final_text.strip()
        and not artifact.result.error
        and artifact.summary is not None
        and artifact.summary.stop_reason is StopReason.COMPLETED
        and not artifact.summary.error
        and summary.stop_reason is StopReason.COMPLETED
        and not summary.error
        and (
            _affirmatively_tool_free(artifact, summary)
            or any(activity.status is ToolStatus.OK for activity in summary.tool_activities)
        )
    )


def _affirmatively_tool_free(
    artifact: WorkerExecutionArtifact, summary: IntentExecutionSummary,
) -> bool:
    """The zero-tool exception of `artifact_disclosable`: every call count the sources carry is
    zero and no activity row was recorded. Called only after `artifact.summary` is checked."""
    own = artifact.summary
    return (
        own is not None
        and artifact.result.tool_calls == 0
        and own.tool_calls == 0
        and summary.tool_calls == 0
        and summary.tool_error_count == 0
        and not summary.tool_activities
    )


def _cut_bytes(text: str, limit: int) -> str:
    encoded = text.encode("utf-8")
    if len(encoded) <= limit:
        return text
    return encoded[:limit].decode("utf-8", errors="ignore")


def _label(text: str) -> str:
    cleaned = "".join(ch for ch in text if unicodedata.category(ch)[0] != "C")
    return _cut_bytes(cleaned, MAX_LABEL_BYTES)


def _subject(target: str) -> tuple[str, int]:
    """(scheme://host[:port]/path, suppressed). No query, fragment or userinfo."""
    if not target:
        return "", 0
    try:
        parts = urlsplit(target)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return "", 0
    if parts.scheme not in ("http", "https") or not host:
        return "", 0
    authority = f"[{host}]" if ":" in host else host
    if port is not None:
        authority += f":{port}"
    subject = f"{parts.scheme}://{authority}{parts.path or '/'}"
    if _has_control(subject) or any(ch.isspace() for ch in subject):
        return "", 0
    if _utf8_len(subject) > MAX_SUBJECT_BYTES:
        return "", 1
    return subject, 0


def _edges(task: IntentTask, *, depends_only: bool = False) -> tuple[tuple[LineageEdge, ...], int]:
    candidates: list[tuple[EdgeKind, object]] = [
        (EdgeKind.DEPENDS_ON, item) for item in task.depends_on
    ]
    if not depends_only:
        candidates += [(EdgeKind.PRIOR_INTENT_REF, item) for item in task.prior_intent_refs]
        candidates += [(EdgeKind.DISCOVERY, item) for item in task.discovery_ids]
    kept: list[LineageEdge] = []
    dropped = 0
    for kind, target in candidates:
        if isinstance(target, str) and INTENT_ID.match(target):
            kept.append(LineageEdge(kind, target))
        else:
            dropped += 1
    return tuple(kept), dropped


def _no_omissions() -> tuple[PointerOmission, ...]:
    return tuple(PointerOmission(kind, 0) for kind in ReferenceKind)


def _card_parents(
    edges: tuple[LineageEdge, ...], dropped: int,
) -> tuple[tuple[LineageEdge, ...], int]:
    return edges[:MAX_CARD_PARENTS], dropped + max(0, len(edges) - MAX_CARD_PARENTS)


def build_private_record(
    *, root_run_id: str, round_index: int, entry_seq: int, intent_id: str, attempt: int,
    profile_id: str, depends_on: Sequence[str], worker_run_id: str, skip_kind: SkipKind,
    reason_code: str, completed_ok: bool,
) -> IntentContextRecord:
    """A private task's record: identity scalars and fixed markers only (section 3.2).

    No parameter can carry the task's intent, task, instructions, target, inputs, discovery IDs
    or refs, or the summary's text, findings, activities, discoveries, IDs or error text.
    """
    valid_profile = isinstance(profile_id, str) and PROFILE_TOKEN.match(profile_id)
    profile = profile_id if valid_profile else OTHER
    ran = skip_kind is SkipKind.NONE
    if ran:
        end = PRIVATE_COMPLETED if completed_ok else PRIVATE_FAILED
        error_code = "" if completed_ok else "document_worker_failed"
    else:
        end = SKIPPED_PREFIX + normalize_skip_reason(reason_code)
        error_code = ""
    edges = tuple(
        LineageEdge(EdgeKind.DEPENDS_ON, item) for item in depends_on
        if isinstance(item, str) and INTENT_ID.match(item)
    )
    dropped = sum(
        1 for item in depends_on if not (isinstance(item, str) and INTENT_ID.match(item))
    )
    parents, parents_omitted = _card_parents(edges, dropped)
    card = IntentCompactCard(
        intent_id=intent_id, attempt=attempt, round_index=round_index, profile_id=profile,
        worker_run_id=worker_run_id, label=PRIVATE_LABEL, subject="", end=end, clean=False,
        visibility=Visibility.PRIVATE_DOCUMENT, skip_kind=skip_kind, outcomes=(),
        outcomes_omitted=0, blockers=(), blockers_omitted=0, txn_count=0, evidence_count=0,
        discovery_ids=(), discovery_count=0, parents=parents, parents_omitted=parents_omitted,
        suppressed=0,
    )
    return IntentContextRecord(
        schema_version=SCHEMA_VERSION, root_run_id=root_run_id, round_index=round_index,
        entry_seq=entry_seq, intent_id=intent_id, attempt=attempt, profile_id=profile,
        worker_run_id=worker_run_id, visibility=Visibility.PRIVATE_DOCUMENT, redacted=False,
        card=card, edges=edges, outcomes=(), outcomes_omitted=0, outcomes_available=False,
        pointers=(), pointers_omitted=_no_omissions(), detail_text="", detail_omitted_bytes=0,
        error_code=error_code,
    )


def _skip_blockers(reason_code: str) -> list[tuple[str, str]]:
    if reason_code == "permission_denied":
        return [("permission_denied", "permission_denied")]
    if reason_code == "input_unavailable":
        return [("tool_unavailable", "input_unavailable")]
    return []


def _ordered_blockers(rows: Iterable[tuple[str, str]]) -> tuple[tuple[tuple[str, str], ...], int]:
    unique = sorted(set(rows), key=lambda row: (BLOCKER_CLASSES.index(row[0]), row[1]))
    return tuple(unique[:MAX_CARD_BLOCKERS]), max(0, len(unique) - MAX_CARD_BLOCKERS)


def build_skipped_record(
    *, root_run_id: str, round_index: int, entry_seq: int, attempt: int, task: IntentTask,
    skip_kind: SkipKind, reason_code: str, assurance_policy_present: bool,
) -> IntentContextRecord:
    """A public task with no worker artifact (section 3.2, order 2)."""
    if is_private_task(task):
        raise LineageContractError("a private task is built by build_private_record")
    if skip_kind is SkipKind.NONE:
        raise LineageContractError("a skipped record needs a skip kind")
    code = normalize_skip_reason(reason_code)
    subject, suppressed = _subject(task.target)
    edges, dropped = _edges(task)
    parents, parents_omitted = _card_parents(edges, dropped)
    blockers, blockers_omitted = (
        _ordered_blockers(_skip_blockers(code)) if assurance_policy_present else ((), 0)
    )
    card = IntentCompactCard(
        intent_id=task.id, attempt=attempt, round_index=round_index, profile_id=task.profile_id,
        worker_run_id="", label=_label(task.intent), subject=subject,
        end=SKIPPED_PREFIX + code, clean=False, visibility=Visibility.SKIPPED,
        skip_kind=skip_kind, outcomes=(), outcomes_omitted=0, blockers=blockers,
        blockers_omitted=blockers_omitted, txn_count=0, evidence_count=0, discovery_ids=(),
        discovery_count=0, parents=parents, parents_omitted=parents_omitted,
        suppressed=suppressed,
    )
    return IntentContextRecord(
        schema_version=SCHEMA_VERSION, root_run_id=root_run_id, round_index=round_index,
        entry_seq=entry_seq, intent_id=task.id, attempt=attempt, profile_id=task.profile_id,
        worker_run_id="", visibility=Visibility.SKIPPED, redacted=False, card=card, edges=edges,
        outcomes=(), outcomes_omitted=0, outcomes_available=False, pointers=(),
        pointers_omitted=_no_omissions(), detail_text="", detail_omitted_bytes=0, error_code="",
    )


def _view_order(fact: OutcomeFact) -> tuple[int, int]:
    return (_VERDICT_RANK[fact.verdict], fact.finding_index)


def _card_order(fact: OutcomeFact) -> tuple[int, int, int]:
    return (0 if fact.assurance_tier in _HOST_TIERS else 1, *_view_order(fact))


def _outcomes(
    vulnerabilities: Sequence[VulnerabilityRecord], *, root_run_id: str, intent_id: str,
    worker_run_id: str,
) -> tuple[list[OutcomeFact], int]:
    rows = [
        row for row in vulnerabilities
        if row.run_id == root_run_id and row.intent_id == intent_id
        and row.worker_run_id == worker_run_id
    ]
    facts: list[OutcomeFact] = []
    omitted = 0
    for ordinal, row in enumerate(rows):
        assessment = row.assessment
        if (
            assessment is None or assessment.worker_run_id != worker_run_id
            or assessment.finding_index != ordinal
        ):
            omitted += 1
            continue
        finding = row.finding
        check = finding.check if isinstance(finding.check, str) and CHECK_TOKEN.match(
            finding.check
        ) else OTHER
        reason = finding.reason_code or assessment.reason_code
        reason = reason if isinstance(reason, str) and REASON_TOKEN.match(reason) else OTHER
        facts.append(OutcomeFact(
            finding_index=ordinal, check=check, verdict=Verdict(finding.verdict).value,
            reason_code=reason, assurance_tier=assessment.assurance_tier,
            producer_kind=assessment.producer_kind,
        ))
    return facts, omitted


def _select_transactions(keys: Sequence[str], cited: frozenset[str]) -> list[str]:
    first = [key for key in keys if key in cited]
    if len(first) >= MAX_TRANSACTION_POINTERS:
        return first[:MAX_TRANSACTION_POINTERS]
    rest = [key for key in keys if key not in cited]
    room = MAX_TRANSACTION_POINTERS - len(first)
    if len(rest) <= room:
        return first + rest
    head = min(4, room)
    return first + rest[:head] + rest[len(rest) - (room - head):]


def _pointers(
    artifact: WorkerExecutionArtifact | None, summary: IntentExecutionSummary, worker: str,
) -> tuple[tuple[OwnedPointer, ...], tuple[PointerOmission, ...], int, int]:
    keys = [
        key for key in dict.fromkeys(artifact.masked_transactions if artifact else ())
        if isinstance(key, str)
    ]
    key_set = frozenset(keys)
    cited = frozenset(
        ref.call_id for finding in summary.findings for ref in finding.evidence
    ) | frozenset(summary.evidence_ids)
    valid_keys = [key for key in keys if SAFE_TOKEN.match(key)]
    chosen_txn = _select_transactions(valid_keys, cited)
    evidence = [
        item for item in dict.fromkeys(summary.evidence_ids)
        if isinstance(item, str) and item not in key_set
    ]
    valid_evidence = [item for item in evidence if SAFE_TOKEN.match(item)]
    chosen_evidence = valid_evidence[:MAX_EVIDENCE_POINTERS]
    discoveries = list(dict.fromkeys(item.discovery_id for item in summary.discoveries))
    own = [
        item.discovery_id for item in summary.discoveries
        if item.source_worker_run_id == worker and SAFE_TOKEN.match(item.discovery_id)
    ]
    chosen_discovery = list(dict.fromkeys(own))[:MAX_DISCOVERY_POINTERS]
    pointers = tuple(
        [OwnedPointer(worker, ReferenceKind.TRANSACTION, key) for key in chosen_txn]
        + [OwnedPointer(worker, ReferenceKind.EVIDENCE, key) for key in chosen_evidence]
        + [OwnedPointer(worker, ReferenceKind.DISCOVERY, key) for key in chosen_discovery]
    )
    omissions = (
        PointerOmission(ReferenceKind.TRANSACTION, len(keys) - len(chosen_txn)),
        PointerOmission(ReferenceKind.EVIDENCE, len(evidence) - len(chosen_evidence)),
        PointerOmission(ReferenceKind.DISCOVERY, len(discoveries) - len(chosen_discovery)),
    )
    return pointers, omissions, len(keys), len(evidence)


def _activity_blockers(summary: IntentExecutionSummary) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    for activity in summary.tool_activities:
        if activity.status is ToolStatus.BLOCKED:
            name = activity.tool_name
            rows.append((
                "policy_blocked",
                name if isinstance(name, str) and REASON_TOKEN.match(name) else OTHER,
            ))
        elif activity.status is ToolStatus.UNKNOWN_TOOL:
            rows.append(("tool_unavailable", "unknown_tool"))
    return rows


def _outcome_blockers(facts: Iterable[OutcomeFact]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    for fact in facts:
        if fact.reason_code.startswith("BLOCKED_BY_WAF"):
            rows.append(("waf", fact.reason_code))
        if any(
            token in fact.reason_code
            for token in ("BASELINE_UNREACHABLE", "BASELINE_BLOCKED", "BASELINE_NOT_REPRODUCED")
        ):
            rows.append(("baseline_unreachable", fact.reason_code))
    return rows


def _check_sources(
    *, round_index: int, task: IntentTask, summary: IntentExecutionSummary | None,
    artifact: WorkerExecutionArtifact | None,
) -> None:
    """Every source object of one journal entry names the same (intent_id, round_index,
    worker_run_id) before anything is derived from it (I5, section 4.3).

    The artifact decides cleanliness and owns the transaction keys; the summary (possibly
    enriched by the engine after execution) owns identity, error status and the other fields.
    A foreign artifact or summary would let one worker's result authorize or label another's.
    """
    if not isinstance(task, IntentTask):
        raise LineageContractError("task must be an IntentTask")
    if summary is not None:
        if not isinstance(summary, IntentExecutionSummary):
            raise LineageContractError("summary must be an IntentExecutionSummary")
        if summary.intent_id != task.id:
            raise LineageContractError("summary belongs to another intent")
        if summary.round_index != round_index:
            raise LineageContractError("summary belongs to another round")
    if artifact is None:
        return
    if not isinstance(artifact, WorkerExecutionArtifact):
        raise LineageContractError("artifact must be a WorkerExecutionArtifact")
    if summary is None:
        raise LineageContractError("an artifact needs the summary of the same attempt")
    if artifact.intent_id != task.id:
        raise LineageContractError("artifact belongs to another intent")
    if artifact.worker_run_id != summary.worker_run_id:
        raise LineageContractError("artifact and summary name different workers")
    # The nested RunResult's status authorizes sharing (artifact_clean); the worker passes its
    # own worker_run_id as RunResult.run_id (app.py, AgentLoop.run(run_id=worker_run_id)).
    result = artifact.result
    if getattr(result, "run_id", None) != artifact.worker_run_id:
        raise LineageContractError("artifact result belongs to another worker")
    own = artifact.summary
    if own is not None and (own.intent_id, own.round_index, own.worker_run_id) != (
        summary.intent_id, summary.round_index, summary.worker_run_id,
    ):
        raise LineageContractError("artifact summary belongs to another attempt")


def _summary_clean(summary: IntentExecutionSummary) -> bool:
    """The effective summary's half of the clean rule: an enriched summary that reports an
    error never yields a SHAREABLE record, whatever the artifact says."""
    return (
        summary.stop_reason is StopReason.COMPLETED and not summary.error
        and not summary.tool_error_count
    )


def build_record(
    *, root_run_id: str, round_index: int, entry_seq: int, attempt: int, task: IntentTask,
    summary: IntentExecutionSummary, artifact: WorkerExecutionArtifact | None,
    vulnerabilities: Sequence[VulnerabilityRecord], assurance_policy_present: bool,
    known_secrets: Sequence[str] = (),
) -> IntentContextRecord:
    """A public task with an artifact: SHAREABLE or NOT_CLEAN (section 3.2, orders 3 and 4).

    The text of `summary.error` is read only to test emptiness. Exclusion is applied afterwards
    by `reproject`; a worker run ID that fails SAFE_TOKEN makes the record a tombstone.
    """
    if is_private_task(task):
        raise LineageContractError("a private task is built by build_private_record")
    _check_sources(round_index=round_index, task=task, summary=summary, artifact=artifact)
    # clean (quality: completed with zero errored calls) implies disclosable, except for a worker
    # whose calls all failed or were refused (none OK), which is neither; so clean is the
    # conjunction of both rules. A worker whose every call count is zero is both.
    disclosable = artifact_disclosable(artifact, summary)
    clean = disclosable and artifact_clean(artifact) and _summary_clean(summary)
    visibility = Visibility.SHAREABLE if disclosable else Visibility.NOT_CLEAN
    worker = summary.worker_run_id
    worker_ok = isinstance(worker, str) and bool(SAFE_TOKEN.match(worker))
    worker_value = worker if worker_ok else ""
    if assurance_policy_present and worker_ok:
        facts, outcomes_omitted = _outcomes(
            vulnerabilities, root_run_id=root_run_id, intent_id=task.id, worker_run_id=worker,
        )
    else:
        facts, outcomes_omitted = [], 0
    by_view = sorted(facts, key=_view_order)
    record_outcomes = tuple(by_view[:MAX_RECORD_OUTCOMES])
    record_omitted = outcomes_omitted + max(0, len(by_view) - MAX_RECORD_OUTCOMES)
    # The card has its own priority and cap (section 6.2): it selects from every eligible fact,
    # independently of the record's 16-row view order.
    card_outcomes = tuple(sorted(facts, key=_card_order)[:MAX_CARD_OUTCOMES])
    card_omitted = len(facts) + outcomes_omitted - len(card_outcomes)
    if assurance_policy_present:
        # Outcome blockers come from the outcomes this record emits (card or record rows).
        emitted = list(dict.fromkeys((*record_outcomes, *card_outcomes)))
        blockers, blockers_omitted = _ordered_blockers(
            _activity_blockers(summary) + _outcome_blockers(emitted)
        )
    else:
        blockers, blockers_omitted = (), 0
    if worker_ok:
        pointers, omissions, txn_count, evidence_count = _pointers(artifact, summary, worker)
    else:
        pointers, omissions, txn_count, evidence_count = (), _no_omissions(), 0, 0
    discoveries = [
        item for item in dict.fromkeys(d.discovery_id for d in summary.discoveries)
        if isinstance(item, str)
    ]
    card_discoveries = tuple(item for item in discoveries if SAFE_TOKEN.match(item))[
        :MAX_CARD_DISCOVERIES
    ]
    detail = sanitize_output_text(summary.final_text or "")
    if known_secrets:
        detail = mask_known_secrets(detail, tuple(known_secrets))
    kept_detail = _cut_bytes(detail, MAX_DETAIL_BYTES)
    if summary.tool_error_count > 0:
        error_code = "tool_errors"
    elif summary.error or summary.stop_reason is not StopReason.COMPLETED:
        error_code = "error"
    else:
        error_code = ""
    subject, suppressed = _subject(task.target)
    edges, dropped = _edges(task)
    parents, parents_omitted = _card_parents(edges, dropped)
    profile = task.profile_id
    card = IntentCompactCard(
        intent_id=task.id, attempt=attempt, round_index=round_index, profile_id=profile,
        worker_run_id=worker_value, label=_label(task.intent), subject=subject,
        end=StopReason(summary.stop_reason).value, clean=clean, visibility=visibility,
        skip_kind=SkipKind.NONE, outcomes=card_outcomes, outcomes_omitted=card_omitted,
        blockers=blockers, blockers_omitted=blockers_omitted, txn_count=txn_count,
        evidence_count=evidence_count, discovery_ids=card_discoveries,
        discovery_count=len(discoveries), parents=parents, parents_omitted=parents_omitted,
        suppressed=suppressed,
    )
    record = IntentContextRecord(
        schema_version=SCHEMA_VERSION, root_run_id=root_run_id, round_index=round_index,
        entry_seq=entry_seq, intent_id=task.id, attempt=attempt, profile_id=profile,
        worker_run_id=worker_value, visibility=visibility, redacted=False, card=card,
        edges=edges, outcomes=record_outcomes, outcomes_omitted=record_omitted,
        outcomes_available=assurance_policy_present, pointers=pointers,
        pointers_omitted=omissions, detail_text=kept_detail,
        detail_omitted_bytes=_utf8_len(detail) - _utf8_len(kept_detail), error_code=error_code,
    )
    return record if worker_ok else tombstone(record)


def build_entry_record(
    *, root_run_id: str, round_index: int, entry_seq: int, attempt: int, task: IntentTask,
    skip_kind: SkipKind, reason_code: str, summary: IntentExecutionSummary | None,
    artifact: WorkerExecutionArtifact | None, vulnerabilities: Sequence[VulnerabilityRecord],
    assurance_policy_present: bool, known_secrets: Sequence[str] = (),
) -> IntentContextRecord:
    """Visibility first, then fields (section 3.2): privacy is decided from the task alone, and a
    private task's content never reaches a builder that could copy it."""
    if not isinstance(skip_kind, SkipKind):
        raise LineageContractError("skip_kind must be a SkipKind")
    _check_sources(round_index=round_index, task=task, summary=summary, artifact=artifact)
    if skip_kind is not SkipKind.NONE and (summary is not None or artifact is not None):
        raise LineageContractError("a skipped attempt has no summary and no artifact")
    if is_private_task(task):
        worker = summary.worker_run_id if summary is not None else ""
        worker_ok = isinstance(worker, str) and (worker == "" or bool(SAFE_TOKEN.match(worker)))
        if skip_kind is SkipKind.NONE and (summary is None or not worker):
            raise LineageContractError("an executed private attempt needs its worker summary")
        completed_ok = (
            artifact_clean(artifact) if artifact is not None
            else summary is not None and summary.stop_reason is StopReason.COMPLETED
            and not summary.error
        )
        record = build_private_record(
            root_run_id=root_run_id, round_index=round_index, entry_seq=entry_seq,
            intent_id=task.id, attempt=attempt, profile_id=task.profile_id,
            depends_on=task.depends_on, worker_run_id=worker if worker_ok else "",
            skip_kind=skip_kind, reason_code=reason_code, completed_ok=completed_ok,
        )
        return record if worker_ok else tombstone(record)
    if skip_kind is not SkipKind.NONE:
        return build_skipped_record(
            root_run_id=root_run_id, round_index=round_index, entry_seq=entry_seq,
            attempt=attempt, task=task, skip_kind=skip_kind, reason_code=reason_code,
            assurance_policy_present=assurance_policy_present,
        )
    if summary is None:
        raise LineageContractError("an executed public attempt needs its summary")
    return build_record(
        root_run_id=root_run_id, round_index=round_index, entry_seq=entry_seq, attempt=attempt,
        task=task, summary=summary, artifact=artifact, vulnerabilities=vulnerabilities,
        assurance_policy_present=assurance_policy_present, known_secrets=known_secrets,
    )


def classify_own_id(
    intent_id: object, *, exclusion: ExclusionState, final_ids: frozenset[str],
) -> RejectionCode | None:
    """The per-intent own-ID checks shared by planner validation and gate G0 (section 5.1)."""
    if not isinstance(intent_id, str) or not INTENT_ID.match(intent_id):
        return RejectionCode.ID_MALFORMED
    if not isinstance(exclusion, ExclusionState):
        raise LineageFault(SnapshotFault.EXCLUSION)
    if exclusion.excluded_identifier(intent_id):
        return RejectionCode.ID_EXCLUDED
    if intent_id in final_ids:
        return RejectionCode.ID_FINAL
    return None


# --------------------------------------------------------------------------- exclusion


def tombstone(record: IntentContextRecord) -> IntentContextRecord:
    """Fail closed for an unrepresentable required value (section 3.4)."""
    if record.redacted:
        return record
    card = IntentCompactCard(
        intent_id="", attempt=record.attempt, round_index=record.round_index, profile_id=OTHER,
        worker_run_id="", label="", subject="", end=REDACTED, clean=False,
        visibility=record.visibility, skip_kind=record.card.skip_kind, outcomes=(),
        outcomes_omitted=0, blockers=(), blockers_omitted=0, txn_count=0, evidence_count=0,
        discovery_ids=(), discovery_count=0, parents=(), parents_omitted=0, suppressed=1,
    )
    return IntentContextRecord(
        schema_version=SCHEMA_VERSION, root_run_id=record.root_run_id,
        round_index=record.round_index, entry_seq=record.entry_seq, intent_id=record.intent_id,
        attempt=record.attempt, profile_id=OTHER, worker_run_id="",
        visibility=record.visibility, redacted=True, card=card, edges=(), outcomes=(),
        outcomes_omitted=0, outcomes_available=False, pointers=(),
        pointers_omitted=_no_omissions(), detail_text="", detail_omitted_bytes=0,
        error_code=REDACTED,
    )


# Fixed blocker rows: (class, code, skipped) -> a schema constant only from that source. The same
# spelling in any other slot (a policy_blocked tool name, a WAF or baseline reason code) is data.
_CONSTANT_BLOCKERS = frozenset({
    ("permission_denied", "permission_denied", True),
    ("tool_unavailable", "input_unavailable", True),
    ("tool_unavailable", "unknown_tool", False),
})


def _constant_blocker(blocker_class: str, code: str, skipped: bool) -> bool:
    return code == OTHER or (blocker_class, code, skipped) in _CONSTANT_BLOCKERS


def reproject(record: IntentContextRecord, exclusion: ExclusionState) -> IntentContextRecord:
    """Apply section 3.4 to one record. It only removes content, so applying it to the current
    form under a later state equals applying it to the sealed form.

    Exemptions follow the source field and the record's visibility, never the spelling alone:
    `private document work` is a constant only as a private record's label, and a blocker code
    is a constant only in the fixed rows of section 6.4. Every emitted outcome (record rows and
    card rows, which section 6.2 selects independently) is checked on its own."""
    if not isinstance(exclusion, ExclusionState):
        raise LineageFault(SnapshotFault.EXCLUSION)
    if exclusion.run_id != record.root_run_id:
        raise LineageFault(SnapshotFault.EXCLUSION)
    if record.redacted:
        return record
    excluded = exclusion.excluded
    excluded_id = exclusion.excluded_identifier
    if (
        excluded_id(record.intent_id)
        or (record.profile_id != OTHER and excluded_id(record.profile_id))
        or (record.worker_run_id and excluded_id(record.worker_run_id))
    ):
        return tombstone(record)
    card = record.card
    suppressed = card.suppressed
    label, subject = card.label, card.subject
    private = record.visibility is Visibility.PRIVATE_DOCUMENT
    if not (private and label == PRIVATE_LABEL) and excluded(label):
        label, suppressed = "", suppressed + 1
    if excluded(subject):
        subject, suppressed = "", suppressed + 1

    projected: dict[OutcomeFact, OutcomeFact] = {}

    def project(fact: OutcomeFact) -> OutcomeFact:
        nonlocal suppressed
        if fact in projected:   # one fact on the card and in the record is one value
            return projected[fact]
        check, reason = fact.check, fact.reason_code
        if check != OTHER and excluded(check):
            check, suppressed = OTHER, suppressed + 1
        if reason != OTHER and excluded(reason):
            reason, suppressed = OTHER, suppressed + 1
        projected[fact] = replace(fact, check=check, reason_code=reason)
        return projected[fact]

    outcomes = tuple(project(fact) for fact in record.outcomes)
    card_outcomes = tuple(project(fact) for fact in card.outcomes)

    skipped = card.skip_kind is not SkipKind.NONE
    blockers: list[tuple[str, str]] = []
    for blocker_class, code in card.blockers:
        if not _constant_blocker(blocker_class, code, skipped) and excluded(code):
            code, suppressed = OTHER, suppressed + 1
        blockers.append((blocker_class, code))

    omitted = {item.reference_kind: item.count for item in record.pointers_omitted}
    pointers: list[OwnedPointer] = []
    for pointer in record.pointers:
        if excluded_id(pointer.reference_id) or excluded_id(pointer.owner_worker_run_id):
            omitted[pointer.reference_kind] += 1
        else:
            pointers.append(pointer)
    discovery_ids = tuple(item for item in card.discovery_ids if not excluded_id(item))
    edges = tuple(edge for edge in record.edges if not excluded_id(edge.target_id))
    parents = tuple(edge for edge in card.parents if not excluded_id(edge.target_id))
    parents_omitted = card.parents_omitted + len(card.parents) - len(parents)
    detail, detail_omitted = record.detail_text, record.detail_omitted_bytes
    if excluded(detail):
        detail, detail_omitted = "", detail_omitted + _utf8_len(detail)

    new_card = replace(
        card, label=label, subject=subject, outcomes=card_outcomes, blockers=tuple(blockers),
        discovery_ids=discovery_ids, parents=parents, parents_omitted=parents_omitted,
        suppressed=suppressed,
    )
    return replace(
        record, card=new_card, edges=edges, outcomes=outcomes, pointers=tuple(pointers),
        pointers_omitted=tuple(PointerOmission(kind, omitted[kind]) for kind in ReferenceKind),
        detail_text=detail, detail_omitted_bytes=detail_omitted,
    )


# --------------------------------------------------------------------------- store


@dataclass(slots=True)
class _StoredEntry:
    sealed: tuple[str, int, str, SkipKind]   # (intent_id, attempt, worker_run_id, skip_kind)
    current: IntentContextRecord
    epoch: ExclusionEpoch
    digest: str


class IntentContextStore:
    """Per-run, in-memory, append-only, thread-safe. No persistence."""

    def __init__(
        self, root_run_id: str, policy: DisclosurePolicy, assurance_policy_present: bool,
    ) -> None:
        _token("root_run_id", root_run_id, SAFE_TOKEN)
        if not isinstance(policy, DisclosurePolicy):
            _fail("policy must be a DisclosurePolicy")
        _bool("assurance_policy_present", assurance_policy_present)
        self._root = root_run_id
        self._policy = policy
        self._assurance = assurance_policy_present
        self._lock = Lock()
        self._entries: dict[tuple[int, int], _StoredEntry] = {}
        # The highest exclusion epoch this store has met through issue or append, kept even
        # while the store holds no record: run-wide exclusion history never moves backwards.
        self._max_epoch: ExclusionEpoch | None = None

    @property
    def root_run_id(self) -> str:
        return self._root

    @property
    def assurance_policy_present(self) -> bool:
        return self._assurance

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def _check_epoch(self, epoch: ExclusionEpoch) -> None:
        """Caller holds the lock. Accepts only the stored highest epoch or a strict monotone
        advance from it (non-decreasing counts and one-way completeness True -> False)."""
        top = self._max_epoch
        if top is None:
            return
        if epoch != top and not epoch.advanced_from(top):
            # Any rollback or incomparable epoch (including completeness False -> True) is stale.
            raise LineageFault(SnapshotFault.EXCLUSION)

    @staticmethod
    def _compare(
        stored: tuple[str, int, str, SkipKind], intent_id: str, attempt: int,
        worker_run_id: str, skip_kind: SkipKind,
    ) -> None:
        if stored != (intent_id, attempt, worker_run_id, skip_kind):
            raise IntentContextConflict("journal identity already sealed with other scalars")

    def check_identity(
        self, round_index: int, entry_seq: int, *, intent_id: str, attempt: int,
        worker_run_id: str, skip_kind: SkipKind,
    ) -> bool:
        """False: not stored. True: stored with equal sealed scalars. Raises on a mismatch."""
        with self._lock:
            entry = self._entries.get((round_index, entry_seq))
            if entry is None:
                return False
            self._compare(entry.sealed, intent_id, attempt, worker_run_id, skip_kind)
            return True

    def append_sealed(
        self, batch: Sequence[IntentContextRecord], epoch: ExclusionEpoch, *,
        sealed_workers: Sequence[str] | None = None,
    ) -> int:
        """Atomically append a sealed batch; returns the number appended.

        `sealed_workers` gives, per record, the worker run ID the journal entry was sealed
        with. It is required for a record that is already a tombstone (whose worker field is
        empty), and must equal the record's own worker otherwise. It is never emitted.

        Precondition (low level): the records were projected under an exclusion state of this
        run at `epoch` (`append_projected` does exactly that). The store does not rely on it:
        `issue_round_input` re-checks every stored record under the issuing state, so a wrong
        assertion here can never reach a snapshot.

        Every record is validated before the store changes. An executed entry (skip kind
        none) needs a non-empty, pattern-valid sealed worker, because round membership names
        it; a skipped entry has no worker at all. An executed attempt whose worker is not
        representable therefore cannot be sealed: the append raises and the store is left as
        it was (fail closed, section 6.2), instead of holding an entry it cannot issue.
        """
        if not isinstance(epoch, ExclusionEpoch):
            _fail("epoch must be an ExclusionEpoch")
        records = tuple(batch)
        if any(not isinstance(record, IntentContextRecord) for record in records):
            _fail("batch holds only IntentContextRecord")
        workers = tuple(sealed_workers) if sealed_workers is not None else tuple(
            record.worker_run_id for record in records
        )
        if len(workers) != len(records):
            _fail("one sealed worker per record")
        for record, worker in zip(records, workers, strict=True):
            _token("sealed worker", worker, SAFE_TOKEN, empty=True)
            if record.root_run_id != self._root:
                raise LineageContractError("record of another root run")
            executed = record.card.skip_kind is SkipKind.NONE
            if record.redacted and sealed_workers is None and executed:
                _fail("a tombstone of an executed attempt needs its sealed worker")
            if not record.redacted and worker != record.worker_run_id:
                _fail("sealed worker differs from the record's worker")
            if executed and not worker:
                _fail("an executed attempt needs a non-empty sealed worker")
            if not executed and (worker or record.worker_run_id or record.card.worker_run_id):
                _fail("a skipped attempt has no worker")
        with self._lock:
            self._check_epoch(epoch)
            staged: dict[tuple[int, int], _StoredEntry] = {}
            view = dict(self._entries)
            for record, worker in zip(records, workers, strict=True):
                key = (record.round_index, record.entry_seq)
                scalars = (record.intent_id, record.attempt, worker, record.card.skip_kind)
                existing = view.get(key)
                if existing is not None:
                    self._compare(existing.sealed, *scalars)
                    continue
                if view and key <= max(view):
                    raise IntentContextConflict("record sorts before a stored record")
                earlier = [
                    entry for entry in view.values() if entry.sealed[0] == record.intent_id
                ]
                if record.attempt != 1 + len(earlier):
                    raise IntentContextConflict("attempt is not 1 + earlier attempts of the ID")
                if any(entry.sealed[3] is not SkipKind.NOT_ADMITTED for entry in earlier):
                    raise IntentContextConflict("the ID already has a final attempt")
                entry = _StoredEntry(scalars, record, epoch, record_digest(record))
                view[key] = entry
                staged[key] = entry
            self._entries.update(staged)
            self._max_epoch = epoch
            return len(staged)

    def issue_round_input(
        self, *, for_round: int, exclusion: ExclusionState, accounts: AccountStates | None,
    ) -> LineageRoundInput:
        if not isinstance(exclusion, ExclusionState):
            raise LineageFault(SnapshotFault.EXCLUSION)
        if exclusion.run_id != self._root:
            raise LineageFault(SnapshotFault.EXCLUSION)
        accounts = _scrub_accounts(accounts, exclusion)
        with self._lock:
            self._check_epoch(exclusion.epoch)
            for entry in self._entries.values():
                if entry.epoch.advanced_from(exclusion.epoch):
                    raise LineageFault(SnapshotFault.EXCLUSION)
            staged: dict[tuple[int, int], _StoredEntry] = {}
            for key in sorted(self._entries):
                entry = self._entries[key]
                # The issue boundary establishes that the stored bytes are safe under this
                # state; it never trusts the epoch an earlier projection or append claimed.
                # Re-projection is idempotent and only removes content, so a genuinely
                # equivalent state leaves the bytes (and the snapshot) unchanged.
                current = reproject(entry.current, exclusion)
                if current == entry.current:
                    current = entry.current
                if current is not entry.current or entry.epoch != exclusion.epoch:
                    staged[key] = _StoredEntry(
                        entry.sealed, current, exclusion.epoch,
                        entry.digest if current is entry.current else record_digest(current),
                    )
            self._entries.update(staged)
            self._max_epoch = exclusion.epoch
            ordered = [self._entries[key] for key in sorted(self._entries)]
        records = tuple(entry.current for entry in ordered)
        sealed_workers = tuple(entry.sealed[2] for entry in ordered)
        policy_id = self._policy.policy_id
        snapshot = IntentContextSnapshot(
            root_run_id=self._root, for_round=for_round, policy=self._policy,
            exclusion_epoch=exclusion.epoch, records=records, sealed_workers=sealed_workers,
            snapshot_id=_snapshot_id(self._root, for_round, policy_id, exclusion.epoch, records),
        )
        membership = snapshot.membership()
        binding = compute_binding(
            run_id=self._root, round_index=for_round, policy_id=policy_id,
            assurance_policy_present=self._assurance, epoch=exclusion.epoch,
            snapshot_id=snapshot.snapshot_id, membership=membership, accounts=accounts,
        )
        return LineageRoundInput(
            run_id=self._root, round_index=for_round, policy_id=policy_id,
            assurance_policy_present=self._assurance, exclusion=exclusion,
            membership=membership, snapshot=snapshot, accounts=accounts, binding=binding,
        )


def append_projected(
    store: IntentContextStore, batch: Sequence[IntentContextRecord], state: ExclusionState,
) -> int:
    """Seal step 4 (section 5.6): project every built record under the one state read for this
    seal, keep each entry's sealed worker beside it, and append atomically under that epoch.

    This is the only correct way to seal freshly built records: `append_sealed` trusts that its
    records were already checked under the epoch it is given."""
    if not isinstance(state, ExclusionState):
        raise LineageFault(SnapshotFault.EXCLUSION)
    if not isinstance(store, IntentContextStore) or state.run_id != store.root_run_id:
        raise LineageFault(SnapshotFault.EXCLUSION)
    records = tuple(batch)
    workers = tuple(record.worker_run_id for record in records)
    projected = tuple(reproject(record, state) for record in records)
    return store.append_sealed(projected, state.epoch, sealed_workers=workers)


# --------------------------------------------------------------------------- verification


def _frozen_fault(
    round_input: LineageRoundInput, *, run_id: str, round_index: int, policy_id: str,
    assurance_policy_present: bool, executed: tuple[Any, ...], skipped: tuple[Any, ...],
) -> SnapshotFault | None:
    if round_input.run_id != run_id:
        return SnapshotFault.FOREIGN_RUN
    if round_input.round_index != round_index:
        return SnapshotFault.WRONG_ROUND
    if round_input.policy_id != policy_id:
        return SnapshotFault.POLICY
    if round_input.assurance_policy_present != assurance_policy_present:
        return SnapshotFault.ASSURANCE
    if round_input.membership.executed != executed or round_input.membership.skipped != skipped:
        return SnapshotFault.MEMBERSHIP
    return None


def freeze_handoff(
    round_input: LineageRoundInput, *, run_id: str, round_index: int, policy_id: str,
    assurance_policy_present: bool, journal_membership: RoundMembership,
    exclusion: ExclusionState,
) -> LineageHandoff:
    """Engine only (`engine/lineage.py`). Compares the issued input with the engine's own
    values and its state with `exclusion` by identity, then freezes them."""
    if not isinstance(round_input, LineageRoundInput) or not isinstance(
        journal_membership, RoundMembership,
    ):
        raise LineageFault(SnapshotFault.MISSING)
    fault = _frozen_fault(
        round_input, run_id=run_id, round_index=round_index, policy_id=policy_id,
        assurance_policy_present=assurance_policy_present,
        executed=journal_membership.executed, skipped=journal_membership.skipped,
    )
    if fault is not None:
        raise LineageFault(fault)
    if not isinstance(exclusion, ExclusionState) or round_input.exclusion is not exclusion:
        raise LineageFault(SnapshotFault.EXCLUSION)
    return LineageHandoff(
        run_id=run_id, round_index=round_index, policy_id=policy_id,
        assurance_policy_present=assurance_policy_present,
        executed=journal_membership.executed, skipped=journal_membership.skipped,
        input_binding=round_input.binding, exclusion=exclusion,
    )


def rebind_handoff(
    handoff: LineageHandoff, reissued: LineageRoundInput, *, exclusion: ExclusionState,
) -> LineageHandoff:
    """Engine only, at a G2 re-issue: same frozen fields, a strictly advanced epoch, and
    `reissued.exclusion is exclusion`. Replaces input_binding and exclusion and nothing else."""
    if not isinstance(handoff, LineageHandoff) or not isinstance(reissued, LineageRoundInput):
        raise LineageFault(SnapshotFault.MISSING)
    fault = _frozen_fault(
        reissued, run_id=handoff.run_id, round_index=handoff.round_index,
        policy_id=handoff.policy_id, assurance_policy_present=handoff.assurance_policy_present,
        executed=handoff.executed, skipped=handoff.skipped,
    )
    if fault is not None:
        raise LineageFault(fault)
    if (
        not isinstance(exclusion, ExclusionState) or reissued.exclusion is not exclusion
        or not exclusion.epoch.advanced_from(handoff.exclusion.epoch)
    ):
        raise LineageFault(SnapshotFault.EXCLUSION)
    return LineageHandoff(
        run_id=handoff.run_id, round_index=handoff.round_index, policy_id=handoff.policy_id,
        assurance_policy_present=handoff.assurance_policy_present, executed=handoff.executed,
        skipped=handoff.skipped, input_binding=reissued.binding, exclusion=exclusion,
    )


def verify_round_input(
    round_input: LineageRoundInput | None, handoff: LineageHandoff | None, *,
    expected_run_id: str, round_index: int, expected_policy_id: str,
    executed: Sequence[tuple[str, str]] | None = None,
) -> SnapshotFault | None:
    """The first fault in the order of section 4.1, or None."""
    if not isinstance(round_input, LineageRoundInput) or not isinstance(handoff, LineageHandoff):
        return SnapshotFault.MISSING
    if round_input.run_id != expected_run_id or handoff.run_id != expected_run_id:
        return SnapshotFault.FOREIGN_RUN
    if round_input.round_index != round_index or handoff.round_index != round_index:
        return SnapshotFault.WRONG_ROUND
    if round_input.policy_id != expected_policy_id or handoff.policy_id != expected_policy_id:
        return SnapshotFault.POLICY
    if round_input.assurance_policy_present != handoff.assurance_policy_present:
        return SnapshotFault.ASSURANCE
    if (
        round_input.membership.executed != handoff.executed
        or round_input.membership.skipped != handoff.skipped
    ):
        return SnapshotFault.MEMBERSHIP
    if executed is not None and sorted(
        (intent_id, worker) for intent_id, worker, _ in handoff.executed
    ) != sorted(tuple(pair) for pair in executed):
        return SnapshotFault.MEMBERSHIP
    if round_input.binding != handoff.input_binding:
        return SnapshotFault.BINDING
    if round_input.exclusion is not handoff.exclusion:
        return SnapshotFault.EXCLUSION
    return None


def require_round_input(
    round_input: LineageRoundInput | None, handoff: LineageHandoff | None, *,
    expected_run_id: str, round_index: int, expected_policy_id: str,
    executed: Sequence[tuple[str, str]] | None = None,
) -> LineageRoundInput:
    """Returns the input or raises LineageFault(fault)."""
    fault = verify_round_input(
        round_input, handoff, expected_run_id=expected_run_id, round_index=round_index,
        expected_policy_id=expected_policy_id, executed=executed,
    )
    if fault is not None:
        raise LineageFault(fault)
    assert round_input is not None
    return round_input


# --------------------------------------------------------------------------- disclosure


def _reject(
    producer_intent_id: str, snapshot_id: str, code: RejectionCode,
) -> PriorIntentDisclosure:
    return PriorIntentDisclosure(producer_intent_id, snapshot_id, code, None)


def disclose_prior_intent(
    round_input: LineageRoundInput, handoff: LineageHandoff, *, expected_run_id: str,
    consumer_round_index: int, expected_policy_id: str, producer_intent_id: str,
    consumer_profile: str, consumer_has_private_inputs: bool,
) -> PriorIntentDisclosure:
    """The only operation that builds a worker view (I4). Default deny, section 4.1 order."""
    verified = require_round_input(
        round_input, handoff, expected_run_id=expected_run_id, round_index=consumer_round_index,
        expected_policy_id=expected_policy_id,
    )
    snapshot = verified.snapshot
    sid = snapshot.snapshot_id
    if not isinstance(producer_intent_id, str) or not INTENT_ID.match(producer_intent_id):
        return _reject("", sid, RejectionCode.MALFORMED)
    if verified.exclusion.excluded_identifier(PRIOR_INTENT_LABEL_PREFIX + producer_intent_id):
        return _reject(producer_intent_id, sid, RejectionCode.PRODUCER_REDACTED)
    attempts = [record for record in snapshot.records if record.intent_id == producer_intent_id]
    if not attempts:
        return _reject(producer_intent_id, sid, RejectionCode.UNKNOWN)
    record = next(
        (item for item in attempts if item.card.skip_kind is SkipKind.NONE), None,
    )
    if record is None:
        return _reject(producer_intent_id, sid, RejectionCode.NOT_EXECUTED)
    if (
        record.visibility is Visibility.PRIVATE_DOCUMENT
        or (not record.redacted and record.profile_id not in SHARING_PROFILES)
    ):
        # Unconditional (section 4.2): a producer outside the sharing set is never disclosed,
        # independently of the record's stated visibility and of any policy grant.
        return _reject(producer_intent_id, sid, RejectionCode.PRODUCER_PRIVATE)
    if record.visibility is Visibility.NOT_CLEAN:
        return _reject(producer_intent_id, sid, RejectionCode.PRODUCER_NOT_CLEAN)
    if record.redacted:
        return _reject(producer_intent_id, sid, RejectionCode.PRODUCER_REDACTED)
    if consumer_has_private_inputs or consumer_profile not in SHARING_PROFILES:
        return _reject(producer_intent_id, sid, RejectionCode.CONSUMER_PRIVATE)
    granted = snapshot.policy.granted(record.profile_id, consumer_profile)
    if "identity" not in granted:
        return _reject(producer_intent_id, sid, RejectionCode.PROFILE_DENIED)
    kinds = tuple(
        ReferenceKind(item.partition(":")[2]) for item in granted if item.startswith("pointer:")
    )
    outcome = "outcome" in granted
    view = WorkerPriorIntentView(
        snapshot_id=sid, intent_id=record.intent_id, attempt=record.attempt,
        round_index=record.round_index, profile_id=record.profile_id, end=record.card.end,
        clean=record.card.clean, granted=granted,
        outcomes=record.outcomes if outcome else None,
        outcomes_omitted=record.outcomes_omitted if outcome else None,
        outcomes_available=record.outcomes_available if outcome else None,
        pointers=tuple(p for p in record.pointers if p.reference_kind in kinds) if kinds else None,
        pointers_omitted=tuple(
            item for item in record.pointers_omitted if item.reference_kind in kinds
        ) if kinds else None,
    )
    return PriorIntentDisclosure(producer_intent_id, sid, None, view)


def _view_json(
    view: WorkerPriorIntentView, outcomes: Sequence[OutcomeFact] | None,
    outcomes_omitted: int | None, pointers: Sequence[OwnedPointer] | None,
    omitted: Mapping[ReferenceKind, int] | None,
) -> str:
    data: dict[str, Any] = {
        "v": SCHEMA_VERSION, "intent_id": view.intent_id, "attempt": view.attempt,
        "round_index": view.round_index, "profile_id": view.profile_id, "end": view.end,
        "clean": view.clean, "granted": list(view.granted),
    }
    if outcomes is not None:
        data["outcomes"] = [
            [f.check, f.verdict, f.reason_code, f.assurance_tier, f.producer_kind]
            for f in outcomes
        ]
        data["outcomes_omitted"] = outcomes_omitted
        data["outcomes_available"] = view.outcomes_available
    if pointers is not None and omitted is not None:
        data["pointers"] = [
            [p.owner_worker_run_id, p.reference_kind.value, p.reference_id] for p in pointers
        ]
        data["pointers_omitted"] = {kind.value: count for kind, count in omitted.items()}
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    if "<<<" in text or ">>>" in text:
        raise LineageContractError("a worker view must not contain fence delimiters")
    return text


def render_worker_view(
    view: WorkerPriorIntentView, *, max_bytes: int = MAX_WORKER_VIEW_BYTES,
) -> tuple[str, str] | RejectionCode:
    """("prior_intent:<intent_id>", <JSON>) with len(JSON) <= max_bytes, or VIEW_TOO_LARGE.

    max_bytes is a tighten-only test seam: 1 <= max_bytes <= MAX_WORKER_VIEW_BYTES, else
    LineageContractError. No production call passes it.
    """
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_WORKER_VIEW_BYTES:
        raise LineageContractError("max_bytes must be in [1, MAX_WORKER_VIEW_BYTES]")
    if not isinstance(view, WorkerPriorIntentView):
        raise LineageContractError("render_worker_view takes a WorkerPriorIntentView")
    label = PRIOR_INTENT_LABEL_PREFIX + view.intent_id
    outcomes = sorted(view.outcomes, key=_view_order) if view.outcomes is not None else None
    outcomes_omitted = view.outcomes_omitted
    pointers = list(view.pointers) if view.pointers is not None else None
    omitted = (
        {item.reference_kind: item.count for item in view.pointers_omitted}
        if view.pointers_omitted is not None else None
    )

    def fits() -> str | None:
        text = _view_json(view, outcomes, outcomes_omitted, pointers, omitted)
        return text if _utf8_len(text) <= max_bytes else None

    text = fits()
    # Step 1: pointers, transaction then evidence then discovery, each from the end.
    for kind in ReferenceKind:
        while text is None and pointers is not None and omitted is not None:
            index = next(
                (i for i in range(len(pointers) - 1, -1, -1)
                 if pointers[i].reference_kind is kind), None,
            )
            if index is None:
                break
            pointers.pop(index)
            omitted[kind] += 1
            text = fits()
    # Step 2: outcome rows from the end of the view order (PASS first, FAIL last).
    while text is None and outcomes:
        outcomes.pop()
        assert outcomes_omitted is not None
        outcomes_omitted += 1
        text = fits()
    if text is None:
        # Step 3: the minimal form is what steps 1 and 2 leave; step 4: still too large.
        return RejectionCode.VIEW_TOO_LARGE
    return label, text


def check_prior_intent_refs(
    *, context_mode: str, round_input: LineageRoundInput | None,
    handoff: LineageHandoff | None, expected_run_id: str, round_index: int,
    expected_policy_id: str, intent_id: str, refs: Sequence[object],
    round_intent_ids: frozenset[str], consumer_profile: str, consumer_has_private_inputs: bool,
) -> tuple[tuple[int, RejectionCode], ...]:
    """At most MAX_PRIOR_INTENT_REFS + 1 entries, in every mode; () when all refs are valid."""
    if context_mode not in CONTEXT_MODES:
        raise LineageContractError("unknown context_mode")
    if len(refs) == 0:
        return ()
    if context_mode in (CONTEXT_MODE_LEGACY, CONTEXT_MODE_PI_COMPACTION):
        # Iter53: pi_compaction uses the legacy decision schema (no prior_intent_refs).
        return ((0, RejectionCode.LINEAGE_DISABLED),)
    assert context_mode == CONTEXT_MODE_INTENT_LINEAGE
    require_round_input(
        round_input, handoff, expected_run_id=expected_run_id, round_index=round_index,
        expected_policy_id=expected_policy_id,
    )
    assert round_input is not None and handoff is not None
    out: list[tuple[int, RejectionCode]] = []
    seen: set[str] = set()
    for position, ref in enumerate(refs):
        if position >= MAX_PRIOR_INTENT_REFS:
            out.append((MAX_PRIOR_INTENT_REFS, RejectionCode.OVER_LIMIT))
            break
        if not isinstance(ref, str) or not INTENT_ID.match(ref):
            out.append((position, RejectionCode.MALFORMED))
            continue
        if ref == intent_id:
            out.append((position, RejectionCode.SELF))
            continue
        if ref in seen:
            out.append((position, RejectionCode.DUPLICATE))
            continue
        seen.add(ref)
        if ref in round_intent_ids:
            out.append((position, RejectionCode.SAME_ROUND))
            continue
        disclosure = disclose_prior_intent(
            round_input, handoff, expected_run_id=expected_run_id,
            consumer_round_index=round_index, expected_policy_id=expected_policy_id,
            producer_intent_id=ref, consumer_profile=consumer_profile,
            consumer_has_private_inputs=consumer_has_private_inputs,
        )
        if disclosure.rejection is not None:
            out.append((position, disclosure.rejection))
            continue
        assert disclosure.view is not None
        rendered = render_worker_view(disclosure.view)
        if rendered is RejectionCode.VIEW_TOO_LARGE:
            out.append((position, RejectionCode.VIEW_TOO_LARGE))
    return tuple(out)


# --------------------------------------------------------------------------- accounts


def _scrub_accounts(
    accounts: AccountStates | None, exclusion: ExclusionState,
) -> AccountStates | None:
    """Rows bound into a round input are re-checked under the issuing state: rows collected
    under an earlier state (a same-round reissue) or built independently lose every row whose
    origin or alias is now excluded; the row is counted in omitted_count, total unchanged."""
    if accounts is None:
        return None
    if not isinstance(accounts, AccountStates):
        raise LineageContractError("accounts must be AccountStates or None")
    if accounts.run_id != exclusion.run_id:
        raise LineageContractError("account rows were read for another run")
    kept = tuple(
        row for row in accounts.rows
        if not exclusion.excluded(row.origin) and not exclusion.excluded(row.account)
    )
    if len(kept) == len(accounts.rows):
        return accounts
    return AccountStates(
        run_id=accounts.run_id, round_index=accounts.round_index, rows=kept,
        total=accounts.total, omitted_count=accounts.total - len(kept),
    )


def collect_account_states(
    host: Any, run_id: str, round_index: int, origins: Sequence[str], exclusion: ExclusionState,
) -> AccountStates | None:
    """None when the host has no account reader for this run. Rows sorted by (origin, account),
    capped at MAX_ACCOUNT_ROWS; total is what the host returned; omitted_count covers the cap,
    the exclusion rule and the size rule."""
    if not isinstance(exclusion, ExclusionState) or exclusion.run_id != run_id:
        raise LineageFault(SnapshotFault.EXCLUSION)
    rows = host.account_lease_states(run_id, tuple(origins))
    if rows is None:
        return None
    total = len(rows)
    kept: list[AccountStateRow] = []
    for origin, account, state in rows:
        if state not in ACCOUNT_STATES:
            raise LineageContractError("unknown account state from host")
        if (
            not isinstance(origin, str) or not isinstance(account, str) or not origin
            or not account or _utf8_len(origin) > MAX_ACCOUNT_ORIGIN_BYTES
            or _utf8_len(account) > MAX_ACCOUNT_ALIAS_BYTES or _has_control(origin)
            or _has_control(account) or exclusion.excluded(origin) or exclusion.excluded(account)
        ):
            continue
        kept.append(AccountStateRow(origin, account, state))
    kept.sort(key=lambda row: (row.origin, row.account))
    kept = kept[:MAX_ACCOUNT_ROWS]
    return AccountStates(
        run_id=run_id, round_index=round_index, rows=tuple(kept), total=total,
        omitted_count=total - len(kept),
    )
