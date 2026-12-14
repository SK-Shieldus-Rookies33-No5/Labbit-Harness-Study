"""Private round checkpoints of a run: store, data contract, proof and writer (ENH-06).

The store is `<run_dir>/private/run_checkpoint.sqlite3`. It is host-private, never part of the
portable archive, and holds only fields the field table below names. Free text (class A) is
written only with a positive proof made at commit time: the run's secret index exists and its
coverage is verified, every window of the text is a miss, the output sanitizer leaves the text
unchanged, and no operator credential occurs in it. A text without that proof ends the store.

Closing a store has four steps (section 3.5): latch the writer (this process commits nothing
more), empty the store in its own SQLite transaction, emit the public `checkpoint_closed` witness
and unlink the file. Each of the last three alone refuses every later recovery, and none depends
on what the thread that caused the close does with an exception.
"""

from __future__ import annotations

import dataclasses
import enum
import hashlib
import json
import math
import os
import re
import sqlite3
import struct
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import closing, contextmanager, suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Protocol

from base_harness import types as _types
from base_harness.private_files import _FAULTS, PathUntrusted, PinnedRunDir
from base_harness.redaction import sanitize_output_text

FORMAT_VERSION = 1
USER_VERSION = 1
STORE_NAME = "run_checkpoint.sqlite3"
JOURNAL_NAME = f"{STORE_NAME}-journal"
PROOF_NAME = "run_checkpoint.proof"
PROOF_RECORD = struct.Struct(">32sQQ")  # writer digest, observed epoch, verified epoch
PRIVATE_LOG = "checkpoint.log"
ITEM_MAX_BYTES = 1 << 20
PROOF_WINDOW = 8192
PROOF_STRIDE = 4096
PROOF_BUDGET_S = 5.0
COVERAGE_RETRIES = 3
COVERAGE_RETRY_S = 0.05

# Fixed CancellationToken reasons (logged strings; README contract notes).
CANCEL_CLOSE_UNRECORDED = "checkpoint_close_unrecorded"
CANCEL_SUPERSEDED = "checkpoint_superseded"


class CloseReason(StrEnum):
    """Why a store was closed. Values are a log and event contract (`checkpoint_closed.reason`)."""

    UNPROVEN_TEXT = "unproven_text"
    STATE_NOT_QUIESCENT = "state_not_quiescent"
    WITHHELD_STATE = "withheld_state"
    COVERAGE_UNVERIFIED = "coverage_unverified"
    INDEX_UNSTABLE = "index_unstable"
    PROOF_BUDGET = "proof_budget"
    CONTRACT_VIOLATION = "contract_violation"
    WRITE_FAILED = "write_failed"
    LATE_SECRET = "late_secret"
    LOOP_EXIT = "loop_exit"
    SUPERSEDED = "superseded"


class NoStoreReason(StrEnum):
    """Why a run has no store (`recovery.reason` in the read model)."""

    CONTEXT_MODE = "context_mode"
    PATH_UNTRUSTED = "path_untrusted"
    PLATFORM_UNSUPPORTED = "platform_unsupported"
    UNBOUND_SOURCE = "unbound_source"
    NO_WRITER_LOCK = "no_writer_lock"
    RECOVERED = "recovered"
    ENGINE_UNSUPPORTED = "engine_unsupported"


class ContractViolation(Exception):
    """A value outside the field table, or a class K value that does not match its type."""


class CheckpointCorrupt(Exception):
    """A stored body does not decode under the field table."""


class _Superseded(Exception):
    """The store under the pinned directory is no longer the one this writer created."""


class QuiescenceError(Exception):
    """A class Z field is not at its default at a commit; `reason` is a CloseReason."""

    def __init__(self, reason: CloseReason, detail: str = "") -> None:
        super().__init__(detail or reason.value)
        self.reason = reason


# --------------------------------------------------------------------------- field table
# Every dataclass that can reach the store, with its fields split into class K (closed grammar:
# integers, booleans, enum members, literal codes) and class A (free text of model, target or
# planner origin, proven at commit time). The encoder reads the listed fields only, in this
# order, and raises on a dataclass field the table does not name (AT-17 census).
FIELD_TABLE: dict[str, tuple[str, str]] = {
    "PlannerDecision": (
        "round_index action planner_steps planner_tool_calls",
        "summary intents stop_reason permission_requests permission_intents "
        "proposed_outcome requirement_closures proposal_reviews",
    ),
    "IntentTask": (
        "max_steps max_tool_calls",
        "id intent task instructions tools target rationale candidate_id profile_id "
        "inputs depends_on bola_candidate_id discovery_ids xss_chain prior_intent_refs "
        "retry_of requirement_ids",
    ),
    "IntentExecutionSummary": (
        "round_index stop_reason steps tool_calls progressed tool_error_count "
        "bola_candidate_omitted_count bola_inventory_secret_blocked "
        "bola_inventory_partial_count bola_inventory_examined_ok_count "
        "observed_html_omitted_count inventoried_html_omitted_count",
        "intent_id worker_run_id intent target final_text tool_activities findings "
        "evidence_ids transaction_ids discovered_assets error discovered_input_candidates "
        "document_link_input_leads discovered_bola_candidates observed_js_captures "
        "completed_js_inventories bola_read_verifications bola_post_verifications "
        "bola_inventory_pending_fetches bola_completed_script_urls e2e_observations "
        "observed_html_documents inventoried_html_documents login_results discoveries "
        "sqli_chain_records sqli_review_records proposals discovered_api_endpoints",
    ),
    "ToolActivitySummary": (
        "status",
        "call_id tool_name target preview",
    ),
    "Finding": (
        "verdict",
        "check title target rationale evidence remediation reason_code missing_evidence "
        "limitations next_checks collection confirmed_impact potential_impact",
    ),
    "EvidenceRef": (
        "",
        "call_id note field quote",
    ),
    "RetryRequestFinding": (
        "verdict retry_requested",
        "check title target rationale evidence remediation reason_code missing_evidence "
        "limitations next_checks collection confirmed_impact potential_impact "
        "retry_reason retry_hint",
    ),
    "XssInputCandidate": (
        "requires_approval priority_score get_side_effects_assessed probe_authorized",
        "candidate_id method url location parameter evidence_call_ids source_intent_id "
        "source_worker_run_id source_call_id observed_in discovered_by "
        "probe_permission_status",
    ),
    "XssDocumentLinkLead": (
        "input_index requires_repeat_safe_approval",
        "surface_call_id document_url changed_query_key",
    ),
    "BolaApiCandidate": (
        "",
        "candidate_id method url source_kind source_intent_id source_worker_run_id "
        "source_call_id source_transaction_id location selector_json original_id "
        "source_request_sha256",
    ),
    "BolaJsCapture": (
        "",
        "transaction_id url body_sha256",
    ),
    "BolaReadVerification": (
        "",
        "call_id transaction_ids request_urls case_id verdict reason_code "
        "chain_evaluation evidence_call_ids response_statuses context_refs",
    ),
    "BolaPostVerification": (
        "verdict final_state_confirmed",
        "call_id case_id source_transaction_id cross_transaction_id transaction_ids "
        "source_worker_run_id source_request_sha256 source_url",
    ),
    "E2EObservation": (
        "",
        "url fields",
    ),
    "E2EFieldVerdict": (
        "",
        "selector verdict",
    ),
    "BolaHtmlDocument": (
        "relative_references",
        "transaction_id url body_sha256",
    ),
    "LoginResult": (
        "ok",
        "account_ref",
    ),
    "InventoryApiEndpoint": (
        "visited source_tool",
        "method url parameters",
    ),
    "Discovery": (
        "in_scope",
        "discovery_id kind value source_intent_id source_worker_run_id source_call_id "
        "note",
    ),
    "SqliChainRecord": (
        "chain_exact bodies_complete",
        "verifier_call_id parameter origin path transaction_ids request_sha256 "
        "response_statuses verdict reason_code",
    ),
    "SqliReviewRecord": (
        "",
        "verifier_call_id parameter origin path reason_code transaction_ids",
    ),
    "DiscoveredAsset": (
        "",
        "kind value source_intent_id source_call_id",
    ),
    "ExplorationNode": (
        "",
        "node_id kind label metadata",
    ),
    "ExplorationEdge": (
        "",
        "source_id target_id relation",
    ),
    "ActivityRecord": (
        "round_index",
        "intent_id worker_run_id action status detail",
    ),
    "VulnerabilityRecord": (
        "status revalidation_status",
        "vulnerability_id run_id intent_id worker_run_id finding snapshot_ids assessment",
    ),
    "FindingAssessment": (
        "assurance_tier producer_kind finding_index",
        "reason_code producer_tool producer_call_id worker_run_id claim_digest "
        "proposed_verdict derived_scope decisive_evidence_refs observation_form",
    ),
    "EvidenceSnapshot": (
        "",
        "snapshot_id run_id intent_id worker_run_id call_id transaction_id finding_check "
        "finding_target note field quote masked_transaction",
    ),
    "WorkerExecutionArtifact": (
        "",
        "intent_id worker_run_id result log_path transactions_path reports summary "
        "masked_transactions",
    ),
    "RunResult": (
        "stop_reason steps tool_calls",
        "run_id task final_text findings started_at ended_at model usage error log_path "
        "verified_xss_executions verified_file_download_executions "
        "verified_sqli_executions attested_sqli_reviews verified_bola_read_executions "
        "host_attestations assessments engine_token_counts verifier_subjects",
    ),
    "VerifiedXssExecution": (
        "finding_index",
        "verifier_call_id verifier_tool_name evidence_call_ids",
    ),
    "VerifiedFileDownloadExecution": (
        "finding_index",
        "verifier_call_id evidence_call_ids",
    ),
    "VerifiedSqliExecution": (
        "finding_index",
        "verifier_call_id parameter evidence_call_ids",
    ),
    "AttestedSqliReview": (
        "finding_index",
        "verifier_call_id parameter reason_code evidence_call_ids",
    ),
    "VerifiedBolaReadExecution": (
        "finding_index verdict",
        "verifier_call_id reason_code evidence_call_ids",
    ),
    "HostVerifierAttestation": (
        "finding_index verdict",
        "producer_tool run_id worker_run_id verifier_call_id claim_digest "
        "evidence_call_ids artifact_sha256 check oracle_kind attestation_version",
    ),
    "VerifierSubjectStamp": (
        "finding_index",
        "verifier_call_id subject",
    ),
    "VerifierSubjectRejection": (
        "",
        "",
    ),
    "IncompleteWork": (
        "round_index tool_error_count",
        "intent_id reason detail",
    ),
    "XssCandidateAssessment": (
        "verdict",
        "candidate_id intent_id worker_run_id reason_code evidence_call_ids",
    ),
}

_TABLE: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    name: (tuple(k.split()), tuple(a.split())) for name, (k, a) in FIELD_TABLE.items()
}
# Additive fields stored only when they differ from their default (Iter49 requirements). A body
# without one decodes to the default, so stores written before the field existed still decode
# and a run that never sets it stores the same bytes as before.
OMITTED_AT_DEFAULT: dict[str, frozenset[str]] = {
    "PlannerDecision": frozenset({"requirement_closures", "proposal_reviews"}),
    "IntentTask": frozenset({"requirement_ids"}),
    # Iter51 core_compat worker proposals.
    # Iter64b inventory API routes for the live frontier.
    "IntentExecutionSummary": frozenset({"proposals", "discovered_api_endpoints"}),
}
_DATACLASSES: dict[str, type] = {name: getattr(_types, name) for name in FIELD_TABLE}
_ENUMS: dict[str, type[enum.Enum]] = {
    cls.__name__: cls
    for cls in (
        _types.PlannerAction, _types.RevalidationStatus, _types.StopReason, _types.ToolStatus,
        _types.Verdict, _types.VulnerabilityStatus, _types.SynthesisStatus,
    )
}
# Class K text: a literal code (assurance tier, producer kind, normalized usage key).
_K_TEXT = re.compile(r"[A-Za-z0-9_.:+-]{0,64}\Z")


def canonical(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def encode(value: Any, data_class: str, strings: list[str]) -> Any:
    """Tagged JSON of `value` under class `data_class`; class A text is appended to `strings`.

    The tags keep every container type: `t` tuple, `l` list, `s` set, `z` frozenset,
    `d` mapping (pairs, keys encoded like values: a key of free-text origin is class A),
    `c` dataclass, `e` enum member, `f` float. A bare JSON string is always text.
    """
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, enum.Enum):
        name = type(value).__name__
        if _ENUMS.get(name) is not type(value):
            raise ContractViolation(f"enum outside the table: {name}")
        return {"e": [name, value.value]}
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ContractViolation("non-finite number")
        return {"f": repr(value)}
    if isinstance(value, str):
        if data_class == "K":
            if not _K_TEXT.match(value):
                raise ContractViolation("class K text outside its grammar")
        else:
            strings.append(value)
        return value
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        name = type(value).__name__
        if _DATACLASSES.get(name) is not type(value):
            raise ContractViolation(f"type outside the table: {name}")
        k_fields, a_fields = _TABLE[name]
        if {f.name for f in dataclasses.fields(value)} != {*k_fields, *a_fields}:
            raise ContractViolation(f"field without a row: {name}")
        omitted = OMITTED_AT_DEFAULT.get(name, frozenset())
        defaults = {f.name: f.default for f in dataclasses.fields(value)} if omitted else {}
        body = {
            f: encode(getattr(value, f), "K", strings) for f in k_fields
            if not (f in omitted and getattr(value, f) == defaults[f])
        }
        body.update({
            f: encode(getattr(value, f), "A", strings) for f in a_fields
            if not (f in omitted and getattr(value, f) == defaults[f])
        })
        return {"c": [name, body]}
    if isinstance(value, tuple):
        return {"t": [encode(v, data_class, strings) for v in value]}
    if isinstance(value, list):
        return {"l": [encode(v, data_class, strings) for v in value]}
    if isinstance(value, (set, frozenset)):
        items = sorted((encode(v, data_class, strings) for v in value), key=canonical)
        return {"z" if isinstance(value, frozenset) else "s": items}
    if isinstance(value, Mapping):
        return {"d": [
            [encode(k, data_class, strings), encode(v, data_class, strings)]
            for k, v in value.items()
        ]}
    raise ContractViolation(f"type outside the table: {type(value).__name__}")


def decode(node: Any) -> Any:
    if node is None or isinstance(node, (bool, int, str)):
        return node
    if not isinstance(node, dict) or len(node) != 1:
        raise CheckpointCorrupt("untagged value")
    ((tag, body),) = node.items()
    try:
        if tag == "e":
            name, value = body
            return _ENUMS[name](value)
        if tag == "f":
            return float(body)
        if tag == "t":
            return tuple(decode(v) for v in body)
        if tag == "l":
            return [decode(v) for v in body]
        if tag == "s":
            return {decode(v) for v in body}
        if tag == "z":
            return frozenset(decode(v) for v in body)
        if tag == "d":
            result = {decode(k): decode(v) for k, v in body}
            if len(result) != len(body):
                raise CheckpointCorrupt("duplicate key")
            return result
        if tag == "c":
            name, fields = body
            cls = _DATACLASSES[name]
            k_fields, a_fields = _TABLE[name]
            expected = {*k_fields, *a_fields}
            if not (expected - OMITTED_AT_DEFAULT.get(name, frozenset())
                    <= set(fields) <= expected):
                raise CheckpointCorrupt(f"fields of {name}")
            values = {key: decode(value) for key, value in fields.items()}
            init = {f.name for f in dataclasses.fields(cls) if f.init}
            obj = cls(**{k: v for k, v in values.items() if k in init})
            for key, value in values.items():
                if key not in init:
                    object.__setattr__(obj, key, value)
            return obj
    except CheckpointCorrupt:
        raise
    except (KeyError, TypeError, ValueError) as exc:
        raise CheckpointCorrupt(f"tag {tag}") from exc
    raise CheckpointCorrupt(f"unknown tag {tag!r}")


def encode_k(value: Any) -> Any:
    """Encode a value that must be class K throughout (round bodies, scalars)."""
    strings: list[str] = []
    encoded = encode(value, "K", strings)
    if strings:  # pragma: no cover - class K never collects text
        raise ContractViolation("text in a class K scalar")
    return encoded


# --------------------------------------------------------------------------- the proof
class ProofSource(Protocol):
    def run_secret_coverage(self, run_id: str) -> Any: ...
    def run_secret_epoch(self, run_id: str) -> tuple[int, bool]: ...
    def run_text_contains_secret(self, run_id: str, text: str) -> bool | None: ...


def proof_windows(text: str) -> Iterator[str]:
    """Windows of 8,192 characters taken every 4,096: every indexed form (at most 32
    characters) lies whole inside one of them."""
    if len(text) <= PROOF_WINDOW:
        yield text
        return
    start = 0
    while True:
        yield text[start:start + PROOF_WINDOW]
        if start + PROOF_WINDOW >= len(text):
            return
        start += PROOF_STRIDE


def _coverage_state(
    source: ProofSource, run_id: str, sleep: Callable[[float], None]
) -> tuple[bool, bool, str] | None:
    """Verified coverage with an index present, or None. A count mismatch is read again up to
    three times 50 ms apart (the proxy makes a capture durable before it indexes it)."""
    for attempt in range(COVERAGE_RETRIES + 1):
        coverage = source.run_secret_coverage(run_id)
        state = (bool(coverage.verified), bool(coverage.index_present), str(coverage.reason))
        if state[0] and state[1]:
            return state
        if state[2] != "count_mismatch" or attempt == COVERAGE_RETRIES:
            return None
        sleep(COVERAGE_RETRY_S)
    return None  # pragma: no cover


def prove_texts(
    source: ProofSource,
    run_id: str,
    texts: Iterable[str],
    credentials: Iterable[str] = (),
    *,
    budget_s: float = PROOF_BUDGET_S,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    _void_retry: bool = True,
) -> CloseReason | None:
    """None when every text is proven clean; otherwise the reason the commit is given up."""
    texts = list(texts)
    started = clock()
    before = _coverage_state(source, run_id, sleep)
    if before is None:
        return CloseReason.COVERAGE_UNVERIFIED
    epoch = source.run_secret_epoch(run_id)
    creds = tuple(c for c in credentials if isinstance(c, str) and c)
    for text in texts:
        if clock() - started > budget_s:
            return CloseReason.PROOF_BUDGET
        # Host paths are not credentials: `log_path` of every worker artifact is one.
        if sanitize_output_text(text, redact_paths=False) != text:
            return CloseReason.UNPROVEN_TEXT
        if any(c in text for c in creds):
            return CloseReason.UNPROVEN_TEXT
        for window in proof_windows(text):
            hit = source.run_text_contains_secret(run_id, window)
            if hit is True:
                return CloseReason.UNPROVEN_TEXT
            if hit is not False:
                return CloseReason.COVERAGE_UNVERIFIED
    after = _coverage_state(source, run_id, sleep)
    if after != before or source.run_secret_epoch(run_id) != epoch:
        if _void_retry:
            return prove_texts(
                source, run_id, texts, creds, budget_s=budget_s, clock=clock, sleep=sleep,
                _void_retry=False,
            )
        return CloseReason.INDEX_UNSTABLE
    return None


def run_text_proven_clean(
    source: ProofSource, run_id: str, text: str, credentials: Iterable[str] = ()
) -> bool:
    """The proof of section 3.4 for one text (J-2: a function here, not a store method)."""
    return prove_texts(source, run_id, (text,), credentials) is None


# --------------------------------------------------------------------------- the store
SCHEMA = (
    """CREATE TABLE checkpoint_meta(
  singleton         INTEGER PRIMARY KEY CHECK (singleton = 1),
  run_id            TEXT NOT NULL,
  format_version    INTEGER NOT NULL,
  created_at        TEXT NOT NULL,
  writer_token      BLOB NOT NULL,
  effective_sha256  TEXT NOT NULL,
  spec_shape_sha256 TEXT NOT NULL,
  criteria_sha256   TEXT NOT NULL,
  capability_digest TEXT NOT NULL,
  compat_json       BLOB NOT NULL,
  compat_sha256     TEXT NOT NULL,
  head_generation   INTEGER NOT NULL,
  head_sha256       TEXT NOT NULL
)""",
    """CREATE TABLE generations(
  generation        INTEGER PRIMARY KEY,
  kind              TEXT NOT NULL CHECK (kind IN ('round', 'dispatch')),
  round_index       INTEGER NOT NULL,
  wave              INTEGER NOT NULL,
  committed_at      TEXT NOT NULL,
  event_seq         INTEGER NOT NULL,
  events_sha256     TEXT NOT NULL,
  traffic_seq       INTEGER NOT NULL,
  items_sha256      TEXT NOT NULL,
  body              BLOB NOT NULL,
  prev_sha256       TEXT NOT NULL,
  row_sha256        TEXT NOT NULL
)""",
    """CREATE TABLE checkpoint_items(
  participant       TEXT NOT NULL,
  collection        TEXT NOT NULL,
  ordinal           INTEGER NOT NULL,
  generation        INTEGER NOT NULL,
  body              BLOB NOT NULL,
  body_sha256       TEXT NOT NULL,
  PRIMARY KEY (participant, collection, ordinal)
) WITHOUT ROWID""",
)
_PRAGMAS = (
    "PRAGMA journal_mode=DELETE",
    "PRAGMA synchronous=FULL",
    "PRAGMA secure_delete=ON",
    "PRAGMA temp_store=MEMORY",
    "PRAGMA trusted_schema=OFF",
)


def items_digest(rows: Iterable[tuple[str, str, int, str]]) -> str:
    """Digest of (participant, collection, ordinal, body_sha256) in key order."""
    hasher = hashlib.sha256()
    for participant, collection, ordinal, body_sha in sorted(rows):
        hasher.update(f"{participant}\x1f{collection}\x1f{ordinal}\x1f{body_sha}\n".encode())
    return hasher.hexdigest()


def events_digest(pairs: Iterable[tuple[int, str]]) -> str:
    """Digest of the ordered (seq, event name) pairs of the archive up to a watermark."""
    hasher = hashlib.sha256()
    for seq, name in pairs:
        hasher.update(f"{int(seq)}\t{name}\n".encode())
    return hasher.hexdigest()


def generation_row_digest(row: Mapping[str, Any]) -> str:
    return sha256_hex(canonical([
        row["generation"], row["kind"], row["round_index"], row["wave"], row["committed_at"],
        row["event_seq"], row["events_sha256"], row["traffic_seq"], row["items_sha256"],
        sha256_hex(bytes(row["body"])), row["prev_sha256"],
    ]))


def _now() -> str:
    return datetime.now(UTC).isoformat()


class CheckpointStore:
    """The store file under a pinned `private/` directory; one connection per transaction."""

    def __init__(self, pinned: PinnedRunDir, identity: tuple[int, int]) -> None:
        self.pinned = pinned
        self.identity = identity

    @classmethod
    def create(cls, pinned: PinnedRunDir, meta: Mapping[str, Any]) -> CheckpointStore:
        if pinned.identity(STORE_NAME) is not None or pinned.identity(JOURNAL_NAME) is not None:
            raise PathUntrusted("store_exists")
        store = cls(pinned, pinned.create_file(STORE_NAME))
        with store.connect() as db:
            db.execute(f"PRAGMA user_version={USER_VERSION}")
            db.execute("BEGIN IMMEDIATE")
            for statement in SCHEMA:
                db.execute(statement)
            db.execute(
                "INSERT INTO checkpoint_meta VALUES(1,?,?,?,?,?,?,?,?,?,?,0,'')",
                (
                    meta["run_id"], FORMAT_VERSION, _now(), meta["writer_token"],
                    meta["effective_sha256"], meta["spec_shape_sha256"],
                    meta["criteria_sha256"], meta["capability_digest"],
                    meta["compat_json"], sha256_hex(meta["compat_json"]),
                ),
            )
            db.execute("COMMIT")
        return store

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """Open the pinned name; its identity is compared before and after the open."""
        if self.pinned.identity(STORE_NAME) != self.identity:
            raise _Superseded("store identity")
        self.pinned.check_file(STORE_NAME)
        db = sqlite3.connect(
            self.pinned.sqlite_path(STORE_NAME), isolation_level=None, check_same_thread=False
        )
        try:
            hook = _FAULTS.get("checkpoint_between_identity_reads")
            if hook is not None:
                hook()
            if (self.pinned.identity(STORE_NAME) != self.identity
                    or self.pinned.identity(JOURNAL_NAME) is not None):
                raise _Superseded("store identity changed during open")
            for pragma in _PRAGMAS:
                db.execute(pragma).fetchall()
            if self.pinned.identity(STORE_NAME) != self.identity:
                raise _Superseded("store identity changed during open")
            yield db
        finally:
            if db.in_transaction:
                with suppress(sqlite3.Error):
                    db.execute("ROLLBACK")
            db.close()

    def present(self) -> bool:
        return (
            self.pinned.identity(STORE_NAME) is not None
            or self.pinned.identity(JOURNAL_NAME) is not None
        )


# --------------------------------------------------------------------------- participants
@dataclass(frozen=True)
class ParticipantState:
    """What one participant exports: class K scalars and named collections of items."""

    version: int
    scalars: Mapping[str, Any]
    collections: Mapping[str, Sequence[Any]] = field(default_factory=dict)


Export = Mapping[str, ParticipantState]


@dataclass
class CheckpointSupport:
    """What the application wires for a writer (section 3.5, J-2). All callables are bound to
    the run's own transaction and auth stores; none of them stores or returns a secret value."""

    proof_source: ProofSource
    index_run_id: str
    credentials: Callable[[], Iterable[str]] = tuple
    ensure_run_index: Callable[[], None] = lambda: None
    set_observer: Callable[[Callable[[tuple[str, ...]], None] | None], None] = lambda _cb: None
    mark_resumed: Callable[[], None] = lambda: None
    login_floor: Callable[[], int] = lambda: 0
    restore_login_floor: Callable[[int], None] = lambda _n: None
    traffic_seq: Callable[[], int] = lambda: 0
    # Iter58a: the run's first coverage-gap listener (enum codes and counters, no values).
    set_gap_listener: Callable[[Callable[[dict[str, Any]], None] | None], None] = (
        lambda _cb: None
    )


_STEPS = ("empty", "witness", "unlink")


class CheckpointWriter:
    """One run's writer: commits, the latch, the four-step close, the closer thread, shadow mode.

    Locks (section 3.5): the engine's `event_lock` is held by the caller around `commit` and
    `record_dispatch`; inside it the writer takes its I/O lock for one transaction only, and its
    flag lock (a leaf) for the latch, the step records and the mirror. `finish_close` runs with
    no lock held and raises inside a commit.
    """

    def __init__(
        self,
        run_id: str,
        support: CheckpointSupport,
        *,
        store: CheckpointStore | None = None,
        pinned: PinnedRunDir | None = None,
        writer_token: bytes = b"",
        shadow: bool = False,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        proof_budget_s: float = PROOF_BUDGET_S,
    ) -> None:
        if not shadow and store is None:
            raise ValueError("an active writer needs a store")
        self.run_id = run_id
        self.support = support
        self.store = store
        self.pinned = pinned if pinned is not None else (store.pinned if store else None)
        self.shadow = shadow
        self._token = writer_token
        self._clock = clock
        self._sleep = sleep
        self._budget = proof_budget_s
        self._flag = threading.Lock()
        self._cond = threading.Condition(self._flag)
        self._io = threading.Lock()
        self._closing = threading.Lock()
        self._removed = False
        self._tl = threading.local()
        self._latched = False
        self._reason: CloseReason | None = None
        self._ownership_lost = False
        self._steps: dict[str, str] = {}
        self._attempts = 0
        self._superseded_reported = False
        self._emit: Callable[..., Any] | None = None
        self._digests: dict[tuple[str, str, int], str] = {}
        # Every class A text the file holds: item rows (replaced at each round commit) and the
        # bodies of dispatch generations (kept until the store is emptied), plus a commit's own
        # texts while it is in progress.
        self._mirror: dict[tuple[str, str, int], tuple[str, ...]] = {}
        self._mirror_generations: dict[int, tuple[str, ...]] = {}
        self._mirror_pending: tuple[str, ...] = ()
        self._traffic_seq = 0
        self._emptied = False
        self._proof_fd = -1
        self._proof_identity = None
        self._epoch = 0
        self._body_hasher = hashlib.sha256()
        self._body_seq = 0
        self._head_generation = 0
        self._head_sha = ""
        self._event_hasher = hashlib.sha256()
        self._event_seq = 0
        self._wave_round = -1
        self._next_wave = 0
        self._index_initialized = False
        self._closer_stop = False
        self._closer: threading.Thread | None = None
        self.commits = 0
        self.transactions: list[str] = []  # kinds of SQLite transactions, for tests
        if not shadow:
            self._closer = threading.Thread(
                target=self._closer_loop, name=f"checkpoint-closer-{run_id[:16]}", daemon=True
            )
            self._closer.start()

    # ------------------------------------------------------------------ status
    @property
    def latched(self) -> bool:
        with self._flag:
            return self._latched

    @property
    def reason(self) -> CloseReason | None:
        with self._flag:
            return CloseReason.SUPERSEDED if self._ownership_lost else self._reason

    def _recorded_any(self) -> bool:
        return any(self._steps.get(step) == "done" for step in _STEPS)

    @property
    def close_unrecorded(self) -> bool:
        with self._flag:
            return (
                self._latched and not self._ownership_lost
                and self._attempts > 0 and not self._recorded_any()
            )

    @property
    def scrub_pending(self) -> bool:
        with self._flag:
            latched = self._latched
            reason = CloseReason.SUPERSEDED if self._ownership_lost else self._reason
        if not latched or reason is CloseReason.SUPERSEDED or self.store is None:
            return False
        try:
            return self.store.present()
        except (OSError, PathUntrusted):
            return True

    def status(self) -> dict[str, Any]:
        """The read model's `recovery` object for a live run (no value, no location)."""
        if self.shadow:
            return {"state": "unavailable", "reason": "shadow"}
        with self._flag:
            latched = self._latched
            reason = CloseReason.SUPERSEDED if self._ownership_lost else self._reason
        if not latched:
            return {"state": "active", "head_generation": self._head_generation}
        out: dict[str, Any] = {"state": "unavailable", "reason": reason.value if reason else ""}
        if self.scrub_pending:
            out["scrub_pending"] = True
        if self.close_unrecorded:
            out["close_unrecorded"] = True
        return out

    # ------------------------------------------------------------------ engine binding
    def bind_emit(self, emit: Callable[..., Any] | None) -> None:
        with self._flag:
            self._emit = emit

    def note_event(self, seq: int, name: str) -> None:
        """Called by the engine's emit (under `event_lock`) after the archive took an event."""
        if seq <= 0:
            return
        self._event_hasher.update(f"{int(seq)}\t{name}\n".encode())
        self._event_seq = seq

    def _log(self, line: str) -> None:
        if self.pinned is None:
            return
        with suppress(OSError, PathUntrusted):
            self.pinned.append_line(PRIVATE_LOG, f"{_now()} {line}")

    # ------------------------------------------------------------------ latch and close
    def close(self, reason: CloseReason) -> bool:
        """Step 1: latch. The first close wins; the latch is never cleared. No I/O."""
        with self._cond:
            if reason is CloseReason.SUPERSEDED:
                self._ownership_lost = True
            if self._latched:
                return False
            self._latched = True
            self._reason = CloseReason(reason)
            if self._reason is not CloseReason.SUPERSEDED:
                self._steps = {step: "pending" for step in _STEPS}
            return True

    def _wake_closer(self) -> None:
        with self._cond:
            self._cond.notify_all()

    def _closer_loop(self) -> None:
        while True:
            with self._cond:
                while not self._closer_stop and not (
                    self._latched and self._wake_pending
                ):
                    self._cond.wait()
                if self._closer_stop:
                    return
                self._wake_pending = False
            with suppress(Exception):
                self.finish_close()

    _wake_pending = False

    def _record_proof(self, verified: int) -> None:
        # The descriptor pins this writer's file, even across a directory entry replacement.
        record = PROOF_RECORD.pack(hashlib.sha256(self._token).digest(), self._epoch, verified)
        if os.pwrite(self._proof_fd, record, 0) != len(record):
            raise OSError("short proof record")
        os.fsync(self._proof_fd)

    def _start_proof(self) -> None:
        self._proof_identity = self.pinned.create_file(PROOF_NAME)
        self._proof_fd = os.open(
            PROOF_NAME, os.O_WRONLY | os.O_NOFOLLOW, dir_fd=self.pinned.private_fd,
        )
        st = os.fstat(self._proof_fd)
        if (st.st_dev, st.st_ino) != self._proof_identity:
            raise _Superseded("proof identity")
        self._record_proof(0)
        self.pinned.fsync()

    def observe_secret_forms(self, forms: tuple[str, ...]) -> None:
        """Durably invalidate before inspecting the mirror. Never acquire a SQLite lock."""
        if not forms:
            return
        with self._cond:
            if (self._proof_fd < 0 or self._ownership_lost
                    or self._reason is CloseReason.LATE_SECRET):
                return
            try:
                self._epoch += 1
                self._record_proof(self._epoch - 1)
                hit = any(
                    form and form in text
                    for texts in (
                        *self._mirror.values(), *self._mirror_generations.values(),
                        self._mirror_pending,
                    )
                    for text in texts
                    for form in forms
                )
                if not hit and not self._latched:
                    self._record_proof(self._epoch)
                    return
            except OSError:
                # Even if a write fails, a missing/truncated proof cannot authorize recovery.
                with suppress(OSError):
                    os.ftruncate(self._proof_fd, 0)
                    os.fsync(self._proof_fd)
            except Exception:
                pass
            if not self._latched:
                self._latched = True
                self._reason = CloseReason.LATE_SECRET
                self._steps = {step: "pending" for step in _STEPS}
            self._wake_pending = True
            self._cond.notify_all()

    def _claim(self, step: str) -> bool:
        with self._flag:
            if self._ownership_lost or self._steps.get(step) != "pending":
                return False
            self._steps[step] = "running"
            return True

    def _settle(self, step: str, ok: bool) -> None:
        with self._flag:
            self._steps[step] = "done" if ok else "pending"

    def finish_close(self) -> None:
        """Steps 2 to 4, each claimed under the flag lock; idempotent; never raises a step's
        exception. Runs only on a thread that holds no lock."""
        if getattr(self._tl, "in_commit", False):
            raise RuntimeError("finish_close inside a commit")
        if not self._closing.acquire(blocking=False):
            return
        try:
            self._finish_close()
        finally:
            self._closing.release()

    def _finish_close(self) -> None:
        with self._flag:
            if not self._latched or self._ownership_lost or self.shadow:
                return
            reason = self._reason
        claimed = False
        if self._claim("empty"):
            claimed = True
            self._settle("empty", self._empty())
        if self._claim("witness"):
            claimed = True
            self._settle("witness", self._witness(reason))
        if self._claim("unlink"):
            claimed = True
            self._settle("unlink", self._unlink(reason))
        with self._flag:
            if claimed and not self._recorded_any():
                self._attempts += 1

    def _check_owner(self, db: sqlite3.Connection) -> None:
        head = (0, "") if self._emptied else (self._head_generation, self._head_sha)
        meta = db.execute(
            "SELECT writer_token,head_generation,head_sha256 FROM checkpoint_meta WHERE singleton=1"
        ).fetchone()
        if meta != (self._token, *head) or self.pinned.identity(STORE_NAME) != self.store.identity:
            raise _Superseded("fence")
        if self._proof_identity and self.pinned.identity(PROOF_NAME) != self._proof_identity:
            raise _Superseded("proof fence")

    def _cleanup_owner(self) -> None:
        # Never open SQLite on a replacement journal, even to check the token.
        directory = os.fstat(self.pinned.private_fd)
        if (
            self.pinned.identity("private", where="run") != (directory.st_dev, directory.st_ino)
            or self.pinned.identity(STORE_NAME) != self.store.identity
            or self.pinned.identity(JOURNAL_NAME) is not None
        ):
            raise _Superseded("cleanup identity")

    def _empty(self) -> bool:
        assert self.store is not None
        if self._removed:
            return True
        with self._io:
            try:
                self._cleanup_owner()
                with self.store.connect() as db:
                    db.execute("BEGIN IMMEDIATE")
                    self._check_owner(db)
                    db.execute("DELETE FROM checkpoint_items")
                    db.execute("DELETE FROM generations")
                    db.execute(
                        "UPDATE checkpoint_meta SET head_generation=0, head_sha256='' "
                        "WHERE singleton=1"
                    )
                    _fault_point("checkpoint_empty_commit")
                    if self.pinned.identity(STORE_NAME) != self.store.identity:
                        raise _Superseded("empty identity")
                    db.execute("COMMIT")
                    self._emptied = True
                self.transactions.append("empty")
                return True
            except _Superseded:
                self.close(CloseReason.SUPERSEDED)
                return False
            except Exception:
                return False

    def _witness(self, reason: CloseReason | None) -> bool:
        with self._flag:
            emit = self._emit
        if emit is None or reason is None:
            return False
        try:
            record = emit(_types.EngineEventType.CHECKPOINT_CLOSED, reason=reason.value)
            return int(getattr(record, "seq", 0) or 0) > 0
        except Exception:
            return False

    def _unlink(self, reason: CloseReason | None) -> bool:
        assert self.store is not None
        with self._io:
            try:
                _fault_point("checkpoint_unlink")
                if not self._removed:
                    self._cleanup_owner()
                    with self.store.connect() as db:
                        db.execute("BEGIN IMMEDIATE")
                        self._check_owner(db)
                        self._cleanup_owner()
                        self.pinned.unlink(STORE_NAME)
                        self._removed = True
                if (self._proof_identity
                        and self.pinned.identity(PROOF_NAME) == self._proof_identity):
                    self.pinned.unlink(PROOF_NAME)
                self.pinned.fsync()
            except _Superseded:
                self.close(CloseReason.SUPERSEDED)
                return False
            except Exception:
                return False
        self._log(f"closed reason={reason.value if reason else ''}")
        return True

    # ------------------------------------------------------------------ boundaries
    def boundary(self) -> str | None:
        """After a commit site or dispatch record, on the engine thread with no lock held.

        Finishes a pending close. Returns a CancellationToken reason when the run must stop:
        the store was superseded, or a close is still recorded nowhere after one more attempt.
        """
        with self._flag:
            latched = self._latched
            reason = CloseReason.SUPERSEDED if self._ownership_lost else self._reason
            pending = any(self._steps.get(step) == "pending" for step in _STEPS)
            had_attempt = self._attempts > 0 and not self._recorded_any()
        if not latched:
            return None
        if reason is CloseReason.SUPERSEDED:
            with self._flag:
                first = not self._superseded_reported
                self._superseded_reported = True
            return CANCEL_SUPERSEDED if first else None
        if pending:
            self.finish_close()
            if self.reason is CloseReason.SUPERSEDED:
                return self.boundary()
            if had_attempt and self.close_unrecorded:
                return CANCEL_CLOSE_UNRECORDED
        return None

    def loop_exit_check(self) -> bool:
        """The check before the post-loop cancellation check: True when the close is latched and
        still recorded nowhere after one more attempt."""
        with self._flag:
            if not self._latched or self._ownership_lost or self.shadow:
                return False
            if self._recorded_any():
                return False
        self.finish_close()
        return self.close_unrecorded

    def detach(self) -> None:
        """The engine's emit is gone (settlement): no witness can be written any more."""
        self.bind_emit(None)

    def shutdown(self) -> None:
        """Stop and join the closer, then run the last retry of steps 2 and 4 (manager)."""
        self.detach()
        with self._cond:
            self._closer_stop = True
            self._cond.notify_all()
        if self._closer is not None and self._closer is not threading.current_thread():
            self._closer.join(timeout=5)
        with self._flag:
            latched = self._latched and not self._ownership_lost
        if latched and not self.shadow:
            with suppress(Exception):
                self.finish_close()
        if not self.shadow:
            with suppress(Exception):
                self.support.set_observer(None)
        with self._flag:
            if self._proof_fd >= 0:
                os.close(self._proof_fd)
                self._proof_fd = -1
        if self.pinned is not None:
            self.pinned.close()

    # ------------------------------------------------------------------ commits
    def _encode_export(
        self, export: Export
    ) -> tuple[dict[str, Any], dict[tuple[str, str, int], tuple[bytes, str, tuple[str, ...]]]]:
        heads: dict[str, Any] = {}
        rows: dict[tuple[str, str, int], tuple[bytes, str, tuple[str, ...]]] = {}
        for name, state in export.items():
            counts = {}
            for collection, items in state.collections.items():
                counts[collection] = len(items)
                for ordinal, item in enumerate(items):
                    strings: list[str] = []
                    body = canonical(encode(item, "A", strings))
                    if len(body) > ITEM_MAX_BYTES:
                        raise ContractViolation("item body over 1 MiB")
                    rows[(name, collection, ordinal)] = (body, sha256_hex(body), tuple(strings))
            heads[name] = {
                "version": int(state.version),
                "scalars": {k: encode_k(v) for k, v in state.scalars.items()},
                "counts": counts,
            }
        return heads, rows

    def _prove(self, texts: Iterable[str]) -> CloseReason | None:
        # Verify coverage even when there are no changed rows.
        # Row digests already exclude unchanged rows. A returning text may now be a secret.
        fresh = list(dict.fromkeys(texts))
        try:
            credentials = tuple(self.support.credentials())
        except Exception:
            return CloseReason.COVERAGE_UNVERIFIED
        return prove_texts(
            self.support.proof_source, self.support.index_run_id, fresh, credentials,
            budget_s=self._budget, clock=self._clock, sleep=self._sleep,
        )

    def _begin(self) -> None:
        self._tl.in_commit = True

    def _end(self) -> None:
        self._tl.in_commit = False

    def commit_round(
        self, round_index: int, export: Callable[[], Export], *, first: bool = False
    ) -> CloseReason | None:
        """A round commit; the caller holds `event_lock`. Returns the reason of a close it
        latched (the caller finishes the close after leaving the lock), else None."""
        if self.latched:
            return None
        self._begin()
        started = self._clock()
        try:
            if first:
                try:
                    if not self._index_initialized:
                        self._index_initialized = True
                        self.support.ensure_run_index()
                        if not self.shadow:
                            # Late secrets (3.4): a value registered after a proof re-checks
                            # every text the file holds before its proof can be renewed.
                            self._start_proof()
                            self.support.set_observer(self.observe_secret_forms)
                except Exception:
                    return self._latch(CloseReason.COVERAGE_UNVERIFIED)
            try:
                heads, rows = self._encode_export(export())
            except QuiescenceError as exc:
                return self._latch(exc.reason)
            except ContractViolation:
                return self._latch(CloseReason.CONTRACT_VIOLATION)
            changed = {key: row for key, row in rows.items() if self._digests.get(key) != row[1]}
            new_texts = [text for _b, _s, texts in changed.values() for text in texts]
            with self._flag:
                self._mirror_pending = tuple(new_texts)
            reason = self._prove(new_texts)
            if self.shadow:
                self._log(
                    f"shadow round={round_index} outcome={reason.value if reason else 'ok'} "
                    f"duration_ms={int((self._clock() - started) * 1000)}"
                )
                if reason is None:
                    self._digests = {key: row[1] for key, row in rows.items()}
                return None
            if reason is not None:
                return self._latch(reason)
            body = canonical({"participants": heads})
            deleted = [key for key in self._digests if key not in rows]
            return self._write(
                kind="round", round_index=round_index, wave=0, body=body,
                upserts=changed, deletes=deleted,
                all_rows={key: row[1] for key, row in rows.items()},
                mirror={key: row[2] for key, row in rows.items()},
                generation_texts=(),
            )
        finally:
            with self._flag:
                self._mirror_pending = ()
            self._end()

    def record_dispatch(
        self, round_index: int, intents: Sequence[Any], decision: Any | None
    ) -> CloseReason | None:
        """A dispatch generation, before the first `intent_scheduled` of a wave; the caller
        holds `event_lock`."""
        if self.shadow or self.latched:
            return None
        self._begin()
        try:
            if round_index != self._wave_round:
                self._wave_round, self._next_wave = round_index, 0
            wave = self._next_wave
            strings: list[str] = []
            try:
                payload: dict[str, Any] = {
                    "round_index": round_index,
                    "wave": wave,
                    "intents": [
                        {
                            "id": encode(item.id, "A", strings),
                            "reserved": [1, int(item.max_steps), int(item.max_tool_calls)],
                        }
                        for item in intents
                    ],
                }
                if wave == 0 and decision is not None:
                    payload["decision"] = encode(decision, "A", strings)
                body = canonical(payload)
            except ContractViolation:
                return self._latch(CloseReason.CONTRACT_VIOLATION)
            with self._flag:
                self._mirror_pending = tuple(strings)
            reason = self._prove(strings)
            if reason is not None:
                return self._latch(reason)
            result = self._write(
                kind="dispatch", round_index=round_index, wave=wave, body=body,
                upserts={}, deletes=[], all_rows=dict(self._digests),
                mirror=dict(self._mirror), generation_texts=tuple(strings),
            )
            if result is None:
                self._next_wave = wave + 1
            return result
        finally:
            with self._flag:
                self._mirror_pending = ()
            self._end()

    def _latch(self, reason: CloseReason) -> CloseReason | None:
        self.close(reason)
        return self.reason

    def _archive_proof(self, body: bytes) -> bytes:
        """Bind the persisted public bodies (after masking/projection) incrementally."""
        extra = {"proof_epoch": self._epoch}
        if self.pinned.identity("run.sqlite3", where="run") is not None:
            if self._event_seq > self._body_seq:
                target = f"file:/proc/self/fd/{self.pinned.run_fd}/run.sqlite3?mode=ro"
                with closing(sqlite3.connect(target, uri=True)) as db:
                    for seq, name, raw in db.execute(
                        "SELECT seq,event,body FROM public_events WHERE seq>? AND seq<=? "
                        "ORDER BY seq",
                        (self._body_seq, self._event_seq),
                    ):
                        self._body_hasher.update(canonical([seq, name, json.loads(raw)]))
                        self._body_seq = seq
                if self._body_seq != self._event_seq:
                    raise ValueError("missing archived event")
            extra["event_bodies_sha256"] = self._body_hasher.hexdigest()
        return canonical({**json.loads(body), **extra})

    def _write(
        self,
        *,
        kind: str,
        round_index: int,
        wave: int,
        body: bytes,
        upserts: Mapping[tuple[str, str, int], tuple[bytes, str, tuple[str, ...]]],
        deletes: Sequence[tuple[str, str, int]],
        all_rows: Mapping[tuple[str, str, int], str],
        mirror: Mapping[tuple[str, str, int], tuple[str, ...]],
        generation_texts: tuple[str, ...],
    ) -> CloseReason | None:
        assert self.store is not None
        for attempt in range(3):
            try:
                traffic = self.support.traffic_seq()
                break
            except Exception:
                if attempt == 2:
                    return self._latch(CloseReason.WRITE_FAILED)
                self._sleep(0.01)
        if type(traffic) is not int or not self._traffic_seq <= traffic < 2**63:
            return self._latch(CloseReason.WRITE_FAILED)
        try:
            body = self._archive_proof(body)
        except (ValueError, OSError, sqlite3.Error, PathUntrusted):
            return self._latch(CloseReason.WRITE_FAILED)
        generation = self._head_generation + 1
        row: dict[str, Any] = {
            "generation": generation,
            "kind": kind,
            "round_index": round_index,
            "wave": wave,
            "committed_at": _now(),
            "event_seq": self._event_seq,
            "events_sha256": self._event_hasher.hexdigest(),
            "traffic_seq": traffic,
            "items_sha256": items_digest(
                (p, c, o, sha) for (p, c, o), sha in all_rows.items()
            ),
            "body": body,
            "prev_sha256": self._head_sha,
        }
        row["row_sha256"] = generation_row_digest(row)
        with self._io:
            try:
                with self.store.connect() as db:
                    db.execute("BEGIN IMMEDIATE")
                    self._check_owner(db)
                    for (participant, collection, ordinal), (data, sha, _t) in upserts.items():
                        db.execute(
                            "INSERT OR REPLACE INTO checkpoint_items VALUES(?,?,?,?,?,?)",
                            (participant, collection, ordinal, generation, data, sha),
                        )
                    for participant, collection, ordinal in deletes:
                        db.execute(
                            "DELETE FROM checkpoint_items WHERE participant=? AND collection=? "
                            "AND ordinal=?",
                            (participant, collection, ordinal),
                        )
                    db.execute(
                        "INSERT INTO generations VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                        (
                            generation, kind, round_index, wave, row["committed_at"],
                            row["event_seq"], row["events_sha256"], row["traffic_seq"],
                            row["items_sha256"], body, row["prev_sha256"], row["row_sha256"],
                        ),
                    )
                    db.execute(
                        "UPDATE checkpoint_meta SET head_generation=?, head_sha256=? "
                        "WHERE singleton=1",
                        (generation, row["row_sha256"]),
                    )
                    _fault_point("checkpoint_before_commit")
                    if self.latched:
                        db.execute("ROLLBACK")
                        return self.reason
                    db.execute("COMMIT")
                    self._head_generation = generation
                    self._head_sha = row["row_sha256"]
                    self._traffic_seq = traffic
            except _Superseded:
                self.close(CloseReason.SUPERSEDED)
                return CloseReason.SUPERSEDED
            except (sqlite3.Error, OSError, PathUntrusted):
                return self._latch(CloseReason.WRITE_FAILED)
        self.transactions.append(kind)
        self.commits += 1
        self._digests = dict(all_rows)
        with self._flag:
            self._mirror = dict(mirror)
            if generation_texts:
                self._mirror_generations[generation] = generation_texts
        return None

    @property
    def head_generation(self) -> int:
        return self._head_generation


def _fault_point(name: str) -> None:
    hook = _FAULTS.get(name)
    if hook is not None:
        hook()


__all__ = [
    "CANCEL_CLOSE_UNRECORDED",
    "CANCEL_SUPERSEDED",
    "FIELD_TABLE",
    "FORMAT_VERSION",
    "JOURNAL_NAME",
    "STORE_NAME",
    "CheckpointCorrupt",
    "CheckpointStore",
    "CheckpointSupport",
    "CheckpointWriter",
    "CloseReason",
    "ContractViolation",
    "NoStoreReason",
    "ParticipantState",
    "QuiescenceError",
    "canonical",
    "decode",
    "encode",
    "events_digest",
    "generation_row_digest",
    "items_digest",
    "proof_windows",
    "prove_texts",
    "run_text_proven_clean",
]
