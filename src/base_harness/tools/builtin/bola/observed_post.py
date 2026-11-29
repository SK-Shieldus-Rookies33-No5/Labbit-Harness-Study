"""Execute one operator-bound observed POST case with fail-closed restoration."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from threading import Lock
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit
from uuid import UUID

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from base_harness.bola_coverage import observed_post_candidate_id
from base_harness.bola_post_gate import (
    _TRANSPORT_HEADERS,
    CORRELATION_HEADERS,
    BolaPostGate,
    ExactPostGrant,
    SourcePostPreview,
)
from base_harness.config import ToolLimits
from base_harness.protocols import PolicyGuard
from base_harness.redaction import is_sensitive_name
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.bola.post_review_ledger import PostReviewLedger
from base_harness.tools.builtin.bola.provenance import attested_capture
from base_harness.tools.builtin.bola.replay import _json_scalar_span, _replace_form_value, _replay
from base_harness.tools.builtin.common.http import ProxySource, http_tools
from base_harness.tools.transactions import (
    PinnedObservedPost,
    PointerError,
    TransactionStore,
    resolve_pointer,
)
from base_harness.types import EvidenceRef, Finding, ToolContext, ToolOutput, ToolSpec, Verdict


@dataclass(frozen=True, slots=True)
class ObservedPostCase:
    """Private operator review; no field is supplied by a model tool call."""

    case_id: str
    run_id: str
    source_transaction_id: str
    source_sha256: str
    owner_read_transaction_id: str
    requester_read_transaction_id: str
    owner_restore_transaction_id: str
    owner_restore_sha256: str
    owner_identity_transaction_id: str
    requester_identity_transaction_id: str
    owner_principal_id: str
    requester_principal_id: str
    identity_pointer: str
    owner_context_id: str
    requester_context_id: str
    owner_object_id: str
    requester_object_id: str
    object_pointer: str
    version_pointer: str
    audit_pointer: str
    mutation: dict[str, Any]
    cross_call_id: str
    restore_call_id: str
    policy_evidence_ref: str
    policy_complete: bool
    isolated_object: bool
    unique_test_value: str
    expected_final_sha256: str
    source_b_pre_id: str
    source_b_post_id: str
    source_b_final_id: str
    source_may_change: bool
    requester_object_url: str
    source_b_restore_id: str = ""
    source_worker_run_id: str = ""
    source_b_expected_final_sha256: str = ""
    source_b_reviewed_version_hashes: tuple[str, str, str] = ()
    source_b_reviewed_audit_hashes: tuple[str, str, str] = ()
    state_evidence_mode: str = ""


@dataclass(frozen=True, slots=True)
class CrossPostPreview:
    """Private review of both exact writes after fresh owner/B state reads."""

    case: ObservedPostCase
    owner_pre_call_id: str
    requester_own_call_id: str
    owner_state: dict[str, Any] = field(repr=False)
    requester_state: dict[str, Any] = field(repr=False)
    cross_args: dict[str, Any] = field(repr=False)
    restore_args: dict[str, Any] = field(repr=False)


@dataclass(frozen=True, slots=True)
class ObservedPostCaseReview:
    """Private selected candidate and current evidence for trusted case registration."""

    selected_candidate_id: str
    worker_run_id: str
    evidence_ids: frozenset[str]
    capsule: PinnedObservedPost = field(repr=False)
    store: TransactionStore = field(repr=False)
    auth: AuthContextStore = field(repr=False)


@dataclass(frozen=True, slots=True)
class ServerAuditProof:
    """Signed server event bound to one actual cross call and resulting state."""

    event: dict[str, str]
    signature: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class ServerAuditPreview:
    case: ObservedPostCase
    cross_record: dict[str, Any] = field(repr=False)
    after_state: Any = field(repr=False)
    sent_at: str


@dataclass(frozen=True, slots=True)
class OperatorCrossApproval:
    """One operator-reviewed pair, bound to the fresh A/B baseline observations."""

    case_id: str
    owner_pre_call_id: str
    requester_own_call_id: str
    owner_state_sha256: str
    requester_state_sha256: str
    cross: ExactPostGrant
    owner_restore: ExactPostGrant
    approval_ref: str


class OperatorPostReviewBook:
    """Out-of-model review inputs for the existing POST callbacks.

    Application code may register an exact source bundle, an observed case, and
    a fresh cross approval after an operator has reviewed each one. This class
    does not ask for approval or infer it from a model, JavaScript, or HTTP 2xx.
    An empty book grants nothing. Its three callbacks can be passed directly to
    BolaPostGate(source_grant_reviewer=...) and Harness's observed POST hooks.
    """

    def __init__(self, ledger_path: Path | None = None, *, run_id: str = "") -> None:
        self._lock = Lock()
        self._ledger = (
            PostReviewLedger(ledger_path, run_id) if ledger_path is not None else None
        )
        self._source: dict[tuple[str, str], tuple[ExactPostGrant, ...]] = {}
        self._cases: dict[tuple[str, str], ObservedPostCase] = {}
        self._cross: dict[tuple[str, str], OperatorCrossApproval] = {}
        self._review_refs: set[str] = set()
        self._audit_ids: dict[tuple[str, str, str], str] = {}

    def audit_id_for(self, stage: str, worker_run_id: str, identifier: str) -> str:
        """Return the private durable review ID for a Harness callback/audit event."""
        with self._lock:
            return self._audit_ids.get((stage, worker_run_id, identifier), "")

    def source_dispatch_ref(self, grant: ExactPostGrant) -> dict[str, str] | None:
        """Return only a durable exact source/restore dispatch receipt."""
        with self._lock:
            audit_id = self._audit_ids.get(("source", grant.run_id, grant.call_id), "")
        if not audit_id or self._ledger is None:
            return None
        return self._ledger.public_dispatch_ref(audit_id, grant)

    @staticmethod
    def _same_expiry(grant: ExactPostGrant, expiry: datetime | None) -> bool:
        if expiry is None or expiry.tzinfo is None or not grant.expires_at:
            return False
        try:
            return datetime.fromisoformat(grant.expires_at).astimezone(
                UTC
            ) == expiry.astimezone(UTC)
        except ValueError:
            return False

    def record_gate_dispatch(
        self, stage: str, grant: ExactPostGrant, gate: BolaPostGate,
    ) -> bool:
        """Append a dispatch reference only after both exact gate receipts exist."""
        if self._ledger is None:
            return False
        audit_id = self.audit_id_for(stage, grant.run_id, grant.call_id)
        if not audit_id and stage == "cross":
            audit_id = self.audit_id_for(stage, grant.run_id, grant.candidate_id)
        return bool(
            audit_id and self._ledger.record_gate_dispatch(audit_id, grant, gate)
        )

    def public_audit_refs(
        self, run_id: str, case_id: str, source_worker_id: str,
        source_call_id: str, cross_call_id: str, restore_call_id: str = "",
    ) -> dict[str, Any] | None:
        """Expose only current reviewed IDs and exact dispatched request digests."""
        with self._lock:
            source_bundle = self._source.get((source_worker_id, source_call_id))
            case = self._cases.get((run_id, case_id))
            cross_approval = self._cross.get((run_id, case_id))
            source_audit = self._audit_ids.get(
                ("source", source_worker_id, source_call_id), "",
            )
            case_audit = self._audit_ids.get(("case", run_id, case_id), "")
            cross_audit = self._audit_ids.get(("cross", run_id, case_id), "")
        if (
            self._ledger is None or source_bundle is None or case is None
            or cross_approval is None or not all((
                source_audit, case_audit, cross_audit,
            ))
            or case.run_id != run_id or case.case_id != case_id
            or case.source_worker_run_id != source_worker_id
            or case.source_transaction_id != source_call_id
            or cross_approval.case_id != case_id
            or cross_approval.cross.call_id != cross_call_id
            or (restore_call_id and
                cross_approval.owner_restore.call_id != restore_call_id)
            or not self._ledger.active(
                source_audit, stage="source", candidate_id=case_id,
                grants=source_bundle,
            )
            or not self._ledger.active(
                case_audit, stage="case", candidate_id=case_id, grants=(),
            )
            or not self._ledger.active(
                cross_audit, stage="cross", candidate_id=case_id,
                grants=(cross_approval.cross, cross_approval.owner_restore),
            )
        ):
            return None
        dispatches: dict[str, dict[str, str]] = {}
        for purpose, audit_id, grant in (
            ("source", source_audit, source_bundle[0]),
            ("cross", cross_audit, cross_approval.cross),
        ):
            reference = self._ledger.public_dispatch_ref(audit_id, grant)
            if reference is None:
                return None
            dispatches[purpose] = reference
        if len(source_bundle) == 2:
            reference = self._ledger.public_dispatch_ref(
                source_audit, source_bundle[1],
            )
            if reference is None:
                return None
            dispatches["requester_restore"] = reference
        if restore_call_id:
            reference = self._ledger.public_dispatch_ref(
                cross_audit, cross_approval.owner_restore,
            )
            if reference is None:
                return None
            dispatches["owner_restore"] = reference
        return {
            "source_review_id": source_audit,
            "case_review_id": case_audit,
            "cross_review_id": cross_audit,
            "dispatches": dispatches,
        }

    def add_source_bundle(
        self, source: ExactPostGrant, requester_restore: ExactPostGrant | None,
        *, approval_ref: str, reviewer_digest: str = "",
        expires_at: datetime | None = None,
    ) -> None:
        """Install a prepared B source and, if it may change state, B restore."""
        if (
            not approval_ref or source.purpose != "source"
            or source.method != "POST" or source.max_calls != 1
            or not self._same_expiry(source, expires_at)
            or bool(requester_restore) != bool(source.required_restore_call_id)
            or (requester_restore is None and not source.source_side_effect_free)
        ):
            raise ValueError("source needs exact operator review and B recovery")
        if requester_restore is not None and (
            requester_restore.purpose != "requester_restore"
            or requester_restore.method != "POST"
            or requester_restore.max_calls != 1
            or not self._same_expiry(requester_restore, expires_at)
            or requester_restore.call_id != source.required_restore_call_id
            or requester_restore.run_id != source.run_id
            or requester_restore.candidate_id != source.candidate_id
            or requester_restore.selector != source.selector
            or requester_restore.auth_context_id != source.auth_context_id
            or requester_restore.auth_snapshot_id != source.auth_snapshot_id
            or requester_restore.principal_id != source.principal_id
            or requester_restore.source_transaction_id != source.call_id
            or requester_restore.source_sha256 != source.request_sha256
        ):
            raise ValueError("B recovery grant is not bound to the source")
        key = source.run_id, source.call_id
        with self._lock:
            if (
                self._ledger is None or expires_at is None
                or key in self._source or approval_ref in self._review_refs
            ):
                raise ValueError("source review already registered")
            bundle = (
                (source, requester_restore) if requester_restore is not None else (source,)
            )
            audit_id = self._ledger.append_review(
                stage="source", candidate_id=source.candidate_id,
                case_id=source.candidate_id,
                source_transaction_id=source.call_id, approval_ref=approval_ref,
                reviewer_digest=reviewer_digest, expires_at=expires_at,
                grants=bundle,
            )
            self._source[key] = bundle
            self._review_refs.add(approval_ref)
            self._audit_ids["source", source.run_id, source.call_id] = audit_id
            if requester_restore is not None:
                self._audit_ids[
                    "source", requester_restore.run_id, requester_restore.call_id
                ] = audit_id

    def review_source(self, preview: SourcePostPreview) -> tuple[ExactPostGrant, ...] | None:
        with self._lock:
            bundle = self._source.get((preview.run_id, preview.call_id))
            audit_id = self._audit_ids.get(("source", preview.run_id, preview.call_id), "")
        if bundle is None:
            return None
        source = bundle[0]
        if (
            self._ledger is None
            or not self._ledger.active(
                audit_id, stage="source", candidate_id=source.candidate_id,
                grants=bundle,
            )
            or preview.method != "POST" or source.method != preview.method
            or source.url != preview.url
            or source.body_sha256 != preview.body_sha256
            or source.request_sha256 != preview.request_sha256
            or source.auth_context_id != preview.auth_context_id
            or source.auth_snapshot_id != preview.auth_snapshot_id
        ):
            return None
        return bundle

    def add_case(
        self, case: ObservedPostCase, *, approval_ref: str,
        reviewer_digest: str = "", expires_at: datetime | None = None,
    ) -> None:
        """Register a policy-reviewed case after its normal source was observed."""
        source_key = case.source_worker_run_id or case.run_id, case.source_transaction_id
        with self._lock:
            source_bundle = self._source.get(source_key)
            if (
                self._ledger is None or expires_at is None
                or not approval_ref or approval_ref in self._review_refs
                or (case.run_id, case.case_id) in self._cases
                or source_bundle is None
            ):
                raise ValueError("case needs a distinct reviewed source")
            source = source_bundle[0]
            if (
                source.candidate_id != case.case_id
                or source.principal_id != case.requester_principal_id
                or source.auth_context_id != case.requester_context_id
                or not case.policy_complete or not case.policy_evidence_ref
                or not case.owner_restore_transaction_id
                or not case.owner_restore_sha256
                or not case.owner_read_transaction_id
                or not case.requester_read_transaction_id
                or not case.owner_identity_transaction_id
                or not case.requester_identity_transaction_id
                or not case.unique_test_value
                or not case.expected_final_sha256
                or (case.source_may_change and (
                    source.required_restore_call_id != case.source_b_restore_id
                    or len(source_bundle) != 2
                ))
                or (not case.source_may_change and not source.source_side_effect_free)
            ):
                raise ValueError("case lacks policy, baseline, or restoration proof")
            audit_id = self._ledger.append_review(
                stage="case", candidate_id=case.case_id, case_id=case.case_id,
                source_transaction_id=case.source_transaction_id,
                approval_ref=approval_ref, reviewer_digest=reviewer_digest,
                expires_at=expires_at, grants=(),
                extra={
                    "source_record_sha256": case.source_sha256,
                    "owner_inverse_sha256": case.owner_restore_sha256,
                    "policy_ref_sha256": hashlib.sha256(
                        case.policy_evidence_ref.encode()
                    ).hexdigest(),
                    "owner_read_transaction_id": case.owner_read_transaction_id,
                    "requester_read_transaction_id": case.requester_read_transaction_id,
                },
            )
            self._cases[case.run_id, case.case_id] = case
            self._review_refs.add(approval_ref)
            self._audit_ids["case", case.run_id, case.case_id] = audit_id

    def review_case(self, review: ObservedPostCaseReview) -> ObservedPostCase | None:
        with self._lock:
            case = self._cases.get((review.worker_run_id, review.selected_candidate_id))
            audit_id = self._audit_ids.get(
                ("case", review.worker_run_id, review.selected_candidate_id), ""
            )
        if case is None or (
            self._ledger is None
            or not self._ledger.active(
                audit_id, stage="case", candidate_id=case.case_id, grants=(),
            )
            or case.source_worker_run_id != review.capsule.source_worker_id
            or case.source_transaction_id != review.capsule.source_call_id
            or case.source_sha256 != review.capsule.source_sha256
            or case.owner_restore_transaction_id not in review.evidence_ids
            or case.owner_read_transaction_id not in review.evidence_ids
            or case.requester_read_transaction_id not in review.evidence_ids
        ):
            return None
        return case

    def add_cross_approval(
        self, approval: OperatorCrossApproval, *, reviewer_digest: str = "",
        expires_at: datetime | None = None,
    ) -> None:
        """Add one distinct exact cross and A restore pair after operator review."""
        key = approval.cross.run_id, approval.case_id
        with self._lock:
            case = self._cases.get(key)
            if (
                self._ledger is None or expires_at is None
                or case is None or key in self._cross or not approval.approval_ref
                or approval.approval_ref in self._review_refs
                or not approval.owner_pre_call_id or not approval.requester_own_call_id
                or len(approval.owner_state_sha256) != 64
                or len(approval.requester_state_sha256) != 64
            ):
                raise ValueError("cross review needs a distinct current case and baseline")
            cross, restore = approval.cross, approval.owner_restore
            if (
                cross.purpose != "cross" or restore.purpose != "owner_restore"
                or cross.method != "POST" or restore.method != "POST"
                or cross.max_calls != 1 or restore.max_calls != 1
                or not self._same_expiry(cross, expires_at)
                or not self._same_expiry(restore, expires_at)
                or cross.run_id != restore.run_id or cross.run_id != case.run_id
                or cross.candidate_id != case.case_id
                or restore.candidate_id != case.case_id
                or cross.call_id != case.cross_call_id
                or restore.call_id != case.restore_call_id
                or cross.source_transaction_id != case.source_transaction_id
                or restore.source_transaction_id != case.source_transaction_id
                or cross.source_sha256 != case.source_sha256
                or restore.source_sha256 != case.source_sha256
                or cross.auth_context_id != case.requester_context_id
                or restore.auth_context_id != case.owner_context_id
                or cross.principal_id != case.requester_principal_id
                or restore.principal_id != case.owner_principal_id
                or cross.selector != restore.selector
            ):
                raise ValueError("cross and A restore grants are not case-bound")
            audit_id = self._ledger.append_review(
                stage="cross", candidate_id=case.case_id, case_id=case.case_id,
                source_transaction_id=case.source_transaction_id,
                approval_ref=approval.approval_ref,
                reviewer_digest=reviewer_digest, expires_at=expires_at,
                grants=(cross, restore),
                extra={
                    "owner_pre_call_id": approval.owner_pre_call_id,
                    "requester_own_call_id": approval.requester_own_call_id,
                    "owner_state_sha256": approval.owner_state_sha256,
                    "requester_state_sha256": approval.requester_state_sha256,
                    "source_record_sha256": case.source_sha256,
                },
            )
            self._cross[key] = approval
            self._review_refs.add(approval.approval_ref)
            self._audit_ids["cross", case.run_id, case.case_id] = audit_id
            self._audit_ids["cross", cross.run_id, cross.call_id] = audit_id
            self._audit_ids["cross", restore.run_id, restore.call_id] = audit_id

    def review_cross(
        self, preview: CrossPostPreview,
    ) -> tuple[ExactPostGrant, ExactPostGrant] | None:
        with self._lock:
            approval = self._cross.get((preview.case.run_id, preview.case.case_id))
            audit_id = self._audit_ids.get(
                ("cross", preview.case.run_id, preview.case.case_id), ""
            )
        if approval is None or (
            self._ledger is None
            or not self._ledger.active(
                audit_id, stage="cross", candidate_id=preview.case.case_id,
                grants=(approval.cross, approval.owner_restore),
            )
            or approval.owner_pre_call_id != preview.owner_pre_call_id
            or approval.requester_own_call_id != preview.requester_own_call_id
            or approval.owner_state_sha256 != _digest(preview.owner_state)
            or approval.requester_state_sha256 != _digest(preview.requester_state)
            or approval.cross.url != preview.cross_args.get("url")
            or approval.owner_restore.url != preview.restore_args.get("url")
            or approval.cross.body_sha256 != hashlib.sha256(
                str(preview.cross_args.get("body", "")).encode()
            ).hexdigest()
            or approval.owner_restore.body_sha256 != hashlib.sha256(
                str(preview.restore_args.get("body", "")).encode()
            ).hexdigest()
            or preview.cross_args.get("method") != "POST"
            or preview.restore_args.get("method") != "POST"
            or preview.cross_args.get("auth_context_id") != preview.case.requester_context_id
            or preview.restore_args.get("auth_context_id") != preview.case.owner_context_id
        ):
            return None
        return approval.cross, approval.owner_restore


class ObservedPostRegistry:
    """Private case definitions and the exact transaction sequence actually run."""

    def __init__(
        self, cases: tuple[ObservedPostCase, ...], *,
        grant_reviewer: Callable[[CrossPostPreview], tuple[ExactPostGrant, ExactPostGrant] | None]
        | None = None,
        case_reviewer: Callable[[ObservedPostCaseReview], ObservedPostCase | None] | None = None,
        trusted_audit_public_key: bytes | None = None,
        server_audit_reviewer: Callable[[ServerAuditPreview], ServerAuditProof | None]
        | None = None,
    ) -> None:
        if (trusted_audit_public_key is None) != (server_audit_reviewer is None):
            raise ValueError("server audit requires a separate trusted key and reviewer")
        if trusted_audit_public_key is not None and len(trusted_audit_public_key) != 32:
            raise ValueError("server audit Ed25519 key must be 32 bytes")
        self.cases = {case.case_id: case for case in cases}
        if len(self.cases) != len(cases):
            raise ValueError("duplicate observed POST case")
        self._lock = Lock()
        self._executions: dict[tuple[str, str], tuple[str, ...]] = {}
        self.grant_reviewer = grant_reviewer
        self.case_reviewer = case_reviewer
        self._trusted_audit_public_key = trusted_audit_public_key
        self._server_audit_reviewer = server_audit_reviewer
        self._selected_candidates: dict[str, str] = {}

    @property
    def trusted_audit_available(self) -> bool:
        return self._trusted_audit_public_key is not None

    def signed_audit_confirms(
        self, case: ObservedPostCase, cross: dict[str, Any], after: Any,
        gate: BolaPostGate,
    ) -> bool:
        if self._server_audit_reviewer is None or self._trusted_audit_public_key is None:
            return False
        receipt, proxy_receipt = gate.receipts(case.run_id, case.cross_call_id)
        if (
            receipt is None or proxy_receipt is None
            or receipt[0] != cross["execution"].get("prepared_request_sha256")
            or proxy_receipt[0] != receipt[0]
        ):
            return False
        expected = {
            "case_id": case.case_id,
            "run_id": case.run_id,
            "cross_call_id": case.cross_call_id,
            "prepared_request_sha256": cross["execution"]["prepared_request_sha256"],
            "owner_object_id": case.owner_object_id,
            "requester_principal_id": case.requester_principal_id,
            "after_state_sha256": _digest(after),
            "sent_at": receipt[2],
            "decision": "changed",
        }
        try:
            proof = self._server_audit_reviewer(
                ServerAuditPreview(case, cross, after, receipt[2])
            )
            if proof is None or proof.event != expected:
                return False
            Ed25519PublicKey.from_public_bytes(self._trusted_audit_public_key).verify(
                proof.signature,
                json.dumps(expected, sort_keys=True, separators=(",", ":")).encode(),
            )
        except Exception:
            return False
        return True

    def bind_selected_candidate(self, worker_run_id: str, candidate_id: str) -> None:
        if not worker_run_id or not candidate_id:
            raise ValueError("selected POST candidate needs exact identifiers")
        with self._lock:
            if worker_run_id in self._selected_candidates:
                raise ValueError("worker already has a selected POST candidate")
            self._selected_candidates[worker_run_id] = candidate_id

    def clear_selected_candidate(self, worker_run_id: str) -> None:
        with self._lock:
            self._selected_candidates.pop(worker_run_id, None)

    def selected_candidate(self, worker_run_id: str) -> str:
        with self._lock:
            return self._selected_candidates.get(worker_run_id, "")

    def register(self, case: ObservedPostCase) -> None:
        """Register one trusted case after worker and call IDs are known."""
        if not case.case_id or not case.run_id:
            raise ValueError("observed POST case needs exact identifiers")
        with self._lock:
            if case.case_id in self.cases:
                raise ValueError("observed POST case already registered")
            self.cases[case.case_id] = case

    def record(self, run_id: str, case_id: str, ids: list[str]) -> None:
        with self._lock:
            key = (run_id, case_id)
            if key in self._executions:
                raise ValueError("observed POST case already executed")
            self._executions[key] = tuple(ids)

    def executed_ids(self, run_id: str, case_id: str) -> tuple[str, ...]:
        with self._lock:
            return self._executions.get((run_id, case_id), ())

    def verify(
        self,
        case_id: str,
        ids: list[str],
        context: ToolContext,
        store: TransactionStore,
        auth: AuthContextStore,
        gate: BolaPostGate,
        *,
        source_transaction_id: str,
    ) -> Finding:
        case = self.cases.get(case_id)
        evidence = tuple(
            EvidenceRef(tx_id, "실제 HTTP 트랜잭션", "/response/status", "") for tx_id in ids
        )

        def finding(verdict: Verdict, code: str, reason: str, *missing: str) -> Finding:
            return Finding(
                check="bola",
                verdict=verdict,
                title="관측된 POST BOLA 점검",
                target=case_id,
                rationale=reason,
                evidence=evidence,
                remediation=(
                    "모든 객체 변경 경로에서 인증 주체와 객체 소유권 또는 명시적 위임을 "
                    "서버 측에서 함께 확인한다."
                ),
                reason_code=code,
                missing_evidence=tuple(missing),
                limitations=("로컬 관측 사례에 한정됨",),
                next_checks=(),
            )

        if (
            case is None
            or case.run_id != context.run_id
            or source_transaction_id != case.source_transaction_id
            or tuple(ids) != self.executed_ids(context.run_id, case_id)
            or len(ids) not in {7, 8}
            or any(tx_id not in context.evidence_ids for tx_id in ids)
        ):
            return finding(
                Verdict.REVIEW,
                "POST_CASE_NOT_EXECUTED",
                "후보와 실제 전송·검증 트랜잭션을 결합할 수 없음",
                "같은 실행의 정확한 사례 수행 기록",
            )
        try:
            cross_args, restore_args, _ = _preflight(
                case, context, store, auth, gate,
                trusted_audit_available=self.trusted_audit_available,
            )
            records = [store.get(case.run_id, tx_id) for tx_id in ids]
            if any(record is None for record in records):
                raise ValueError("missing transaction")
            if any(not attested_capture(store, auth, case.run_id, record) for record in records):
                raise ValueError("wire or authenticated principal receipt missing")
            owner, requester, cross, post = records[:4]
            final = records[-3]
            post_owner_identity, post_requester_identity = records[-2:]
            order = store.ids(case.run_id)
            if any(
                order.index(left) >= order.index(right)
                for left, right in zip(ids, ids[1:], strict=False)
            ):
                raise ValueError("case observations are out of order")
            for prior_id, observed, expected, context_id in (
                (case.owner_identity_transaction_id, post_owner_identity,
                 case.owner_principal_id, case.owner_context_id),
                (case.requester_identity_transaction_id, post_requester_identity,
                 case.requester_principal_id, case.requester_context_id),
            ):
                prior = store.get(case.run_id, prior_id)
                if (
                    prior is None
                    or order.index(prior_id) >= order.index(case.cross_call_id)
                    or observed["request"].get("method") != "GET"
                    or observed["request"].get("url") != prior["request"].get("url")
                    or observed["request"].get("auth_context_id") != context_id
                    or observed["execution"].get("auth_snapshot_id")
                    != prior["execution"].get("auth_snapshot_id")
                    or resolve_pointer(_state(observed), case.identity_pointer) != expected
                    or resolve_pointer(_state(observed), case.identity_pointer)
                    != resolve_pointer(_state(prior), case.identity_pointer)
                ):
                    raise ValueError("post-write normal identity differs from pre-write roster")
            if (
                owner["request"].get("method") != "GET"
                or requester["request"].get("method") != "GET"
                or post["request"].get("method") != "GET"
                or final["request"].get("method") != "GET"
                or cross["transaction_id"] != case.cross_call_id
                or cross["request"].get("method") != "POST"
                or cross["request"].get("url") != cross_args["url"]
                or cross["request"]["body"]["text"] != cross_args["body"]
                or cross["request"].get("auth_context_id") != case.requester_context_id
                or gate.receipts(case.run_id, case.cross_call_id)[0] is None
                or gate.receipts(case.run_id, case.cross_call_id)[1] is None
                or case.unique_test_value not in cross_args["body"]
                or cross_args["body"].count(case.unique_test_value) != 1
            ):
                raise ValueError("cross POST was not exact, sent or causally identifiable")
            before = _state(owner)
            after = _state(post)
            end = _state(final)
            own = _state(requester)
            alias_mode = case.state_evidence_mode == "alias_nickname"
            if (
                str(resolve_pointer(before, case.object_pointer)) != case.owner_object_id
                or str(resolve_pointer(own, case.object_pointer)) != case.requester_object_id
                or str(resolve_pointer(after, case.object_pointer)) != case.owner_object_id
                or str(resolve_pointer(end, case.object_pointer)) != case.owner_object_id
                or (not alias_mode and any(
                    resolve_pointer(state, pointer) is None
                    for state in (before, after, end)
                    for pointer in (case.version_pointer, case.audit_pointer)
                ))
                or _digest(end) != case.expected_final_sha256
                or case.unique_test_value in json.dumps(before, ensure_ascii=False)
            ):
                raise ValueError("full owner state, version, audit or final recovery differs")
            status = cross["response"]["status"]
            cross_text = str((cross["response"].get("body") or {}).get("text", "")).lower()
            cross_headers = {
                str(item.get("name", "")).lower(): str(item.get("value", "")).lower()
                for item in cross["response"].get("headers", ())
            }
            if (
                status in {206, 429, 503}
                or any(marker in cross_text for marker in (
                    "captcha", "cloudflare", "challenge", "too many requests"
                ))
                or "retry-after" in cross_headers
                or (
                    200 <= status < 300
                    and "no-store" not in cross_headers.get("cache-control", "")
                )
            ):
                raise ValueError("cross response is partial, cached or challenge content")
            if status in {401, 403, 404} and before == after == end and len(ids) == 7:
                return finding(
                    Verdict.PASS,
                    "BOLA_POST_DENIED_IN_SCOPE",
                    (
                        "비소유자 POST가 거부되고 소유자 전체 계좌 상태가 유지됨"
                        if alias_mode else
                        "비소유자 POST가 거부되고 소유자 전체 상태·버전·감사 기준이 유지됨"
                    ),
                )
            if 200 <= status < 300 and before != after and len(ids) == 8:
                restore = records[4]
                if (
                    restore["transaction_id"] != case.restore_call_id
                    or restore["request"].get("method") != "POST"
                    or restore["request"].get("url") != restore_args["url"]
                    or restore["request"]["body"]["text"] != restore_args["body"]
                    or restore["request"].get("auth_context_id") != case.owner_context_id
                    or gate.receipts(case.run_id, case.restore_call_id)[0] is None
                    or gate.receipts(case.run_id, case.restore_call_id)[1] is None
                    or restore["response"]["status"] not in range(200, 300)
                    or not (
                        _alias_state_transition(
                            before, after, end, case.owner_object_id,
                            case.unique_test_value,
                        ) if alias_mode else (
                            (case.isolated_object and case.unique_test_value in json.dumps(
                                after, ensure_ascii=False
                            ))
                            or self.signed_audit_confirms(case, cross, after, gate)
                        )
                    )
                ):
                    raise ValueError("causal change or restoration not proven")
                return finding(
                    Verdict.FAIL,
                    "BOLA_POST_CHANGE_CONFIRMED",
                    (
                        "격리 계좌의 고유 별칭으로 교차 POST의 변경을 확인하고 "
                        "사전 승인된 소유자 복구와 최종 전체 상태를 확인함"
                        if alias_mode else
                        "격리 객체의 고유값 또는 서명된 서버 감사로 교차 POST의 변경을 확인하고 "
                        "사전 승인된 소유자 복구와 최종 상태를 확인함"
                    ),
                )
        except (AttributeError, KeyError, PointerError, TypeError, ValueError, UnicodeError):
            return finding(
                Verdict.REVIEW,
                "POST_PROOF_INCOMPLETE",
                "인증·권한·원본·인과·전체 상태·복구 중 하나를 검증하지 못함",
                "정확한 인증 및 프록시 영수증과 전체 상태·복구 근거",
            )
        return finding(
            Verdict.REVIEW,
            "POST_OUTCOME_UNCONFIRMED",
            "POST 응답과 관측 상태로 허용·거부를 확정할 수 없음",
        )


def _digest(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
    ).hexdigest()


def _alias_unique_nonce(value: str) -> bool:
    """Require an explicit high-entropy test marker, never an ordinary nickname."""
    if not re.fullmatch(r"BOLA-[0-9a-f]{32}", value):
        return False
    try:
        return UUID(hex=value[5:]).version == 4
    except ValueError:
        return False


def _alias_state_transition(
    before: Any, after: Any, final: Any, object_id: str, unique: str,
) -> bool:
    """Prove one account's nickname changed and the complete DTO was restored."""
    if not all(isinstance(state, dict) for state in (before, after, final)):
        return False
    if any(
        state.get("id") != object_id
        or not isinstance(state.get("nickname"), str)
        or "version" in state or "audit" in state
        for state in (before, after, final)
    ):
        return False
    if (
        before["nickname"] == unique
        or after["nickname"] != unique
        or final != before
    ):
        return False
    return (
        {key: value for key, value in before.items() if key != "nickname"}
        == {key: value for key, value in after.items() if key != "nickname"}
    )


def _without_reviewed_metadata(state: Any, pointers: tuple[str, str]) -> Any:
    """Compare restored object data while retaining reviewed version/audit deltas."""
    result = deepcopy(state)
    for pointer in pointers:
        if not pointer.startswith("/"):
            raise ValueError("metadata pointer must select a field")
        tokens = [token.replace("~1", "/").replace("~0", "~")
                  for token in pointer[1:].split("/")]
        parent = result if len(tokens) == 1 else resolve_pointer(
            result, "/" + "/".join(pointer[1:].split("/")[:-1])
        )
        key = tokens[-1]
        if isinstance(parent, dict) and key in parent:
            parent[key] = "<reviewed-metadata>"
        elif isinstance(parent, list) and key.isdecimal() and int(key) < len(parent):
            parent[int(key)] = "<reviewed-metadata>"
        else:
            raise ValueError("metadata pointer absent")
    return result


def _safe_headers(record: dict[str, Any]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for item in record["request"]["headers"]:
        name, value = item["name"], item["value"]
        lowered = name.lower()
        if (
            lowered
            in {
                *_TRANSPORT_HEADERS,
                "cookie",
                "authorization",
                "proxy-authorization",
                "x-api-key",
            }
            or lowered in CORRELATION_HEADERS
            or lowered.startswith("x-base-harness-")
            or is_sensitive_name(name)
        ):
            continue
        if lowered in {key.lower() for key in headers}:
            raise ValueError("duplicate saved request header")
        headers[name] = value
    return headers


def _saved_call(
    record: dict[str, Any], context_id: str, raw_body: bytes | None = None
) -> dict[str, Any]:
    request = record["request"]
    if request.get("auth_context_id") != context_id:
        raise ValueError("saved authentication context differs")
    args: dict[str, Any] = {
        "url": request["url"],
        "auth_context_id": context_id,
        "headers": _safe_headers(record),
    }
    if request["method"] != "GET":
        args["method"] = request["method"]
    if raw_body is not None:
        text = raw_body.decode("utf-8")
        if text != request["body"]["text"]:
            raise ValueError("saved request bytes differ from capture")
        args["body"] = text
    return args


def _prove_cross_wire_differential(
    source: dict[str, Any], source_raw: bytes, cross_args: dict[str, Any],
    mutation: dict[str, Any], original: str, replacement: str,
    auth: AuthContextStore,
) -> None:
    """Allow one selected identifier edit and auth/transport normalization only."""
    source_request = source["request"]
    location = mutation["location"]
    source_url = source_request["url"]
    cross_url = cross_args["url"]
    expected_url = source_url
    if location == "path":
        parts = urlsplit(source_url)
        segments = parts.path.split("/")
        nonempty = [index for index, segment in enumerate(segments) if segment]
        selected = nonempty[mutation["selector"]["path_index"]]
        if segments[selected] != original:
            raise ValueError("selected path scalar differs")
        segments[selected] = quote(replacement, safe="")
        expected_url = urlunsplit(parts._replace(path="/".join(segments)))
    elif location == "query":
        parts = urlsplit(source_url)
        selector = mutation["selector"]
        expected_url = urlunsplit(parts._replace(query=_replace_form_value(
            parts.query, selector["name"], selector["occurrence"],
            original, replacement,
        )))
    if source_request["method"] != cross_args.get("method") or cross_url != expected_url:
        raise ValueError("cross method or URL differs outside selected identifier")
    if cross_args["auth_context_id"] != source_request["auth_context_id"]:
        raise ValueError("cross authentication context differs")

    supplied = cross_args.get("headers", {})
    injected = auth.inject(cross_args["auth_context_id"], cross_url, supplied)
    with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200))) as client:
        prepared = client.build_request(
            cross_args["method"], cross_url, headers=injected, content=cross_args["body"]
        )
    if prepared.method != source_request["method"] or str(prepared.url) != cross_url:
        raise ValueError("prepared cross method or URL differs")

    auth_names = {
        name.lower() for name in auth.inject(cross_args["auth_context_id"], cross_url, {})
    }

    def application_headers(pairs: Any) -> dict[str, str]:
        result: dict[str, str] = {}
        for name, value in pairs:
            lowered = name.lower()
            if lowered in _TRANSPORT_HEADERS or lowered in CORRELATION_HEADERS or (
                lowered.startswith("x-base-harness-")
            ):
                continue
            if is_sensitive_name(name):
                if lowered not in auth_names:
                    raise ValueError("unattributed source credential header")
                continue
            if lowered in result:
                raise ValueError("duplicate application request header")
            result[lowered] = value
        return result

    saved_pairs = [(item["name"], item["value"]) for item in source_request["headers"]]
    before = application_headers(saved_pairs)
    after = application_headers(prepared.headers.multi_items())
    if location == "header":
        name = mutation["selector"]["name"].lower()
        if before.get(name) != original or after.get(name) != replacement:
            raise ValueError("selected header scalar differs")
        before.pop(name)
        after.pop(name)
    if before != after:
        raise ValueError("cross application headers differ from observed source")

    if location in {"json", "graphql"}:
        start, end = _json_scalar_span(
            source_raw.decode("utf-8"), mutation["selector"]["pointer"]
        )
        source_text = source_raw.decode("utf-8")
        expected_body = (
            source_text[:start]
            + json.dumps(replacement, ensure_ascii=False)
            + source_text[end:]
        ).encode("utf-8")
    elif location == "form":
        selector = mutation["selector"]
        expected_body = _replace_form_value(
            source_raw.decode("utf-8"), selector["name"], selector["occurrence"],
            original, replacement,
        ).encode("utf-8")
    else:
        expected_body = source_raw
    if prepared.content != expected_body:
        raise ValueError("cross body differs outside selected identifier")


def _state(record: dict[str, Any]) -> Any:
    response = record.get("response") or {}
    body = response.get("body") or {}
    cache_headers = [
        str(item.get("value", "")).lower()
        for item in response.get("headers", ())
        if str(item.get("name", "")).lower() == "cache-control"
    ]
    if (
        response.get("status") != 200
        or body.get("state") != "captured"
        or body.get("truncated") is not False
        or not isinstance(body.get("text"), str)
        or not any("no-store" in value for value in cache_headers)
    ):
        raise ValueError("complete normal state response required")
    return json.loads(body["text"])


def _preflight(
    case: ObservedPostCase,
    context: ToolContext,
    store: TransactionStore,
    auth: AuthContextStore,
    gate: BolaPostGate,
    *, require_derived_grants: bool = True,
    trusted_audit_available: bool = False,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    own_parts = urlsplit(case.requester_object_url)
    if case.state_evidence_mode not in {"", "alias_nickname"}:
        raise ValueError("unknown POST state evidence mode")
    alias_mode = case.state_evidence_mode == "alias_nickname"
    own_segments = own_parts.path.strip("/").split("/")
    family = (
        own_segments[1] if len(own_segments) == 3
        and own_segments[0] == "api"
        and own_segments[2] == case.requester_object_id
        and not own_parts.query and not own_parts.fragment else ""
    )
    origin = f"{own_parts.scheme}://{own_parts.netloc}"
    if (
        context.run_id != case.run_id
        or not case.policy_complete
        or not case.policy_evidence_ref
        or (not case.isolated_object and not trusted_audit_available)
        or not case.unique_test_value
        or not case.expected_final_sha256
        or auth.credential_relation(case.owner_context_id, case.requester_context_id) != "distinct"
        or auth.principal_id(case.owner_context_id) != case.owner_principal_id
        or auth.principal_id(case.requester_context_id) != case.requester_principal_id
        or auth.case_object_access(
            case.owner_context_id, case.owner_object_id, run_id=case.run_id,
            family=family, policy_ref=case.policy_evidence_ref, origin=origin,
        ) != "owner"
        or auth.case_object_access(
            case.requester_context_id, case.requester_object_id, run_id=case.run_id,
            family=family, policy_ref=case.policy_evidence_ref, origin=origin,
        ) != "owner"
        or not case.requester_object_url
        or auth.case_object_access(
            case.requester_context_id, case.owner_object_id, run_id=case.run_id,
            family=family, policy_ref=case.policy_evidence_ref, origin=origin,
        ) != "none"
    ):
        raise ValueError("trusted principals or complete access policy missing")
    if alias_mode and (
        family != "accounts"
        or not case.isolated_object
        or not case.source_may_change
        or not _alias_unique_nonce(case.unique_test_value)
        or case.source_b_reviewed_version_hashes
        or case.source_b_reviewed_audit_hashes
        or auth.reviewed_object_access(
            case.owner_context_id, case.owner_object_id, run_id=case.run_id,
            family=family, policy_ref=case.policy_evidence_ref, origin=origin,
        ) != "owner"
        or auth.reviewed_object_access(
            case.requester_context_id, case.requester_object_id, run_id=case.run_id,
            family=family, policy_ref=case.policy_evidence_ref, origin=origin,
        ) != "owner"
        or auth.reviewed_object_access(
            case.requester_context_id, case.owner_object_id, run_id=case.run_id,
            family=family, policy_ref=case.policy_evidence_ref, origin=origin,
        ) != "none"
    ):
        raise ValueError("alias mode lacks scoped operator-reviewed policy")
    local_required = (
        case.owner_read_transaction_id,
        case.requester_read_transaction_id,
        case.owner_restore_transaction_id,
        case.owner_identity_transaction_id,
        case.requester_identity_transaction_id,
    )
    capsule = store.pinned_observed_post(context.run_id) if case.source_worker_run_id else None
    if case.source_worker_run_id and (
        capsule is None or capsule.source_worker_id != case.source_worker_run_id
        or capsule.source_call_id != case.source_transaction_id
        or capsule.source_sha256 != case.source_sha256
        or capsule.b_context_id != case.requester_context_id
        or capsule.b_object_id != case.requester_object_id
        or capsule.b_object_pointer != case.object_pointer
        or set(capsule.b_records) != {
            case.source_b_pre_id, case.source_b_post_id, case.source_b_final_id,
            *([case.source_b_restore_id] if case.source_b_restore_id else []),
        }
    ):
        raise ValueError("missing, expired or mismatched private source capsule")
    required = local_required if capsule else (
        case.source_transaction_id, *local_required,
        case.source_b_pre_id, case.source_b_post_id, case.source_b_final_id,
    )
    if any(item not in context.evidence_ids for item in required):
        raise ValueError("case source is not local evidence")
    records = {item: store.get(case.run_id, item) for item in required}
    if capsule:
        records[case.source_transaction_id] = capsule.source_record
        records.update(capsule.b_records)
    if any(record is None for record in records.values()):
        raise ValueError("case source capture missing")
    source = records[case.source_transaction_id]
    restore_source = records[case.owner_restore_transaction_id]
    source_run_id = capsule.source_worker_id if capsule else case.run_id
    source_raw = capsule.raw_body if capsule else store.raw_request_body(
        case.run_id, case.source_transaction_id
    )
    if (
        _digest(source) != case.source_sha256
        or _digest(restore_source) != case.owner_restore_sha256
        or source["request"].get("method") != "POST"
        or source["request"].get("auth_context_id") != case.requester_context_id
        or restore_source["request"].get("method") != "POST"
        or restore_source["request"].get("auth_context_id") != case.owner_context_id
        or source_raw is None
        or store.raw_request_body(case.run_id, case.owner_restore_transaction_id) is None
        or not 200 <= (source.get("response") or {}).get("status", 0) < 300
        or not 200 <= (restore_source.get("response") or {}).get("status", 0) < 300
    ):
        raise ValueError("source or owner restoration request is not exact observed POST")
    if alias_mode:
        try:
            source_document = json.loads(source_raw)
            restore_document = json.loads(
                store.raw_request_body(case.run_id, case.owner_restore_transaction_id)
            )
            owner_before = _state(records[case.owner_read_transaction_id])
        except (TypeError, ValueError, UnicodeError):
            raise ValueError("alias source or restore body is not complete JSON") from None
        if (
            source["request"].get("url") != case.requester_object_url
            or restore_source["request"].get("url")
            != origin + "/api/accounts/" + quote(case.owner_object_id, safe="")
            or source_document != {"nickname": case.unique_test_value}
            or not isinstance(owner_before, dict)
            or not isinstance(owner_before.get("nickname"), str)
            or restore_document != {"nickname": owner_before["nickname"]}
        ):
            raise ValueError("alias source or owner restore differs from reviewed account")
    local_records = (records[item] for item in local_required) if capsule else records.values()
    for record in local_records:
        if not attested_capture(store, auth, case.run_id, record):
            raise ValueError("prepared request, auth snapshot or proxy ingress unverified")
    for tx_id, expected, context_id in (
        (case.owner_identity_transaction_id, case.owner_principal_id, case.owner_context_id),
        (
            case.requester_identity_transaction_id,
            case.requester_principal_id,
            case.requester_context_id,
        ),
    ):
        identity = records[tx_id]
        if (
            identity["request"].get("method") != "GET"
            or identity["request"].get("auth_context_id") != context_id
            or (alias_mode and identity["request"].get("url") != origin + "/api/users/me")
            or resolve_pointer(_state(identity), case.identity_pointer) != expected
        ):
            raise ValueError("fresh normal identity differs from trusted account roster")
    order = list(capsule.b_order) if capsule else store.ids(case.run_id)
    if not (
        order.index(case.source_b_pre_id)
        < order.index(case.source_transaction_id)
        < order.index(case.source_b_post_id)
        <= order.index(case.source_b_final_id)
    ):
        raise ValueError("source B state observations are not ordered around the POST")
    own_read = records[case.requester_read_transaction_id]
    own_url = own_read["request"].get("url")
    if (
        own_read["request"].get("method") != "GET"
        or own_read["request"].get("auth_context_id") != case.requester_context_id
        or not own_url
        or str(resolve_pointer(_state(own_read), case.object_pointer))
        != case.requester_object_id
        or own_url != case.requester_object_url
        or (capsule and capsule.b_object_url != case.requester_object_url)
    ):
        raise ValueError("requester own-object read is not bound to trusted B identity")
    for tx_id in (case.source_b_pre_id, case.source_b_post_id, case.source_b_final_id):
        record = records[tx_id]
        request = record["request"]
        if (
            request.get("method") != "GET"
            or request.get("auth_context_id") != case.requester_context_id
            or request.get("url") != case.requester_object_url
            or str(resolve_pointer(_state(record), case.object_pointer))
            != case.requester_object_id
        ):
            raise ValueError("source B state read is not the exact own-object GET")
    b_pre = _state(records[case.source_b_pre_id])
    b_post = _state(records[case.source_b_post_id])
    b_final = _state(records[case.source_b_final_id])
    if alias_mode and _state(own_read) != b_final:
        raise ValueError("current B baseline differs from restored source state")
    if alias_mode and b_pre == b_post:
        raise ValueError("alias source POST did not change B before restoration")
    if b_pre != b_post:
        if (
            not case.source_may_change
            or
            not case.source_b_restore_id
            or (not capsule and case.source_b_restore_id not in context.evidence_ids)
            or not case.source_b_expected_final_sha256
            or _digest(b_final) != case.source_b_expected_final_sha256
        ):
            raise ValueError("source POST changed B state without verified restoration")
        if alias_mode:
            if not _alias_state_transition(
                b_pre, b_post, b_final, case.requester_object_id,
                case.unique_test_value,
            ):
                raise ValueError("B alias change or full restoration unverified")
        else:
            if _without_reviewed_metadata(
                b_final, (case.version_pointer, case.audit_pointer)
            ) != _without_reviewed_metadata(
                b_pre, (case.version_pointer, case.audit_pointer)
            ):
                raise ValueError("source POST changed B state without verified restoration")
            version_hashes = tuple(
                _digest(resolve_pointer(state, case.version_pointer))
                for state in (b_pre, b_post, b_final)
            )
            audit_hashes = tuple(
                _digest(resolve_pointer(state, case.audit_pointer))
                for state in (b_pre, b_post, b_final)
            )
            if (
                case.source_b_reviewed_version_hashes != version_hashes
                or case.source_b_reviewed_audit_hashes != audit_hashes
                or len(set(version_hashes)) != 3
                or len(set(audit_hashes)) != 3
            ):
                raise ValueError("B version and audit deltas lack exact operator review")
        b_restore = (capsule.b_records.get(case.source_b_restore_id) if capsule else
                     store.get(case.run_id, case.source_b_restore_id))
        source_receipt = gate.receipts(source_run_id, case.source_transaction_id)[0]
        b_restore_issued = gate.grant_issued_at(source_run_id, case.source_b_restore_id)
        b_restore_grant = gate.grant_for(source_run_id, case.source_b_restore_id)
        b_restore_raw = (
            None if capsule else store.raw_request_body(case.run_id, case.source_b_restore_id)
        )
        if (
            b_restore is None
            or (not capsule and not attested_capture(store, auth, case.run_id, b_restore))
            or b_restore["request"].get("method") != "POST"
            or b_restore["request"].get("auth_context_id") != case.requester_context_id
            or b_restore["response"].get("status") not in range(200, 300)
            or b_restore_grant is None
            or b_restore_grant.purpose != "requester_restore"
            or b_restore_grant.source_transaction_id != case.source_transaction_id
            or b_restore_grant.source_sha256 != source["execution"].get(
                "prepared_request_sha256"
            )
            or b_restore_grant.candidate_id != case.case_id
            or b_restore_grant.auth_context_id != case.requester_context_id
            or b_restore_grant.principal_id != case.requester_principal_id
            or b_restore_grant.auth_snapshot_id != b_restore["execution"].get("auth_snapshot_id")
            or b_restore_grant.url != b_restore["request"].get("url")
            or b_restore_grant.request_sha256 != b_restore["execution"].get(
                "prepared_request_sha256"
            )
            or b_restore_grant.body_sha256 != (
                capsule.b_restore_body_sha256 if capsule else
                hashlib.sha256(b_restore_raw).hexdigest() if b_restore_raw is not None else ""
            )
            or gate.receipts(source_run_id, case.source_b_restore_id)[0] is None
            or gate.receipts(source_run_id, case.source_b_restore_id)[1] is None
            or source_receipt is None
            or not b_restore_issued
            or b_restore_issued > source_receipt[2]
            or not (
                order.index(case.source_b_post_id)
                < order.index(case.source_b_restore_id)
                < order.index(case.source_b_final_id)
            )
        ):
            raise ValueError("source B restoration request unverified")
    elif b_final != b_pre:
        raise ValueError("source B final state differs")
    source_grant = gate.grant_for(source_run_id, case.source_transaction_id)
    if (
        source_grant is None
        or source_grant.purpose != "source"
        or source_grant.candidate_id != case.case_id
        or source_grant.auth_context_id != case.requester_context_id
        or source_grant.principal_id != case.requester_principal_id
        or source_grant.source_side_effect_free == case.source_may_change
        or gate.receipts(source_run_id, case.source_transaction_id)[0] is None
        or gate.receipts(source_run_id, case.source_transaction_id)[1] is None
        or (capsule and gate.receipts(source_run_id, case.source_transaction_id)
            != capsule.source_receipts)
        or (case.source_may_change and (
            not case.source_b_restore_id
            or source_grant.required_restore_call_id != case.source_b_restore_id
            or gate.grant_issued_at(source_run_id, case.source_b_restore_id)
            > gate.receipts(source_run_id, case.source_transaction_id)[0][2]
        ))
    ):
        raise ValueError("source POST lacks exact proxy ingress receipt")
    mutation = dict(case.mutation)
    mutation.update(
        base_transaction_id=case.source_transaction_id,
        auth_context_id=case.requester_context_id,
        original_value=case.requester_object_id,
        replacement=case.owner_object_id,
    )
    cross = _replay(
        source, mutation, source_raw
    )
    if cross["tool"] != "http_send":
        raise ValueError("observed source must be a POST write")
    expected_case_id = observed_post_candidate_id(
        source["request"]["url"], case.source_transaction_id,
        source["execution"]["prepared_request_sha256"],
        cross["mutation"]["location"],
        json.dumps(cross["mutation"]["selector"], sort_keys=True),
        case.requester_object_id,
    )
    if case.case_id != expected_case_id:
        raise ValueError("selected candidate is not this exact source and selector")
    if alias_mode and cross["mutation"] != {
        "location": "path", "selector": {"path_index": 2},
    }:
        raise ValueError("alias mode requires only the account path identifier")
    cross_args = cross["arguments"]
    if (
        case.unique_test_value not in cross_args["body"]
        or cross_args["body"].count(case.unique_test_value) != 1
    ):
        raise ValueError("isolated unique test value absent from the observed source")
    _prove_cross_wire_differential(
        source, source_raw, cross_args, cross["mutation"],
        str(case.requester_object_id), str(case.owner_object_id), auth,
    )
    restore_args = _saved_call(
        restore_source,
        case.owner_context_id,
        store.raw_request_body(case.run_id, case.owner_restore_transaction_id),
    )
    for purpose, call_id, args, expected_principal in (
        ("cross", case.cross_call_id, cross_args, case.requester_principal_id),
        ("owner_restore", case.restore_call_id, restore_args, case.owner_principal_id),
    ):
        grant = gate.grant_for(case.run_id, call_id)
        if require_derived_grants and (
            grant is None
            or grant.purpose != purpose
            or grant.source_transaction_id != case.source_transaction_id
            or grant.source_sha256 != case.source_sha256
            or grant.candidate_id != case.case_id
            or grant.auth_context_id != args["auth_context_id"]
            or grant.principal_id != expected_principal
            or grant.auth_snapshot_id != auth.snapshot_id(args["auth_context_id"], args["url"])
            or grant.url != args["url"]
            or grant.body_sha256 != hashlib.sha256(args["body"].encode()).hexdigest()
        ):
            raise ValueError("cross or owner restoration exact grant missing")
    return cross_args, restore_args, records


def bola_observed_post_case_tool(
    registry: ObservedPostRegistry,
    store: TransactionStore,
    auth: AuthContextStore,
    limits: ToolLimits,
    guard: PolicyGuard,
    gate: BolaPostGate,
    *,
    transport: httpx.BaseTransport | None = None,
    proxy: ProxySource | None = None,
) -> ToolSpec:
    """Create a private runner; operator cases and grants never become model arguments."""
    by_id = registry.cases
    read_tool, send_tool, *_ = http_tools(
        store,
        limits,
        auth_store=auth,
        transport=transport,
        proxy=proxy,
        bola_post_gate=gate,
    )

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        if set(args) != {"case_id"}:
            return ToolOutput('{"status":"REVIEW","reason":"case_unavailable"}', is_error=True)
        case = by_id.get(args.get("case_id"))
        if case is None and registry.case_reviewer is not None:
            selected = registry.selected_candidate(context.run_id)
            capsule = store.pinned_observed_post(context.run_id)
            if selected and selected == args.get("case_id") and capsule is not None:
                review = ObservedPostCaseReview(
                    selected, context.run_id, context.evidence_ids, capsule, store, auth
                )
                try:
                    proposed = registry.case_reviewer(review)
                    if (
                        proposed is not None and proposed.case_id == selected
                        and proposed.run_id == context.run_id
                        and proposed.source_worker_run_id == capsule.source_worker_id
                        and proposed.source_transaction_id == capsule.source_call_id
                        and proposed.source_sha256 == capsule.source_sha256
                    ):
                        _preflight(
                            proposed, context, store, auth, gate,
                            require_derived_grants=False,
                            trusted_audit_available=registry.trusted_audit_available,
                        )
                        registry.register(proposed)
                        case = proposed
                except (
                    AttributeError, KeyError, PointerError, TypeError, ValueError,
                    UnicodeError,
                ):
                    pass
        if case is None:
            capsule = store.pinned_observed_post(context.run_id)
            manual = False
            if capsule is not None:
                try:
                    pre_id, post_id = capsule.b_order[0], capsule.b_order[2]
                    manual = _state(capsule.b_records[pre_id]) != _state(
                        capsule.b_records[post_id]
                    )
                except (AttributeError, KeyError, TypeError, ValueError):
                    manual = True
            missing = (
                [
                    "preauthorized source POST and proxy/auth receipts",
                    "complete B pre/post/final state and restoration evidence",
                ] if capsule is None else [
                    "trusted A/B account roster and fresh identity responses",
                    "complete owner and nondelegation policy evidence",
                    "observed A inverse POST and full state/version/audit baseline",
                    "isolated unique test value or trusted server audit binding",
                ]
            )
            return ToolOutput(json.dumps({
                "status": "REVIEW",
                "reason": (
                    "source_provenance_unavailable" if capsule is None
                    else "case_evidence_review_unavailable"
                ),
                "missing_evidence": missing,
                "manual_recovery_required": manual,
            }), is_error=True)
        try:
            cross_args, restore_args, sources = _preflight(
                case, context, store, auth, gate, require_derived_grants=False,
                trusted_audit_available=registry.trusted_audit_available,
            )
            owner_args = _saved_call(sources[case.owner_read_transaction_id], case.owner_context_id)
            own_args = _saved_call(
                sources[case.requester_read_transaction_id], case.requester_context_id
            )
            owner_identity_args = _saved_call(
                sources[case.owner_identity_transaction_id], case.owner_context_id
            )
            requester_identity_args = _saved_call(
                sources[case.requester_identity_transaction_id], case.requester_context_id
            )
        except (AttributeError, KeyError, PointerError, TypeError, ValueError, UnicodeError):
            return ToolOutput(json.dumps({
                "status": "REVIEW", "reason": "preflight_unverified",
                "manual_recovery_required": case.source_may_change,
            }))
        ids: list[str] = []
        problems: list[str] = []

        def collect(
            label: str, tool: ToolSpec, call_args: dict[str, Any], call_id: str
        ) -> dict | None:
            if not guard.check(tool, call_args, worker_run_id=context.run_id).allowed:
                problems.append(label + ":policy_denied")
                return None
            output = tool.handler(
                call_args,
                ToolContext(context.run_id, call_id, context.evidence_ids, context.timeout_s),
            )
            ids.append(call_id)
            if output.is_error:
                problems.append(label + ":http_error")
            return store.get(context.run_id, call_id)

        owner = collect("owner_pre", read_tool, owner_args, context.call_id + "-owner-pre")
        own = collect("requester_own", read_tool, own_args, context.call_id + "-requester-own")
        try:
            owner_state = _state(owner)
            own_state = _state(own)
            if case.state_evidence_mode == "alias_nickname":
                if (
                    not isinstance(owner_state, dict)
                    or not isinstance(own_state, dict)
                    or not isinstance(owner_state.get("nickname"), str)
                    or not isinstance(own_state.get("nickname"), str)
                    or "version" in owner_state or "audit" in owner_state
                    or "version" in own_state or "audit" in own_state
                    or owner_state != _state(sources[case.owner_read_transaction_id])
                    or _digest(owner_state) != case.expected_final_sha256
                    or own_state != _state(sources[case.requester_read_transaction_id])
                ):
                    raise ValueError("fresh alias baselines differ from reviewed state")
            else:
                resolve_pointer(owner_state, case.version_pointer)
                resolve_pointer(owner_state, case.audit_pointer)
            if (
                str(resolve_pointer(owner_state, case.object_pointer)) != case.owner_object_id
                or str(resolve_pointer(own_state, case.object_pointer)) != case.requester_object_id
                or case.unique_test_value in json.dumps(owner_state, ensure_ascii=False)
            ):
                raise ValueError("object identity mismatch")
        except (AttributeError, KeyError, PointerError, TypeError, ValueError):
            return ToolOutput(
                json.dumps({"status": "REVIEW", "reason": "baseline_unverified", "ids": ids})
            )
        if gate.grant_for(context.run_id, case.cross_call_id) is None:
            reviewer = registry.grant_reviewer
            if reviewer is None:
                return ToolOutput(json.dumps({
                    "status": "REVIEW", "reason": "cross_approval_missing", "ids": ids,
                }))
            preview = CrossPostPreview(
                case, ids[0], ids[1], owner_state, own_state, cross_args, restore_args
            )
            try:
                approved = reviewer(preview)
                if approved is None:
                    raise ValueError("operator declined cross write")
                gate.grant_cross_pair(*approved)
            except (TypeError, ValueError):
                return ToolOutput(json.dumps({
                    "status": "REVIEW", "reason": "cross_approval_missing", "ids": ids,
                }))
        try:
            _preflight(
                case, context, store, auth, gate,
                trusted_audit_available=registry.trusted_audit_available,
            )
            if gate.grant_issued_at(context.run_id, case.cross_call_id) < (
                owner["execution"]["sent_at"]
            ) or gate.grant_issued_at(context.run_id, case.restore_call_id) < (
                owner["execution"]["sent_at"]
            ):
                raise ValueError("write approvals predate owner prestate")
        except (AttributeError, KeyError, PointerError, TypeError, ValueError):
            return ToolOutput(json.dumps({
                "status": "REVIEW", "reason": "cross_approval_unverified", "ids": ids,
            }))
        # Reserve both legacy policy approvals before any cross-account write.
        if not guard.check(
            send_tool, restore_args, worker_run_id=context.run_id,
        ).allowed:
            return ToolOutput(
                json.dumps({"status": "REVIEW", "reason": "restore_not_approved", "ids": ids})
            )
        if not guard.check(
            send_tool, cross_args, worker_run_id=context.run_id,
        ).allowed:
            return ToolOutput(
                json.dumps({"status": "REVIEW", "reason": "cross_not_approved", "ids": ids})
            )
        cross = send_tool.handler(
            cross_args,
            ToolContext(
                context.run_id, case.cross_call_id, context.evidence_ids, context.timeout_s
            ),
        )
        ids.append(case.cross_call_id)
        if cross.is_error:
            problems.append("cross:dispatch_uncertain")
        post = collect("owner_post", read_tool, owner_args, context.call_id + "-owner-post")
        try:
            post_state = _state(post)
            changed = post_state != owner_state
        except (AttributeError, KeyError, TypeError, ValueError):
            changed = True
            problems.append("owner_post:state_uncertain")
        restored = None
        if changed or cross.is_error:
            restored = send_tool.handler(
                restore_args,
                ToolContext(
                    context.run_id, case.restore_call_id, context.evidence_ids, context.timeout_s
                ),
            )
            ids.append(case.restore_call_id)
            if restored.is_error:
                problems.append("owner_restore:dispatch_uncertain")
        final = collect("owner_final", read_tool, owner_args, context.call_id + "-owner-final")
        collect(
            "owner_identity_post", read_tool, owner_identity_args,
            context.call_id + "-owner-identity-post",
        )
        collect(
            "requester_identity_post", read_tool, requester_identity_args,
            context.call_id + "-requester-identity-post",
        )
        try:
            final_state = _state(final)
            final_confirmed = _digest(final_state) == case.expected_final_sha256
        except (AttributeError, KeyError, TypeError, ValueError):
            final_confirmed = False
        if not final_confirmed:
            problems.append("manual_recovery_required")
        manual_recovery_required = (
            not final_confirmed or cross.is_error
            or (restored is not None and restored.is_error)
        )
        if manual_recovery_required and "manual_recovery_required" not in problems:
            problems.append("manual_recovery_required")
        registry.record(context.run_id, case.case_id, ids)
        finding = registry.verify(
            case.case_id, ids,
            ToolContext(
                context.run_id, context.call_id + "-verify",
                frozenset((*context.evidence_ids, *ids)), context.timeout_s,
            ),
            store, auth, gate, source_transaction_id=case.source_transaction_id,
        )
        return ToolOutput(
            json.dumps(
                {
                    "status": finding.verdict.value,
                    "case_id": case.case_id,
                    "source_transaction_id": case.source_transaction_id,
                    "source_worker_run_id": case.source_worker_run_id or case.run_id,
                    "source_request_sha256": sources[case.source_transaction_id][
                        "execution"
                    ]["prepared_request_sha256"],
                    "source_url": sources[case.source_transaction_id]["request"]["url"],
                    "transaction_ids": ids,
                    "final_state_confirmed": final_confirmed,
                    "problems": problems,
                    "manual_recovery_required": manual_recovery_required,
                    "reason_code": finding.reason_code,
                }
            ),
            findings=(finding,),
        )

    return ToolSpec(
        "bola_observed_post_case",
        "Run one operator-bound observed POST case through exact grants "
        "and final owner state check.",
        {
            "type": "object",
            "properties": {"case_id": {"type": "string", "minLength": 1}},
            "required": ["case_id"],
            "additionalProperties": False,
        },
        handler,
        timeout_s=180,
    )
