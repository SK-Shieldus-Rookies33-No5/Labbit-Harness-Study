"""Pre-dispatch, case-scoped authorization for an attested BOLA read sequence."""

from __future__ import annotations

from dataclasses import dataclass
from threading import RLock
from typing import TYPE_CHECKING, Any

from base_harness.bola_post_gate import (
    _connection_hides_application_header,
    prepared_request_digest,
)
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.transactions import TransactionStore

if TYPE_CHECKING:
    from base_harness.tools.builtin.bola.family_receipts import (
        BolaFamilyClaim,
        BolaFamilyReceipt,
        BolaFamilyReceiptRegistry,
    )
    from base_harness.tools.builtin.bola.list_receipts import BolaListReceiptRegistry


def _is_family_claim(claim: Any) -> bool:
    # Import only after the built-in tool package has finished initializing.
    from base_harness.tools.builtin.bola.family_receipts import BolaFamilyClaim

    return isinstance(claim, BolaFamilyClaim)


@dataclass(frozen=True, slots=True)
class ReadDispatch:
    worker_run_id: str
    call_id: str
    step: int
    url: str
    auth_context_id: str
    auth_snapshot_id: str


class BolaReadGate:
    """A claimed case permits exactly owner, requester own, then cross GET.

    A worker is armed before its first object request. Tool requests reserve a
    step, and a proxy request must match that reservation. Neither path can
    spend an approved call on a rejected prepared request.
    """

    def __init__(
        self, store: TransactionStore, auth_store: AuthContextStore,
        receipt_registry: BolaListReceiptRegistry,
        *, family_receipts: BolaFamilyReceiptRegistry | None = None,
    ) -> None:
        self._store = store
        self._auth = auth_store
        self._receipts = receipt_registry
        self._family_receipts = family_receipts
        self._lock = RLock()
        self._claims: dict[str, Any] = {}
        self._pending: dict[tuple[str, str], ReadDispatch] = {}
        self._authorized: dict[tuple[str, str], ReadDispatch] = {}
        self._proxy_sent: set[tuple[str, str]] = set()
        self._proxy_reserved: set[tuple[str, str]] = set()
        self._prepared: dict[tuple[str, str], str] = {}
        self._dispatched: dict[str, list[str]] = {}

    def arm(self, worker_run_id: str, claim: Any) -> None:
        if _is_family_claim(claim):
            valid = self._valid_family_claim(worker_run_id, claim)
        else:
            valid = self._valid_account_claim(worker_run_id, claim)
        if not valid:
            raise ValueError("complete claimed read case required")
        with self._lock:
            if worker_run_id in self._claims:
                raise ValueError("read case already armed")
            self._claims[worker_run_id] = claim
            self._dispatched[worker_run_id] = []

    def _valid_account_claim(self, worker_run_id: str, claim: Any) -> bool:
        return bool(
            worker_run_id
            and self._receipts.validate_claim(claim)
            and self._receipts.claim_for(worker_run_id) == claim
            and dict(claim.approved_calls) == {
                claim.owner_url: 2, claim.requester_url: 1,
            }
            and len(getattr(claim, "approved_grants", ())) == 2
            and all(len(item) == 4 for item in claim.approved_grants)
            and tuple(item[:3] for item in claim.approved_grants) == (
                (claim.owner_url, "GET", 2),
                (claim.requester_url, "GET", 1),
            )
            and claim.approved_grants[0][3] == claim.approval_id
            and bool(claim.approved_grants[1][3])
            and claim.approved_grants[1][3] != claim.approval_id
            and all((
                claim.run_id, claim.candidate_id, claim.intent_id, claim.approval_id,
                claim.owner_url, claim.requester_url, claim.owner_receipt_id,
                claim.requester_receipt_id, claim.owner_context_id,
                claim.requester_context_id, claim.owner_snapshot_id,
                claim.requester_snapshot_id,
            ))
        )

    def _valid_family_claim(self, worker_run_id: str, claim: BolaFamilyClaim) -> bool:
        registry = self._family_receipts
        if registry is None or not worker_run_id:
            return False
        if not registry.validate_claim(claim) or registry.claim_for(worker_run_id) != claim:
            return False
        owner = registry.receipt(claim.owner_receipt_id)
        requester = registry.receipt(claim.requester_receipt_id)
        source = registry.source_for_candidate(claim.run_id, claim.candidate_id)
        if owner is None or requester is None or source is None:
            return False
        expected = (
            (claim.owner_url, "GET", 2),
            (claim.requester_url, "GET", 1),
        )
        return bool(
            claim.family != "accounts"
            and claim.route_template.count("{object}") == 1
            and claim.route_template.replace("{object}", claim.owner_object_id)
            == claim.owner_url
            and claim.route_template.replace("{object}", claim.requester_object_id)
            == claim.requester_url
            and claim.owner_url != claim.requester_url
            and len(claim.approved_grants) == 2
            and all(len(item) == 4 for item in claim.approved_grants)
            and tuple(item[:3] for item in claim.approved_grants) == expected
            and bool(claim.approved_grants[0][3])
            and bool(claim.approved_grants[1][3])
            and claim.approved_grants[0][3] != claim.approved_grants[1][3]
            and owner.claimed_intent_id == claim.intent_id
            and requester.claimed_intent_id == claim.intent_id
            and owner.family == requester.family == claim.family == source.family
            and owner.candidate_id == requester.candidate_id == claim.candidate_id
            and owner.route_template == requester.route_template == claim.route_template
            and owner.reviewed_read_ref == requester.reviewed_read_ref
            == source.reviewed_read_ref
            and owner.source_sha256 == requester.source_sha256 == source.source_sha256
            and owner.detail_url == claim.owner_url
            and requester.detail_url == claim.requester_url
            and owner.object_id == claim.owner_object_id
            and requester.object_id == claim.requester_object_id
            and owner.auth_context_id == claim.owner_context_id
            and requester.auth_context_id == claim.requester_context_id
            and owner.auth_snapshot_id == claim.owner_snapshot_id
            and requester.auth_snapshot_id == claim.requester_snapshot_id
            and owner.source_worker_id != requester.source_worker_id
            and owner.account_id != requester.account_id
            and owner.observed_uuid != requester.observed_uuid
            and owner.detail_id_pointer == requester.detail_id_pointer
        )

    def claim_for(self, worker_run_id: str) -> Any | None:
        return self._claims.get(worker_run_id)

    def valid_claim(self, worker_run_id: str) -> bool:
        claim = self.claim_for(worker_run_id)
        if claim is None:
            return False
        if _is_family_claim(claim):
            return self._valid_family_claim(worker_run_id, claim)
        return self._valid_account_claim(worker_run_id, claim)

    def family_receipts_for(
        self, worker_run_id: str,
    ) -> tuple[BolaFamilyReceipt, BolaFamilyReceipt] | None:
        claim = self.claim_for(worker_run_id)
        if not _is_family_claim(claim) or not self.valid_claim(worker_run_id):
            return None
        registry = self._family_receipts
        if registry is None:
            return None
        owner = registry.receipt(claim.owner_receipt_id)
        requester = registry.receipt(claim.requester_receipt_id)
        if owner is None or requester is None:
            return None
        return owner, requester

    def check_tool(
        self, worker_run_id: str, call_id: str, method: str, url: str,
        auth_context_id: str, auth_snapshot_id: str,
        *, allow_reserved: bool = False,
    ) -> bool:
        with self._lock:
            claim = self._claims.get(worker_run_id)
            if claim is None:
                return True
            if not self.valid_claim(worker_run_id):
                return False
            key = (worker_run_id, call_id)
            if allow_reserved and key in self._pending:
                reserved = self._pending[key]
                if not (
                    method == "GET" and url == reserved.url
                    and auth_context_id == reserved.auth_context_id
                    and auth_snapshot_id == reserved.auth_snapshot_id
                ):
                    return False
                try:
                    return self._auth.snapshot_id(auth_context_id, url) == auth_snapshot_id
                except AuthContextError:
                    return False
            completed = self._dispatched[worker_run_id]
            step = len(completed)
            if step >= 3 or key in self._pending:
                return False
            expected_url = (claim.owner_url, claim.requester_url, claim.owner_url)[step]
            expected_context = (
                claim.owner_context_id, claim.requester_context_id,
                claim.requester_context_id,
            )[step]
            expected_snapshot = (
                claim.owner_snapshot_id, claim.requester_snapshot_id,
                claim.requester_snapshot_id,
            )[step]
            if (method != "GET" or url != expected_url
                or auth_context_id != expected_context
                or auth_snapshot_id != expected_snapshot
                or any(key[0] == worker_run_id for key in self._pending)):
                return False
            try:
                if self._auth.snapshot_id(auth_context_id, url) != expected_snapshot:
                    return False
            except AuthContextError:
                return False
            if step and not self._prior_succeeded(worker_run_id, completed[-1]):
                return False
            self._pending[(worker_run_id, call_id)] = ReadDispatch(
                worker_run_id, call_id, step, url, auth_context_id, auth_snapshot_id,
            )
            return True

    def preflight(self, worker_run_id: str, call_id: str, method: str, url: str,
                  auth_context_id: str) -> bool:
        if worker_run_id not in self._claims:
            return True
        try:
            snapshot = self._auth.snapshot_id(auth_context_id, url)
        except AuthContextError:
            return False
        return self.check_tool(
            worker_run_id, call_id, method, url, auth_context_id, snapshot,
        )

    def bind_prepared(self, worker_run_id: str, call_id: str, digest: str) -> None:
        with self._lock:
            key = (worker_run_id, call_id)
            if key in self._pending:
                self._prepared[key] = digest

    def check_proxy(
        self, worker_run_id: str, call_id: str, method: str, url: str,
        headers: tuple[tuple[str, str], ...] = (), body: bytes = b"",
        *, reserve: bool = False,
    ) -> bool:
        with self._lock:
            if worker_run_id not in self._claims:
                return True
            key = (worker_run_id, call_id)
            reservation = self._pending.get(key)
            allowed = bool(
                self.valid_claim(worker_run_id)
                and reservation and method == "GET" and url == reservation.url
                and key not in self._proxy_reserved
                and (not reserve or not _connection_hides_application_header(headers))
                and (not reserve or (
                    key in self._prepared
                    and self._prepared[key] == prepared_request_digest(method, url, headers, body)
                ))
            )
            if allowed and reserve:
                self._proxy_reserved.add(key)
            return allowed

    def release_proxy_before_send(self, worker_run_id: str, call_id: str) -> None:
        """Release a reservation only while no request bytes could have reached upstream."""
        with self._lock:
            key = (worker_run_id, call_id)
            if key not in self._proxy_sent:
                self._proxy_reserved.discard(key)

    def was_dispatched(self, worker_run_id: str, call_id: str) -> bool:
        with self._lock:
            return call_id in self._dispatched.get(worker_run_id, ())

    def dispatched(self, worker_run_id: str, call_id: str) -> None:
        """Charge the approved step only at the transport dispatch boundary."""
        with self._lock:
            reservation = self._pending.pop((worker_run_id, call_id), None)
            if reservation is None:
                return
            completed = self._dispatched[worker_run_id]
            if len(completed) != reservation.step:
                raise ValueError("read dispatch order changed")
            completed.append(call_id)
            self._authorized[(worker_run_id, call_id)] = reservation

    def proxy_dispatched(self, worker_run_id: str, call_id: str) -> None:
        with self._lock:
            key = (worker_run_id, call_id)
            if key in self._proxy_reserved:
                self._proxy_sent.add(key)
                # The proxy has already sent the request upstream. Charge the
                # step now: the tool may time out before receiving its reply.
                self.dispatched(worker_run_id, call_id)

    def proxy_attested(self, worker_run_id: str, call_id: str) -> bool:
        with self._lock:
            return (worker_run_id, call_id) in self._proxy_sent

    def cancel(self, worker_run_id: str, call_id: str) -> None:
        with self._lock:
            if (worker_run_id, call_id) not in self._proxy_sent:
                self._pending.pop((worker_run_id, call_id), None)
                self._prepared.pop((worker_run_id, call_id), None)

    def dispatched_ids(self, worker_run_id: str) -> tuple[str, ...]:
        with self._lock:
            return tuple(self._dispatched.get(worker_run_id, ()))

    def _prior_succeeded(self, worker_run_id: str, call_id: str) -> bool:
        record = self._store.get(worker_run_id, call_id)
        if not isinstance(record, dict):
            return False
        response = record.get("response")
        execution = record.get("execution") or {}
        body = response.get("body") if isinstance(response, dict) else None
        return bool(
            isinstance(response, dict) and response.get("status") == 200
            and isinstance(body, dict) and body.get("state") == "captured"
            and body.get("truncated") is False and execution.get("error") is None
            and execution.get("timeout") is False
        )
