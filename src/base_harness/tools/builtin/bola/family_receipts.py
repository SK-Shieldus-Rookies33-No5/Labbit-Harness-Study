"""Private receipts for a reviewed, observed non-account GET object family.

The receipts prove request and object-ID lineage under two credentials. They do
not prove ownership, nondelegation, or that a GET is free of side effects.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections.abc import Callable
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from secrets import token_urlsafe
from threading import RLock
from typing import Any
from urllib.parse import urlsplit

from base_harness.tools.auth import AuthContextStore, canonical_http_origin
from base_harness.tools.transactions import PointerError, TransactionStore, resolve_pointer

from .list_receipts import _attested, _captured, _digest, _unique_object

_SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z", re.ASCII)
_SAFE_FAMILY = re.compile(r"[a-z][a-z0-9_-]{0,63}\Z", re.ASCII)
_TTL = timedelta(minutes=5)
_MAX_ITEMS = 20
_MAX_RUN_RECEIPTS = 32


@dataclass(frozen=True, slots=True)
class BolaFamilySourceReview:
    """Exact saved normal GET captures supplied to the out-of-model reviewer."""

    run_id: str
    worker_run_id: str
    candidate_id: str
    family: str
    account_id: str
    auth_context_id: str
    auth_snapshot_id: str
    list_transaction_id: str
    detail_transaction_id: str
    list_url: str
    detail_url: str
    object_id: str
    list_sha256: str
    detail_sha256: str
    source_spec_sha256: str


@dataclass(frozen=True, slots=True)
class BolaFamilySource:
    candidate_id: str
    family: str
    list_url: str
    route_template: str
    list_pointer: str
    list_id_pointer: str
    detail_id_pointer: str
    reviewed_read_ref: str
    source_sha256: str
    review: BolaFamilySourceReview | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class BolaFamilyReceipt:
    receipt_id: str
    run_id: str
    candidate_id: str
    family: str
    method: str
    account_id: str
    source_worker_id: str
    source_intent_id: str
    identity_transaction_id: str
    list_transaction_id: str
    detail_transaction_id: str
    observed_uuid: str
    auth_context_id: str
    auth_snapshot_id: str
    list_url: str
    detail_url: str
    route_template: str
    list_pointer: str
    list_id_pointer: str
    detail_id_pointer: str
    reviewed_read_ref: str
    object_id: str
    list_sha256: str
    detail_sha256: str
    list_response_sha256: str
    detail_response_sha256: str
    source_sha256: str
    source_capture_sha256: str
    expires_at: datetime
    claimed_intent_id: str = ""


@dataclass(frozen=True, slots=True)
class BolaFamilyReadyPair:
    """Private, secret-free reference to two compatible normal GET receipts."""

    owner_receipt_id: str
    requester_receipt_id: str
    owner_url: str
    requester_url: str
    family: str
    route_template: str
    reviewed_read_ref: str


@dataclass(frozen=True, slots=True)
class BolaFamilyClaim:
    run_id: str
    candidate_id: str
    family: str
    intent_id: str
    owner_receipt_id: str
    requester_receipt_id: str
    owner_url: str
    requester_url: str
    owner_context_id: str
    requester_context_id: str
    owner_snapshot_id: str
    requester_snapshot_id: str
    owner_object_id: str
    requester_object_id: str
    route_template: str
    approved_grants: tuple[tuple[str, str, int, str], ...]


def _json_capture(record: dict[str, Any], url: str, context_id: str) -> Any:
    text = _captured(record, "GET", url, context_id)
    request = record.get("request") or {}
    response = record.get("response") or {}
    content_types = [
        header.get("value", "").split(";", 1)[0].strip().lower()
        for header in response.get("headers") or []
        if isinstance(header, dict) and header.get("name", "").lower() == "content-type"
    ]
    if content_types != ["application/json"] or request.get("body") != {
        "state": "not_applicable",
        "text": "",
        "truncated": False,
    }:
        raise ValueError("normal GET source requires complete JSON and no request body")
    return json.loads(text, object_pairs_hook=_unique_object)


def _source(
    candidate_id: str,
    family: str,
    list_url: str,
    route_template: str,
    list_pointer: str,
    list_id_pointer: str,
    detail_id_pointer: str,
    reviewed_read_ref: str,
) -> BolaFamilySource:
    if (
        not candidate_id
        or not _SAFE_FAMILY.fullmatch(family)
        or not reviewed_read_ref
        or len(reviewed_read_ref) > 128
        or any(
            not isinstance(pointer, str) or (pointer and not pointer.startswith("/"))
            for pointer in (list_pointer, list_id_pointer, detail_id_pointer)
        )
    ):
        raise ValueError("invalid reviewed family source")
    listing, template = urlsplit(list_url), urlsplit(route_template)
    origin = canonical_http_origin(list_url)
    if (
        list_url != origin + listing.path
        or not listing.path.endswith("/" + family)
        or listing.path.count("/") < 2
        or route_template != list_url + "/{object}" + template.path[len(listing.path) + 9 :]
        or not template.path.startswith(listing.path + "/{object}")
        or template.path.count("{object}") != 1
        or template.query
        or template.fragment
        or template.username
        or template.password
        or canonical_http_origin(route_template) != origin
        or "%" in template.path
        or not list_id_pointer
        or not detail_id_pointer
    ):
        raise ValueError("family route is not derived from exact list URL")
    payload = {
        "candidate_id": candidate_id,
        "family": family,
        "list_url": list_url,
        "route_template": route_template,
        "list_pointer": list_pointer,
        "list_id_pointer": list_id_pointer,
        "detail_id_pointer": detail_id_pointer,
        "reviewed_read_ref": reviewed_read_ref,
    }
    return BolaFamilySource(**payload, source_sha256=_digest(payload))


class BolaFamilyReceiptRegistry:
    """Run-local observed lineage with durable, atomic one-case claim state."""

    def __init__(
        self,
        traffic: TransactionStore,
        auth: AuthContextStore,
        *,
        source_reviewer: Callable[[BolaFamilySourceReview], bool] | None = None,
        db_path: Path | None = None,
    ) -> None:
        self.traffic, self.auth = traffic, auth
        self._reviewer = source_reviewer
        self.db_path = db_path
        self._sources: dict[str, BolaFamilySource] = {}
        self._receipts: dict[str, BolaFamilyReceipt] = {}
        self._claims: dict[tuple[str, str], BolaFamilyClaim] = {}
        self._lock = RLock()
        if db_path is not None:
            db_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with sqlite3.connect(db_path) as db:
                db.execute("PRAGMA journal_mode=DELETE")
                db.execute(
                    "CREATE TABLE IF NOT EXISTS family_receipts (receipt_id TEXT PRIMARY KEY, "
                    "run_id TEXT NOT NULL, candidate_id TEXT NOT NULL, metadata_json TEXT NOT NULL)"
                )
                db.execute(
                    "CREATE TABLE IF NOT EXISTS family_claims (run_id TEXT NOT NULL, "
                    "intent_id TEXT NOT NULL, metadata_json TEXT NOT NULL, "
                    "PRIMARY KEY (run_id, intent_id))"
                )
            db_path.chmod(0o600)

    def bind_source(
        self,
        worker_run_id: str,
        candidate_id: str,
        family: str,
        list_url: str,
        route_template: str,
        *,
        list_pointer: str,
        list_id_pointer: str,
        detail_id_pointer: str,
        reviewed_read_ref: str,
        account_id: str,
        auth_context_id: str,
        list_transaction_id: str,
        detail_transaction_id: str,
    ) -> BolaFamilySource:
        """Review exact, already captured normal GETs; never promote a JS lead."""
        binding = self.traffic.get_worker_binding(worker_run_id)
        if binding is None:
            raise ValueError("family source worker is not bound to a run")
        source = _source(
            candidate_id,
            family,
            list_url,
            route_template,
            list_pointer,
            list_id_pointer,
            detail_id_pointer,
            reviewed_read_ref,
        )
        run_id, _intent_id = binding
        if account_id:
            # Workers name accounts by display alias; reviews hold the private account ID.
            account_id = self.auth.resolve_account_id(
                run_id, canonical_http_origin(list_url), account_id,
            )
        listing = self.traffic.get(worker_run_id, list_transaction_id)
        detail = self.traffic.get(worker_run_id, detail_transaction_id)
        if (
            not account_id
            or not auth_context_id
            or not list_transaction_id
            or not detail_transaction_id
            or list_transaction_id == detail_transaction_id
            or listing is None
            or detail is None
            or self.auth.acquire_account(run_id, canonical_http_origin(list_url), account_id)
            != auth_context_id
        ):
            raise ValueError("normal source must have two bound captured GETs")
        detail_url = (detail.get("request") or {}).get("url")
        if not isinstance(detail_url, str):
            raise ValueError("normal detail source URL missing")
        list_data = _json_capture(listing, list_url, auth_context_id)
        detail_data = _json_capture(detail, detail_url, auth_context_id)
        if any(
            (record.get("execution") or {}).get("capture_provenance") is not None
            or not _attested(self.traffic, self.auth, worker_run_id, record)
            for record in (listing, detail)
        ):
            raise ValueError("normal GET source is not sender or proxy attested")
        object_id = self._list_detail_id(source, list_data, detail_data, detail_url, worker_run_id)
        snapshot = self.auth.snapshot_id(auth_context_id, list_url)
        if (listing.get("execution") or {}).get("auth_snapshot_id") != snapshot or (
            detail.get("execution") or {}
        ).get("auth_snapshot_id") != snapshot:
            raise ValueError("normal source auth snapshot mismatch")
        review = BolaFamilySourceReview(
            run_id,
            worker_run_id,
            candidate_id,
            family,
            account_id,
            auth_context_id,
            snapshot,
            list_transaction_id,
            detail_transaction_id,
            list_url,
            detail_url,
            object_id,
            _digest(listing),
            _digest(detail),
            source.source_sha256,
        )
        if self._reviewer is None or not self._reviewer(review):
            raise ValueError("independent normal GET source review is required")
        source = replace(source, review=review)
        with self._lock:
            if worker_run_id in self._sources:
                raise ValueError("family source already selected for worker")
            self._sources[worker_run_id] = source
        return source

    def _list_detail_id(
        self,
        source: BolaFamilySource,
        list_data: Any,
        detail_data: Any,
        detail_url: str,
        worker_run_id: str,
    ) -> str:
        try:
            items = resolve_pointer(list_data, source.list_pointer)
            object_id = resolve_pointer(detail_data, source.detail_id_pointer)
        except (PointerError, TypeError) as exc:
            raise ValueError("normal object pointer missing") from exc
        if (
            not isinstance(items, list)
            or not 1 <= len(items) <= _MAX_ITEMS
            or not isinstance(object_id, str)
            or not _SAFE_ID.fullmatch(object_id)
            or self.traffic.candidate_contains_run_secret(worker_run_id, object_id) is not False
            or detail_url != source.route_template.replace("{object}", object_id)
        ):
            raise ValueError("normal detail ID is absent, ambiguous or unsafe")
        try:
            ids = [resolve_pointer(item, source.list_id_pointer) for item in items]
        except (PointerError, TypeError) as exc:
            raise ValueError("normal list ID pointer missing") from exc
        if (
            any(not isinstance(value, str) or not _SAFE_ID.fullmatch(value) for value in ids)
            or len(set(ids)) != len(ids)
            or ids.count(object_id) != 1
        ):
            raise ValueError("normal detail ID has no unique list lineage")
        return object_id

    def pin(
        self,
        worker_run_id: str,
        candidate_id: str,
        account_id: str,
        auth_context_id: str,
        identity_transaction_id: str,
        list_transaction_id: str,
        detail_transaction_id: str,
    ) -> str:
        binding = self.traffic.get_worker_binding(worker_run_id)
        with self._lock:
            source = self._sources.get(worker_run_id)
        if (
            binding is None
            or source is None
            or source.candidate_id != candidate_id
            or source.review is None
            or not account_id
            or len({identity_transaction_id, list_transaction_id, detail_transaction_id}) != 3
        ):
            raise ValueError("unbound or conflicting family source")
        run_id, intent_id = binding
        review = source.review
        account_id = self.auth.resolve_account_id(
            run_id, canonical_http_origin(source.list_url), account_id,
        )
        if (
            review.run_id != run_id
            or review.worker_run_id != worker_run_id
            or review.account_id != account_id
            or review.auth_context_id != auth_context_id
            or review.list_transaction_id != list_transaction_id
            or review.detail_transaction_id != detail_transaction_id
        ):
            raise ValueError("normal source review does not match this pin")
        identity, listing, detail = (
            self.traffic.get(worker_run_id, call_id)
            for call_id in (identity_transaction_id, list_transaction_id, detail_transaction_id)
        )
        if any(record is None for record in (identity, listing, detail)):
            raise ValueError("normal source transactions must be in same worker")
        if _digest(listing) != review.list_sha256 or _digest(detail) != review.detail_sha256:
            raise ValueError("reviewed normal source changed")
        if self.traffic.ids(worker_run_id).index(identity_transaction_id) >= self.traffic.ids(
            worker_run_id
        ).index(list_transaction_id) or self.traffic.ids(worker_run_id).index(
            list_transaction_id
        ) >= self.traffic.ids(worker_run_id).index(detail_transaction_id):
            raise ValueError("normal source transactions are out of order")
        origin = canonical_http_origin(source.list_url)
        identity_url = origin + "/api/users/me"
        if (
            identity["request"].get("url") != identity_url
            or listing["request"].get("url") != source.list_url
            or self.auth.acquire_account(run_id, origin, account_id) != auth_context_id
        ):
            raise ValueError("family source identity or list mismatch")
        identity_data = _json_capture(identity, identity_url, auth_context_id)
        list_data = _json_capture(listing, source.list_url, auth_context_id)
        detail_url = detail["request"].get("url")
        if not isinstance(detail_url, str):
            raise ValueError("normal detail URL missing")
        detail_data = _json_capture(detail, detail_url, auth_context_id)
        if any(
            (record.get("execution") or {}).get("capture_provenance") is not None
            for record in (identity, listing, detail)
        ):
            # A browser observation helps discover a normal route, but only a
            # common HTTP sender or proxy ingress can attest replay lineage.
            raise ValueError("browser observation is not an attested HTTP source")
        if not all(
            _attested(self.traffic, self.auth, worker_run_id, record)
            for record in (identity, listing, detail)
        ):
            raise ValueError("normal source lacks wire or sender attestation")
        observed = identity_data.get("id") if isinstance(identity_data, dict) else None
        if not isinstance(observed, str) or observed != self.auth.observed_principal_id(
            auth_context_id
        ):
            raise ValueError("identity principal mismatch")
        object_id = self._list_detail_id(source, list_data, detail_data, detail_url, worker_run_id)
        if object_id != review.object_id:
            raise ValueError("reviewed normal object ID changed")
        snapshot = (listing.get("execution") or {}).get("auth_snapshot_id")
        if (
            snapshot != self.auth.snapshot_id(auth_context_id, source.list_url)
            or (identity.get("execution") or {}).get("auth_snapshot_id") != snapshot
            or (detail.get("execution") or {}).get("auth_snapshot_id") != snapshot
        ):
            raise ValueError("normal source auth snapshot changed")
        receipt = BolaFamilyReceipt(
            "bfr_" + token_urlsafe(24),
            run_id,
            candidate_id,
            source.family,
            "GET",
            account_id,
            worker_run_id,
            intent_id,
            identity_transaction_id,
            list_transaction_id,
            detail_transaction_id,
            observed,
            auth_context_id,
            snapshot,
            source.list_url,
            detail_url,
            source.route_template,
            source.list_pointer,
            source.list_id_pointer,
            source.detail_id_pointer,
            source.reviewed_read_ref,
            object_id,
            _digest(listing),
            _digest(detail),
            hashlib.sha256(listing["response"]["body"]["text"].encode()).hexdigest(),
            hashlib.sha256(detail["response"]["body"]["text"].encode()).hexdigest(),
            source.source_sha256,
            _digest(asdict(review)),
            datetime.now(UTC) + _TTL,
        )
        with self._lock:
            if sum(
                item.run_id == run_id for item in self._receipts.values()
            ) >= _MAX_RUN_RECEIPTS or any(
                item.run_id == run_id
                and item.candidate_id == candidate_id
                and item.account_id == account_id
                for item in self._receipts.values()
            ):
                raise ValueError("family receipt cap or duplicate reached")
            self._persist_receipt(receipt)
            self._receipts[receipt.receipt_id] = receipt
        return receipt.receipt_id

    def _persist_receipt(self, receipt: BolaFamilyReceipt) -> None:
        if self.db_path is None:
            return
        metadata = asdict(receipt)
        metadata["expires_at"] = receipt.expires_at.isoformat()
        with sqlite3.connect(self.db_path) as db:
            db.execute(
                "INSERT INTO family_receipts VALUES (?, ?, ?, ?)",
                (
                    receipt.receipt_id,
                    receipt.run_id,
                    receipt.candidate_id,
                    json.dumps(metadata, sort_keys=True),
                ),
            )

    def receipt(self, receipt_id: str) -> BolaFamilyReceipt | None:
        with self._lock:
            item = self._receipts.get(receipt_id)
            return item if item is not None and datetime.now(UTC) < item.expires_at else None

    def source_for_candidate(self, run_id: str, candidate_id: str) -> BolaFamilySource | None:
        """Return a reviewed exact source only when every binding agrees."""
        with self._lock:
            sources = []
            for worker_id, source in self._sources.items():
                review = source.review
                if source.candidate_id != candidate_id or review is None or review.run_id != run_id:
                    continue
                binding = self.traffic.get_worker_binding(worker_id)
                listing = self.traffic.get(worker_id, review.list_transaction_id)
                detail = self.traffic.get(worker_id, review.detail_transaction_id)
                if (
                    binding is None
                    or binding[0] != run_id
                    or review.worker_run_id != worker_id
                    or listing is None
                    or detail is None
                    or _digest(listing) != review.list_sha256
                    or _digest(detail) != review.detail_sha256
                    or source.source_sha256 != review.source_spec_sha256
                ):
                    return None
                sources.append(source)
            if not sources or len({source.source_sha256 for source in sources}) != 1:
                return None
            return sources[0]

    def list_receipts(self, run_id: str, candidate_id: str) -> tuple[BolaFamilyReceipt, ...]:
        """Private bounded view of fresh, unclaimed observed receipts."""
        with self._lock:
            now = datetime.now(UTC)
            items = (
                item
                for item in self._receipts.values()
                if item.run_id == run_id
                and item.candidate_id == candidate_id
                and not item.claimed_intent_id
                and now < item.expires_at
            )
            return tuple(sorted(items, key=lambda item: (item.account_id, item.receipt_id)))[
                :_MAX_RUN_RECEIPTS
            ]

    def ready_pair(
        self,
        run_id: str,
        candidate_id: str,
        owner_account_id: str,
        requester_account_id: str,
    ) -> BolaFamilyReadyPair | None:
        """Select an exact A/B pair; claim_pair revalidates before any use."""
        with self._lock:
            receipts = self.list_receipts(run_id, candidate_id)
            owners = [item for item in receipts if item.account_id == owner_account_id]
            requesters = [item for item in receipts if item.account_id == requester_account_id]
            if len(owners) != 1 or len(requesters) != 1:
                return None
            try:
                owner, requester = self._pair(
                    run_id, candidate_id, owners[0].receipt_id, requesters[0].receipt_id
                )
            except ValueError:
                return None
            return BolaFamilyReadyPair(
                owner.receipt_id,
                requester.receipt_id,
                owner.detail_url,
                requester.detail_url,
                owner.family,
                owner.route_template,
                owner.reviewed_read_ref,
            )

    def _pair(
        self,
        run_id: str,
        candidate_id: str,
        owner_receipt_id: str,
        requester_receipt_id: str,
    ) -> tuple[BolaFamilyReceipt, BolaFamilyReceipt]:
        owner, requester = self.receipt(owner_receipt_id), self.receipt(requester_receipt_id)
        if (
            owner is None
            or requester is None
            or owner_receipt_id == requester_receipt_id
            or owner.run_id != run_id
            or requester.run_id != run_id
            or owner.candidate_id != candidate_id
            or requester.candidate_id != candidate_id
            or owner.family != requester.family
            or owner.method != "GET"
            or requester.method != "GET"
            or owner.route_template != requester.route_template
            or owner.list_pointer != requester.list_pointer
            or owner.list_id_pointer != requester.list_id_pointer
            or owner.detail_id_pointer != requester.detail_id_pointer
            or owner.reviewed_read_ref != requester.reviewed_read_ref
            or owner.list_url != requester.list_url
            or owner.source_sha256 != requester.source_sha256
            or owner.account_id == requester.account_id
            or owner.auth_context_id == requester.auth_context_id
            or owner.observed_uuid == requester.observed_uuid
            or owner.object_id == requester.object_id
            or owner.claimed_intent_id
            or requester.claimed_intent_id
        ):
            raise ValueError("family receipt pair unavailable")
        return owner, requester

    def derive_pair(
        self,
        run_id: str,
        candidate_id: str,
        owner_receipt_id: str,
        requester_receipt_id: str,
    ) -> tuple[str, str]:
        owner, requester = self._pair(run_id, candidate_id, owner_receipt_id, requester_receipt_id)
        return owner.detail_url, requester.detail_url

    def claim_pair(
        self,
        run_id: str,
        candidate_id: str,
        intent_id: str,
        owner_receipt_id: str,
        requester_receipt_id: str,
        approved_grants: tuple[tuple[str, str, int, str], ...],
    ) -> BolaFamilyClaim:
        """Call only inside the existing exact operator permission commit callback."""
        with self._lock:
            owner, requester = self._pair(
                run_id, candidate_id, owner_receipt_id, requester_receipt_id
            )
            expected = ((owner.detail_url, "GET", 2), (requester.detail_url, "GET", 1))
            if (
                not intent_id
                or (run_id, intent_id) in self._claims
                or len(approved_grants) != 2
                or tuple(item[:3] for item in approved_grants) != expected
                or any(
                    len(item) != 4 or not isinstance(item[3], str) or not item[3]
                    for item in approved_grants
                )
                or approved_grants[0][3] == approved_grants[1][3]
                or owner.source_intent_id == intent_id
                or requester.source_intent_id == intent_id
                or self.auth.acquire_account(
                    run_id, canonical_http_origin(owner.list_url), owner.account_id
                )
                != owner.auth_context_id
                or self.auth.acquire_account(
                    run_id, canonical_http_origin(requester.list_url), requester.account_id
                )
                != requester.auth_context_id
                or self.auth.snapshot_id(owner.auth_context_id, owner.detail_url)
                != owner.auth_snapshot_id
                or self.auth.snapshot_id(requester.auth_context_id, requester.detail_url)
                != requester.auth_snapshot_id
            ):
                raise ValueError("family approval or live receipt binding mismatch")
            claim = BolaFamilyClaim(
                run_id,
                candidate_id,
                owner.family,
                intent_id,
                owner_receipt_id,
                requester_receipt_id,
                owner.detail_url,
                requester.detail_url,
                owner.auth_context_id,
                requester.auth_context_id,
                owner.auth_snapshot_id,
                requester.auth_snapshot_id,
                owner.object_id,
                requester.object_id,
                owner.route_template,
                approved_grants,
            )
            claimed_owner = replace(owner, claimed_intent_id=intent_id)
            claimed_requester = replace(requester, claimed_intent_id=intent_id)
            self._persist_claim(claim, claimed_owner, claimed_requester)
            self._receipts[owner_receipt_id] = claimed_owner
            self._receipts[requester_receipt_id] = claimed_requester
            self._claims[(run_id, intent_id)] = claim
            return claim

    def _persist_claim(
        self,
        claim: BolaFamilyClaim,
        owner: BolaFamilyReceipt,
        requester: BolaFamilyReceipt,
    ) -> None:
        if self.db_path is None:
            return
        with sqlite3.connect(self.db_path) as db:
            db.execute("BEGIN IMMEDIATE")
            for receipt in (owner, requester):
                metadata = asdict(receipt)
                metadata["expires_at"] = receipt.expires_at.isoformat()
                cursor = db.execute(
                    "UPDATE family_receipts SET metadata_json=? WHERE receipt_id=? "
                    "AND json_extract(metadata_json, '$.claimed_intent_id')=''",
                    (json.dumps(metadata, sort_keys=True), receipt.receipt_id),
                )
                if cursor.rowcount != 1:
                    raise ValueError("durable family receipt claim conflict")
            db.execute(
                "INSERT INTO family_claims VALUES (?, ?, ?)",
                (claim.run_id, claim.intent_id, json.dumps(asdict(claim), sort_keys=True)),
            )

    def validate_claim(self, claim: BolaFamilyClaim) -> bool:
        with self._lock:
            if self._claims.get((claim.run_id, claim.intent_id)) != claim:
                return False
            owner, requester = (
                self._receipts.get(claim.owner_receipt_id),
                self._receipts.get(claim.requester_receipt_id),
            )
            if owner is None or requester is None:
                return False
            expected = ((claim.owner_url, "GET", 2), (claim.requester_url, "GET", 1))
            return bool(
                owner.claimed_intent_id == claim.intent_id
                and requester.claimed_intent_id == claim.intent_id
                and datetime.now(UTC) < min(owner.expires_at, requester.expires_at)
                and len(claim.approved_grants) == 2
                and tuple(item[:3] for item in claim.approved_grants) == expected
                and claim.approved_grants[0][3] != claim.approved_grants[1][3]
            )

    def claim_for(self, worker_run_id: str) -> BolaFamilyClaim | None:
        binding = self.traffic.get_worker_binding(worker_run_id)
        return self._claims.get(binding) if binding is not None else None


__all__ = (
    "BolaFamilyClaim",
    "BolaFamilyReceipt",
    "BolaFamilyReceiptRegistry",
    "BolaFamilySource",
    "BolaFamilySourceReview",
)
